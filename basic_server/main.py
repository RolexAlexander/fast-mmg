"""
basic_server.main
=================

This module defines a FastAPI application that exposes discrete endpoints for
each MMG E‑Commerce API method documented in the provided Postman collection.
Tokens are automatically refreshed using the ResourceToken API when expired.
All HTTP calls use the ``requests`` library executed in a background thread
via ``asyncio.to_thread`` so as not to block the event loop. Logging is
centralised and includes request/response metrics via a middleware.
"""
import json
import base64
import time
import os

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from pydantic import BaseModel
from fastapi import Query
import asyncio
import logging

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Union

import requests
from fastapi import Body, FastAPI, HTTPException, Path, Query, Request, status
from starlette.responses import Response
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from logging_config import get_logger


# Initialise logger
logger = get_logger(__name__)


class LoggingMiddleware(BaseHTTPMiddleware):
    """Middleware that logs each request and its response time."""

    async def dispatch(self, request: Request, call_next) -> Response:
        start_time = time.time()
        try:
            response = await call_next(request)
        finally:
            process_time = time.time() - start_time
            logger.info(
                "%s %s %s %s %.3fs",
                request.client.host if request.client else "unknown",
                request.method,
                request.url.path,
                request.query_params,
                process_time,
            )
        return response


app = FastAPI(title="MMG Basic Payment Server v2")
app.add_middleware(LoggingMiddleware)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

MMG_API_BASE = os.getenv("MMG_API_BASE", "https://uat-api.mmg.gy").rstrip("/")
MERCHANT_MID = os.getenv("MMG_MERCHANT_MID")  # username for MMG APIs
MERCHANT_MKEY = os.getenv("MMG_MERCHANT_MKEY")
MERCHANT_MSECRET = os.getenv("MMG_MERCHANT_MSECRET")
MERCHANT_NAME = os.getenv("MERCHANT_NAME", f"Merchant ({MERCHANT_MID})")
MMG_API_KEY = os.getenv("MMG_API_KEY")
MMG_SECRET_KEY = os.getenv("MMG_SECRET_KEY")
CLIENT_ID = os.getenv("MERCHANT_CLIENT_ID")            # merchant clientId
CHECKOUT_BASE_URL = os.getenv(
    "CHECKOUT_BASE_URL",
    "https://gtt-uat-checkout.qpass.com:8743/checkout-endpoint/home"
)

# Either use explicit key paths OR default to /keys/{msisdn}.xxx.pem
PUBLIC_KEY_PATH = os.getenv(
    "PUBLIC_KEY_PATH",
    f"/keys/{MERCHANT_MID}.public.pem" if MERCHANT_MID else "/keys/public.pem"
)

PRIVATE_KEY_PATH = os.getenv(
    "PRIVATE_KEY_PATH",
    f"/keys/{MERCHANT_MID}.private.pem" if MERCHANT_MID else "/keys/private.pem"
)

# ResourceToken (authentication) configuration
RESOURCE_TOKEN_URL = os.getenv(
    "RESOURCE_TOKEN_URL",
    "https://gtt-uat-oauth2-service-api.qpass.com:9143/oauth2-endpoint/oauth/resourcetoken",
)

RESOURCE_TOKEN_API_KEY = os.getenv("RESOURCETOKEN_APIKEY")
RESOURCE_TOKEN_USERNAME = os.getenv("MMG_USERNAME", MERCHANT_MID)
RESOURCE_TOKEN_PASSWORD = os.getenv("MMG_PASSWORD", os.getenv("MERCHANT_PASSWORD"))
TOKEN_LIFETIME_SECONDS = int(os.getenv("TOKEN_LIFETIME_SECONDS", "3300"))  # default 55 minutes

if not all([MERCHANT_MID, MERCHANT_MKEY, MERCHANT_MSECRET, MMG_API_KEY, MMG_SECRET_KEY]):
    logger.warning(
        "Not all MMG merchant variables are configured. Some endpoints may fail until they are provided."
    )

def load_public_key():
    with open(PUBLIC_KEY_PATH, "rb") as key_file:
        return serialization.load_pem_public_key(
            key_file.read(),
            backend=default_backend()
        )


def load_private_key():
    with open(PRIVATE_KEY_PATH, "rb") as key_file:
        return serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )


PUBLIC_KEY = load_public_key()
PRIVATE_KEY = load_private_key()


# ---------------------------------------------------------------------------
# Token management
# ---------------------------------------------------------------------------

_token_cache: Dict[str, Any] = {"access_token": None, "expires_at": datetime.utcnow()}


def _request_resource_token() -> str:
    """Synchronous function to request a new resource token.

    Raises
    ------
    HTTPException
        When the token endpoint returns a non‑200 response or required env
        variables are missing.
    """
    if not all([RESOURCE_TOKEN_API_KEY, RESOURCE_TOKEN_USERNAME, RESOURCE_TOKEN_PASSWORD]):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Resource token configuration is incomplete."
        )
    data = {
        "grant_type": "password",
        "api_key": RESOURCE_TOKEN_API_KEY,
        "username": RESOURCE_TOKEN_USERNAME,
        "password": RESOURCE_TOKEN_PASSWORD,
    }
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
    }
    try:
        resp = requests.post(RESOURCE_TOKEN_URL, data=data, headers=headers, timeout=30)
    except requests.RequestException as exc:
        logger.exception("Error obtaining resource token: %s", exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Failed to obtain resource token")
    try:
        payload = resp.json()
    except ValueError:
        payload = {}
    if resp.status_code != 200:
        logger.error("Resource token endpoint error %s: %s", resp.status_code, payload)
        raise HTTPException(status_code=resp.status_code, detail=payload)
    access_token: Optional[str] = payload.get("access_token")
    expires_in: Optional[int] = payload.get("expires_in")
    if not access_token:
        logger.error("Resource token missing in response: %s", payload)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Invalid token response from MMG")
    # Determine expiry time; fallback to env default if not provided
    expires_in_seconds = int(expires_in) if expires_in else TOKEN_LIFETIME_SECONDS
    expiry = datetime.utcnow() + timedelta(seconds=expires_in_seconds)
    # Update cache
    _token_cache["access_token"] = access_token
    _token_cache["expires_at"] = expiry
    logger.info("Obtained new resource token expiring at %s", expiry.isoformat())
    return access_token


async def get_valid_token() -> str:
    """Return a valid resource token, refreshing if needed."""
    now = datetime.utcnow()
    if _token_cache.get("access_token") and _token_cache.get("expires_at", now) > now + timedelta(seconds=60):
        return _token_cache["access_token"]
    # Otherwise refresh token in a thread
    token = await asyncio.to_thread(_request_resource_token)
    return token


def build_mmg_headers(token: str, correlation_id: Optional[str] = None) -> Dict[str, str]:
    """Build the standard set of MMG request headers."""
    if not all([MERCHANT_MID, MERCHANT_MKEY, MERCHANT_MSECRET, MMG_API_KEY]):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MMG merchant configuration incomplete."
        )
    headers = {
        "x-wss-token": f"Bearer {token}",
        "x-wss-mid": MERCHANT_MID,
        "x-wss-mkey": MERCHANT_MKEY,
        "x-wss-msecret": MERCHANT_MSECRET,
        "x-api-key": MMG_API_KEY,
    }
    if correlation_id:
        headers["x-wss-correlationid"] = correlation_id
    return headers


async def call_mmg_api(
    method: str, url: str, headers: Dict[str, str], json_body: Optional[Any] = None
) -> Dict[str, Any]:
    """Call the MMG API using ``requests`` in a thread.

    Parameters
    ----------
    method: str
        HTTP method to use (GET, POST, etc.).
    url: str
        Fully qualified URL to call.
    headers: Dict[str, str]
        Headers to pass to the MMG API.
    json_body: optional
        A JSON serialisable body for POST/PUT requests.

    Returns
    -------
    dict
        The parsed JSON body from the MMG API or a dict with raw text and status
        when the response is not JSON.

    Raises
    ------
    HTTPException
        If the request fails or if MMG returns an error status code.
    """
    def _call() -> requests.Response:
        try:
            resp = requests.request(
                method=method,
                url=url,
                headers=headers,
                json=json_body,
                timeout=60,
            )
        except requests.RequestException as exc:
            # Propagate to outer scope for logging
            raise exc
        return resp
    try:
        resp = await asyncio.to_thread(_call)
    except requests.RequestException as exc:
        logger.exception("Error communicating with MMG API %s %s: %s", method, url, exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Error communicating with MMG")
    try:
        data: Dict[str, Any] = resp.json()
    except ValueError:
        data = {"raw_text": resp.text, "status_code": resp.status_code}
    if resp.status_code >= 400:
        logger.error("MMG returned error %s: %s", resp.status_code, data)
        raise HTTPException(status_code=resp.status_code, detail=data)
    return data

def encrypt_checkout_object(checkout_object: dict) -> str:
    """
    Encrypt the checkout object using the MMG public key and return a URL-safe base64 token.
    Mirrors your `encrypt()` function.
    """
    json_object = json.dumps(checkout_object, indent=4)
    json_bytes = json_object.encode("ISO-8859-1")

    ciphertext = PUBLIC_KEY.encrypt(
        json_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.urlsafe_b64encode(ciphertext).decode()


def decrypt_checkout_token(ciphertext: str) -> dict:
    """
    Decrypt the `token` query param from MMG redirect.
    Mirrors your `decrypt()` function.
    """
    # pad if necessary
    padding_needed = len(ciphertext) % 4
    if padding_needed:
        ciphertext += "=" * (4 - padding_needed)

    # urlsafe decode
    decoded = base64.urlsafe_b64decode(ciphertext.encode())

    decrypted_data = PRIVATE_KEY.decrypt(
        decoded,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    decrypted_string = decrypted_data.decode()
    return json.loads(decrypted_string)


# ---------------------------------------------------------------------------
# API Models
# ---------------------------------------------------------------------------

class PaymentRequest(BaseModel):
    amount: str = Field(..., description="Amount for the transaction")
    currency: str = Field("GYD", description="Currency code")
    subType: str = Field("merinipmt", description="Transaction subtype")
    type: str = Field("transfer", description="Transaction type")
    debitParty: Any = Field(..., description="Debit party array as specified by MMG")
    creditParty: Any = Field(..., description="Credit party array as specified by MMG")
    metadata: Any = Field(..., description="Metadata array as specified by MMG")


class ReversalRequest(BaseModel):
    type: str = Field("reversal", description="Type must be 'reversal'")
    subType: str = Field("reverse", description="Subtype of the reversal")
    metadata: Any = Field(..., description="Metadata array for the reversal request")


class GenericResponse(BaseModel):
    raw: Union[List, Dict[str, Any]]


class CheckoutRequest(BaseModel):
    amount: str                  # e.g. "100.00"
    description: str = "Payment" # productDescription


class CheckoutResponse(BaseModel):
    checkout_url: str
    token: str
    merchantId: str
    clientId: str
    raw_payload: dict


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/healthz", response_model=dict)
async def healthz() -> Dict[str, str]:
    return {"status": "ok", "service": "MMG API Server"}


@app.get("/balance-check", response_model=GenericResponse)
async def balance_check(correlation_id: Optional[str] = Query(None)) -> GenericResponse:
    """Retrieve the merchant's wallet balance."""
    token = await get_valid_token()
    headers = build_mmg_headers(token, correlation_id)
    url = f"{MMG_API_BASE}/balancecheck/{MERCHANT_MID}"
    data = await call_mmg_api("GET", url, headers)
    return {"raw": data}


# @app.post("/merchant-initiated-payment", response_model=GenericResponse)
# async def merchant_initiated_payment(payload: PaymentRequest, correlation_id: Optional[str] = Query(None)) -> GenericResponse:
#     """Process a merchant initiated payment."""
#     token = await get_valid_token()
#     headers = build_mmg_headers(token, correlation_id)
#     url = f"{MMG_API_BASE}/merchant/transactions/{MERCHANT_MID}"
#     data = await call_mmg_api("POST", url, headers, json_body=payload.dict())
#     return {"raw": data}


@app.post("/checkout", response_model=CheckoutResponse)
async def create_checkout_session(payload: CheckoutRequest):
    """
    Generate an MMG checkout URL with encrypted token.
    This is the HTTP version of your `run()` + `generateUrl()`.
    """
    if not all([MERCHANT_MID, MMG_SECRET_KEY, CLIENT_ID]):
        logger.error("Missing checkout configuration env vars.")
        raise HTTPException(
            status_code=500,
            detail="Checkout not configured. Missing MERCHANT_MID / MMG_SECRET_KEY / CLIENT_ID.",
        )

    ts = int(time.time())

    token_params = {
        "secretKey": MMG_SECRET_KEY,
        "amount": payload.amount,
        "merchantId": MERCHANT_MID,
        "merchantTransactionId": str(ts),
        "productDescription": payload.description,
        "requestInitiationTime": ts,
        "merchantName": MERCHANT_NAME,
    }

    token = encrypt_checkout_object(token_params)

    checkout_url = (
        f"{CHECKOUT_BASE_URL}"
        f"?token={token}&merchantId={MERCHANT_MID}&X-Client-ID={CLIENT_ID}"
    )

    logger.info(
        "Generated checkout URL",
        extra={"merchantId": MERCHANT_MID, "amount": payload.amount},
    )

    return CheckoutResponse(
        checkout_url=checkout_url,
        token=token,
        merchantId=MERCHANT_MID,
        clientId=CLIENT_ID,
        raw_payload=token_params,
    )


@app.get("/transaction-history", response_model=GenericResponse)
async def transaction_history(
    offset: str = Query(..., description="Pagination offset"),
    fromdate: str = Query(..., description="Start date in YYYY-MM-DD"),
    todate: str = Query(..., description="End date in YYYY-MM-DD"),
    correlation_id: Optional[str] = Query(None),
) -> GenericResponse:
    """Retrieve a summary of transactions for a given date range."""
    token = await get_valid_token()
    headers = build_mmg_headers(token, correlation_id)
    url = f"{MMG_API_BASE}/ministatement/{MERCHANT_MID}?offset={offset}&fromdate={fromdate}&todate={todate}"
    data = await call_mmg_api("GET", url, headers)
    return {"raw": data}


@app.get("/transaction-details/{transaction_id}", response_model=GenericResponse)
async def transaction_details(
    transaction_id: str = Path(..., description="The MMG transaction ID"),
    correlation_id: Optional[str] = Query(None),
) -> GenericResponse:
    """Look up details for a specific transaction."""
    token = await get_valid_token()
    headers = build_mmg_headers(token, correlation_id)
    url = f"{MMG_API_BASE}/transactiondetails/{transaction_id}"
    data = await call_mmg_api("GET", url, headers)
    return {"raw": data}


@app.post("/transaction-reversal/{transaction_id}", response_model=GenericResponse)
async def transaction_reversal(
    transaction_id: str = Path(..., description="Transaction ID to reverse"),
    payload: ReversalRequest = Body(...),
    correlation_id: Optional[str] = Query(None),
) -> GenericResponse:
    """Initiate a transaction reversal."""
    token = await get_valid_token()
    headers = build_mmg_headers(token, correlation_id)
    url = f"{MMG_API_BASE}/merchant/{MERCHANT_MID}/reversal/{transaction_id}"
    data = await call_mmg_api("POST", url, headers, json_body=payload.dict())
    return {"raw": data}


@app.post("/webhook", response_model=dict)
async def handle_webhook(request: Request) -> Dict[str, str]:
    """Receive and log webhook notifications from MMG."""
    try:
        body = await request.json()
    except Exception:
        body = await request.body()
        try:
            body = body.decode()
        except Exception:
            pass
    logger.info("Received webhook: %s", body)
    return {"status": "ok"}


@app.get("/success")
async def checkout_success(token: str = Query(..., description="Encrypted MMG token")):
    """
    Webhook / redirect endpoint MMG calls after checkout:
    /success?token=<encrypted_token>
    Decrypts the token and returns the JSON contents.
    """
    try:
        data = decrypt_checkout_token(token)
        logger.info("Decrypted MMG checkout token", extra={"mmg_payload": data})
        return {
            "status": "success",
            "decrypted": data,
            "raw_token": token,
        }
    except Exception as e:
        logger.exception("Failed to decrypt MMG checkout token")
        raise HTTPException(
            status_code=400,
            detail=f"Failed to decrypt MMG checkout token: {e}",
        )


@app.get("/failure")
async def checkout_success(token: str = Query(..., description="Encrypted MMG token")):
    """
    Webhook / redirect endpoint MMG calls after checkout:
    /failure?token=<encrypted_token>
    Decrypts the token and returns the JSON contents.
    """
    try:
        data = decrypt_checkout_token(token)
        logger.info("Decrypted MMG checkout token", extra={"mmg_payload": data})
        return {
            "status": "success",
            "decrypted": data,
            "raw_token": token,
        }
    except Exception as e:
        logger.exception("Failed to decrypt MMG checkout token")
        raise HTTPException(
            status_code=400,
            detail=f"Failed to decrypt MMG checkout token: {e}",
        )


@app.get("/resource-token", response_model=dict)
async def manual_resource_token_refresh() -> Dict[str, Any]:
    """Manual endpoint to force a refresh of the resource token.

    Returns the new token and its expiration timestamp.
    """
    token = await asyncio.to_thread(_request_resource_token)
    return {
        "token": token,
        "expires_at": _token_cache.get("expires_at").isoformat() if _token_cache.get("expires_at") else None,
    }
