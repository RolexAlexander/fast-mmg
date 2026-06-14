"""
signed_server.main
===================

This module implements a FastAPI application that supports encrypted checkout
tokens for MMG as well as providing a generic proxy for the MMG REST API.
Tokens are encrypted using RSA with OAEP padding, matching the reference
implementation provided by the user. A webhook endpoint is provided for
callback handling, and structured logging is configured via the
``logging_config`` module.
"""
import base64
import json
import logging
import os
import time
from typing import Any, Dict, Optional

import httpx
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import Body, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from .logging_config import get_logger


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


app = FastAPI(title="MMG Signed Checkout Server")
app.add_middleware(LoggingMiddleware)

# Read configuration from environment
MMG_API_BASE = os.getenv("MMG_API_BASE", "https://uat-api.mmg.gy").rstrip("/")
MERCHANT_MID = os.getenv("MMG_MERCHANT_MID")
MERCHANT_TOKEN = os.getenv("MMG_MERCHANT_TOKEN")
MERCHANT_MKEY = os.getenv("MMG_MERCHANT_MKEY")
MERCHANT_MSECRET = os.getenv("MMG_MERCHANT_MSECRET")
MMG_API_KEY = os.getenv("MMG_API_KEY")

MERCHANT_MSISDN = os.getenv("MERCHANT_MSISDN")
MERCHANT_NAME = os.getenv("MERCHANT_NAME")
SECRET_KEY = os.getenv("SECRET_KEY")
CLIENT_ID = os.getenv("CLIENT_ID")
CHECKOUT_BASE_URL = os.getenv(
    "CHECKOUT_BASE_URL", "https://gtt-uat-checkout.qpass.com:8743/checkout-endpoint/home"
).rstrip("/")
PUBLIC_KEY_PATH = os.getenv(
    "PUBLIC_KEY_PATH",
    f"/keys/{MERCHANT_MID}.public.pem" if MERCHANT_MID else "/keys/public.pem"
)
PRIVATE_KEY_PATH = os.getenv(
    "PRIVATE_KEY_PATH",
    f"/keys/{MERCHANT_MID}.private.pem" if MERCHANT_MID else "/keys/private.pem"
)


def load_public_key(path: str):
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_public_key(f.read(), backend=default_backend())
    except FileNotFoundError:
        logger.error("Public key file not found at %s", path)
        raise RuntimeError(f"Public key file not found at {path}")
    except Exception as exc:
        logger.exception("Error loading public key: %s", exc)
        raise RuntimeError(f"Failed to load public key: {exc}")


def load_private_key(path: str):
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
    except FileNotFoundError:
        logger.error("Private key file not found at %s", path)
        raise RuntimeError(f"Private key file not found at {path}")
    except Exception as exc:
        logger.exception("Error loading private key: %s", exc)
        raise RuntimeError(f"Failed to load private key: {exc}")


# Load RSA keys at import time
public_key = load_public_key(PUBLIC_KEY_PATH)
private_key = load_private_key(PRIVATE_KEY_PATH)


def encrypt_checkout_object(obj: Dict[str, Any]) -> bytes:
    """Encrypt the checkout token payload using the loaded public key."""
    json_object = json.dumps(obj, separators=(",", ":"))  # compact JSON
    json_bytes = json_object.encode("ISO-8859-1")
    ciphertext = public_key.encrypt(
        json_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext


def decrypt_token(ciphertext_b64_url: str) -> Dict[str, Any]:
    """Decrypt a URL‑safe base64 token back into its JSON payload."""
    # Add padding if necessary
    padding_needed = 4 - (len(ciphertext_b64_url) % 4)
    if padding_needed and padding_needed != 4:
        ciphertext_b64_url += "=" * padding_needed
    ciphertext = base64.urlsafe_b64decode(ciphertext_b64_url.encode("utf-8"))
    decrypted_data = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    decrypted_string = decrypted_data.decode("ISO-8859-1")
    return json.loads(decrypted_string)


def build_mmg_headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Construct the standard MMG headers for API calls."""
    if not all([MERCHANT_MID, MERCHANT_TOKEN, MERCHANT_MKEY, MERCHANT_MSECRET, MMG_API_KEY]):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MMG credentials not fully configured in environment variables.",
        )
    headers: Dict[str, str] = {
        "x-wss-token": f"Bearer {MERCHANT_TOKEN}",
        "x-wss-mid": MERCHANT_MID,
        "x-wss-mkey": MERCHANT_MKEY,
        "x-wss-msecret": MERCHANT_MSECRET,
        "x-api-key": MMG_API_KEY,
    }
    if extra:
        headers.update(extra)
    return headers


class CheckoutRequest(BaseModel):
    amount: float = Field(..., description="Amount in the smallest currency unit (e.g., cents)")
    description: str = Field(..., description="Description of the product being purchased")
    merchant_transaction_id: Optional[str] = Field(None, description="Unique ID for the transaction")
    merchant_name: Optional[str] = Field(None, description="Override the default merchant name")


class CheckoutResponse(BaseModel):
    checkout_url: str
    raw_token: str
    token_params: Dict[str, Any]


class DecryptRequest(BaseModel):
    token: str


class DecryptResponse(BaseModel):
    data: Dict[str, Any]


class GenericMMGRequest(BaseModel):
    method: str = Field(..., description="HTTP method to use against the MMG API", regex="^(GET|POST|PUT|DELETE|PATCH)$")
    body: Optional[Any] = Field(None, description="JSON body to send with the request")
    headers: Optional[Dict[str, str]] = Field(
        default_factory=dict,
        description="Additional headers to merge with the default MMG authentication headers",
    )


@app.get("/healthz", response_model=dict)
async def healthz() -> Dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "service": "signed_server"}


@app.post("/generate-checkout", response_model=CheckoutResponse)
async def generate_checkout(payload: CheckoutRequest) -> CheckoutResponse:
    """Generate an encrypted checkout token and return the checkout URL."""
    if not SECRET_KEY or not CLIENT_ID or not MERCHANT_MSISDN:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Checkout environment not fully configured.")
    merchant_id = MERCHANT_MSISDN
    merchant_name = payload.merchant_name or MERCHANT_NAME or f"{merchant_id}"
    timestamp = int(time.time())
    token_params: Dict[str, Any] = {
        "secretKey": SECRET_KEY,
        "amount": str(payload.amount),
        "merchantId": merchant_id,
        "merchantTransactionId": payload.merchant_transaction_id or str(timestamp),
        "productDescription": payload.description,
        "requestInitiationTime": timestamp,
        "merchantName": merchant_name,
    }
    try:
        ciphertext = encrypt_checkout_object(token_params)
    except Exception as exc:
        logger.exception("Failed to encrypt checkout token: %s", exc)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to encrypt token")
    token_b64_url = base64.urlsafe_b64encode(ciphertext).decode("utf-8")
    checkout_url = (
        f"{CHECKOUT_BASE_URL}?token={token_b64_url}&merchantId={merchant_id}&X-Client-ID={CLIENT_ID}"
    )
    return CheckoutResponse(
        checkout_url=checkout_url,
        raw_token=token_b64_url,
        token_params=token_params,
    )


@app.post("/decrypt-token", response_model=DecryptResponse)
async def decrypt_checkout_token(payload: DecryptRequest) -> DecryptResponse:
    """Decrypt a checkout token."""
    try:
        data = decrypt_token(payload.token)
    except Exception as exc:
        logger.exception("Failed to decrypt token: %s", exc)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token")
    return DecryptResponse(data=data)


@app.post("/mmg/{path:path}", response_model=dict)
async def mmg_proxy(path: str, payload: GenericMMGRequest = Body(...)) -> Dict[str, Any]:
    """Generic proxy for any MMG endpoint.

    This allows any MMG API to be called by specifying the relative path and HTTP
    method. Additional headers and JSON body can be provided.
    """
    url = f"{MMG_API_BASE}/{path}"
    method = payload.method.upper()
    try:
        headers = build_mmg_headers(payload.headers)
    except HTTPException as e:
        raise e
    json_body = None
    if payload.body is not None:
        json_body = payload.body
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.request(method=method, url=url, headers=headers, json=json_body, timeout=60)
    except httpx.RequestError as exc:
        logger.exception("Error proxying to MMG %s: %s", url, exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Error communicating with MMG")
    try:
        result = resp.json()
    except ValueError:
        result = {"raw_text": resp.text, "status_code": resp.status_code}
    if resp.status_code >= 400:
        logger.error("MMG returned error %s for %s: %s", resp.status_code, url, result)
        raise HTTPException(status_code=resp.status_code, detail=result)
    return {"raw": result}


@app.post("/webhook", response_model=dict)
async def handle_webhook(request: Request) -> Dict[str, str]:
    """Receive webhook callbacks from MMG.

    Logs the incoming JSON payload or raw body and returns a generic OK response.
    """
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
