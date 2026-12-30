# MMG Payment Servers

This repository contains two FastAPI-based services designed to interact with the
**Mobile Money Guyana (MMG)** APIs. Both services aim to make it easy to
integrate with MMG’s checkout and balance check capabilities while following
production-ready best practices such as structured logging, health checks,
webhook support and secure containerisation.

## Services

There are two distinct services contained in this repository:

1. **`basic_server`** – a service exposing specific wrappers for MMG REST API endpoints.
   - Implements a `/balance-check` endpoint (GET) to query account balance.
   - Implements `/transaction-history` (GET) and `/transaction-details` (GET) to fetch statements and transactions.
   - Implements `/transaction-reversal` (POST) to perform reversals.
   - Exposes a `/checkout` (POST) endpoint to generate checkout URLs.
   - Exposes `/success` (GET) and `/failure` (GET) endpoints for checkout redirection.
   - Exposes a `/webhook` endpoint for MMG callback notifications.
   - Uses Python’s built‑in `logging` library with a rotating file handler to persist logs to disk and to the console.

2. **`signed_server`** – a service specialising in encrypted checkout flows.
   - Provides `/generate-checkout` to create a checkout URL using RSA
     encryption in exactly the same way shown in the original script.
   - Adds `/decrypt-token` so that you can verify or inspect an encrypted
     response token.
   - Also exposes the generic MMG proxy route (`/mmg/{path}`) and a `/webhook`
     for handling callbacks.
   - Uses the same structured logging and health check patterns as the
     `basic_server`.

## Getting Started

### Prerequisites

- **Docker** and **Docker Compose** installed on your machine.
- Your MMG credentials: merchant ID (`MMG_MERCHANT_MID`), resource token
  (`MMG_MERCHANT_TOKEN`), merchant key and secret (`MMG_MERCHANT_MKEY` and
  `MMG_MERCHANT_MSECRET`), and MMG API key (`MMG_API_KEY`).
- Your checkout configuration: `SECRET_KEY` and `CLIENT_ID` from MMG’s
  documentation.
- RSA key pair matching your merchant MSISDN. Place your private and
  public PEM files in the `basic_server/keys/` directory.

> **All credentials in this repository are placeholders.** The PEM files in
> `basic_server/keys/` are intentionally empty and only show where yours go.
> Replace them, and the values in `.env.example`, with the credentials MMG
> gives you, and never commit the real ones.

### Running the services

1. Copy your PEM files into the `mmg-payment-servers/keys` directory.
2. Update the `docker-compose.yml` file with your own environment values.
3. From the repository root run:

```sh
docker-compose up --build
```

The `basic_server` will listen on port `8000` and the `signed_server` will
listen on port `8001` on your local machine.

### Example usage

#### Health check

```
GET http://localhost:8000/healthz
GET http://localhost:8001/healthz
```

#### Check balance

```
GET http://localhost:8000/balance-check?correlation_id=abc-123
```

#### Generate a checkout URL

```
POST http://localhost:8001/generate-checkout
Content-Type: application/json

{
  "amount": 1000,
  "description": "Top‑up",
  "merchant_transaction_id": "INV-9876"
}
```

#### Proxy any MMG endpoint (on signed_server)

```
POST http://localhost:8001/mmg/balancecheck/YOUR_MID
Content-Type: application/json

{
  "method": "GET",
  "body": null,
  "headers": {}
}
```

The proxy automatically adds the required authentication headers. You can
override them by supplying a `headers` field in the JSON body.

### Webhooks

Both services expose a `/webhook` endpoint. When MMG sends notifications to
your webhook URL, the services will log the incoming payload and respond
immediately with `{ "status": "ok" }`. You can customise the webhook
handler to perform your own business logic.

## Production readiness

The services include the following production‑oriented features:

- **Structured logging** with rotation to avoid uncontrolled log growth.
- **Health check endpoints** (`/healthz`).
- **Graceful error handling** and clear exceptions when configuration is
  missing.
- **Environment‑driven configuration** using Docker Compose.
- **TLS termination ready** – run behind a reverse proxy such as Nginx or
  Traefik for HTTPS.
- **Stateless** – no local database is required.
- **Generic proxy** allows immediate support for additional MMG endpoints
  without code changes.

Feel free to extend these services to suit your business requirements – add
authentication, caching, monitoring, etc. The aim here is to provide a solid
foundation that respects the MMG API’s requirements while adhering to
modern Python best practices.
