# Keycloak Local Dev Demo (OIDC PKCE + JWKS)

Zero-dependency Node.js demo showing an end-to-end local **Keycloak OIDC Authorization Code + PKCE (`S256`)** redirect flow with live **JWKS RSA signature verification** and a protected `GET /api/me` endpoint.

## Requirements

- Node.js `>= 20.6` (for built-in `fetch`, `node:crypto`, and `--env-file`)
- A Keycloak **Public Client** with:
  - Standard Flow enabled (`Authorization Code`)
  - PKCE Code Challenge Method: `S256`
  - Valid Redirect URI: `http://localhost:4000/callback`
  - Valid Post Logout Redirect URI: `http://localhost:4000/`

## Setup & Run

```bash
cp .env.example .env
# Edit .env with your Keycloak realm issuer and client ID
npm start
```

Or pass environment variables directly without a `.env` file:

```bash
KEYCLOAK_ISSUER="https://keycloak.example.com/auth/realms/your-realm" \
KEYCLOAK_CLIENT_ID="your-local-dev-client" \
node server.mjs
```

Open `http://localhost:4000` in your browser.
