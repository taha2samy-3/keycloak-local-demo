import http from "node:http";
import crypto from "node:crypto";
import { URL } from "node:url";

const PORT = Number(process.env.PORT || 4000);
const ISSUER = (process.env.KEYCLOAK_ISSUER || "").replace(/\/+$/, "");
const CLIENT_ID = process.env.KEYCLOAK_CLIENT_ID || "";
const SCOPES = process.env.KEYCLOAK_SCOPES || "openid profile email";
const REDIRECT_URI = process.env.REDIRECT_URI || `http://localhost:${PORT}/callback`;

if (!ISSUER || !CLIENT_ID) {
  console.error(
    "Missing required environment variables: KEYCLOAK_ISSUER and KEYCLOAK_CLIENT_ID.\n" +
      "Copy .env.example to .env and run: node --env-file=.env server.mjs"
  );
  process.exit(1);
}

const REALM = ISSUER.split("/realms/")[1]?.split("/")[0] || "unknown";
const AUTH_URL = `${ISSUER}/protocol/openid-connect/auth`;
const TOKEN_URL = `${ISSUER}/protocol/openid-connect/token`;
const JWKS_URL = `${ISSUER}/protocol/openid-connect/certs`;
const LOGOUT_URL = `${ISSUER}/protocol/openid-connect/logout`;

// In-memory PKCE state store & session store (for local dev demo only)
const pendingStates = new Map();
const sessions = new Map();
let cachedJwks = null;

function b64url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function decodeJwtPart(part) {
  const pad = "=".repeat((4 - (part.length % 4)) % 4);
  return JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/") + pad, "base64").toString("utf8"));
}

async function getJwks() {
  if (!cachedJwks) {
    const res = await fetch(JWKS_URL);
    if (!res.ok) throw new Error(`Failed to fetch JWKS (${res.status})`);
    cachedJwks = await res.json();
  }
  return cachedJwks;
}

async function verifyJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid JWT format");
  const header = decodeJwtPart(parts[0]);
  const payload = decodeJwtPart(parts[1]);

  if (payload.iss !== ISSUER) throw new Error(`Issuer mismatch: ${payload.iss}`);
  if (payload.exp && Date.now() / 1000 > payload.exp) throw new Error("Token expired");

  let jwks = await getJwks();
  let jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    cachedJwks = null;
    jwks = await getJwks();
    jwk = jwks.keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) throw new Error(`Key ${header.kid} not found in JWKS`);

  const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const algMap = { RS256: "RSA-SHA256", RS384: "RSA-SHA384", RS512: "RSA-SHA512" };
  const sigAlg = algMap[header.alg] || "RSA-SHA256";
  const sig = Buffer.from(parts[2].replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const ok = crypto.verify(sigAlg, Buffer.from(`${parts[0]}.${parts[1]}`), pubKey, sig);
  if (!ok) throw new Error("Invalid JWT signature");
  return { header, payload };
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach((c) => {
    const [k, ...v] = c.trim().split("=");
    if (k) out[k] = decodeURIComponent(v.join("="));
  });
  return out;
}

function renderHtml(session, errorMsg = "") {
  const userJson = session ? escapeHtml(JSON.stringify(session.claims, null, 2)) : "";
  const traceHtml = session
    ? session.trace.map((t, i) => `<li><strong>Step ${i + 1}:</strong> ${t}</li>`).join("")
    : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Keycloak Local Dev — OIDC PKCE + JWKS Demo</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #e2e8f0; margin: 0; padding: 32px; }
    .wrap { max-width: 860px; margin: 0 auto; }
    .card { background: #131a2e; border: 1px solid #263150; border-radius: 12px; padding: 24px; margin-bottom: 20px; }
    h1 { margin: 0 0 8px; font-size: 22px; color: #fff; }
    h2 { margin: 0 0 12px; font-size: 16px; color: #93c5fd; }
    p { color: #94a3b8; line-height: 1.5; }
    .btn { display: inline-block; background: #2563eb; color: #fff; padding: 10px 18px; border-radius: 8px; text-decoration: none; font-weight: 600; border: 0; cursor: pointer; margin-right: 10px; }
    .btn.sec { background: #334155; }
    .btn.danger { background: #dc2626; }
    pre { background: #090d1a; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; overflow-x: auto; font-size: 12.5px; color: #a5f3fc; }
    .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #065f46; color: #6ee7b7; }
    .err { background: #450a0a; border: 1px solid #991b1b; color: #fecaca; padding: 12px; border-radius: 8px; margin-bottom: 16px; }
    ul { padding-left: 20px; color: #cbd5e1; line-height: 1.7; }
    code { color: #fde68a; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Keycloak Local Dev — Frontend + Backend OIDC PKCE Demo</h1>
      <p>Realm: <code>${escapeHtml(REALM)}</code> &nbsp;|&nbsp; Client: <code>${escapeHtml(CLIENT_ID)}</code> &nbsp;|&nbsp; Redirect URI: <code>${escapeHtml(REDIRECT_URI)}</code></p>
      ${errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : ""}
      ${
        !session
          ? `<a class="btn" href="/login">Sign in with Keycloak (PKCE Redirect)</a>`
          : `<span class="badge">Authenticated &amp; Verified via JWKS</span>
             <div style="margin-top:16px;">
               <button class="btn" onclick="callApi()">Call Protected Backend GET /api/me</button>
               <a class="btn danger" href="/logout">Sign Out (Keycloak SSO Logout)</a>
             </div>`
      }
    </div>

    ${
      session
        ? `<div class="card">
             <h2>Redirect &amp; Verification Trace</h2>
             <ul>${traceHtml}</ul>
           </div>
           <div class="card">
             <h2>Backend Protected API Response (<code>GET /api/me</code> with <code>Authorization: Bearer</code>)</h2>
             <pre id="api-out">Click "Call Protected Backend GET /api/me" above to test Bearer JWT verification on the backend.</pre>
           </div>
           <div class="card">
             <h2>Verified JWT Claims (<code>access_token</code>)</h2>
             <pre>${userJson}</pre>
           </div>
           <script>
             async function callApi() {
               const out = document.getElementById("api-out");
               out.textContent = "Calling GET /api/me with Authorization: Bearer <access_token>...";
               const res = await fetch("/api/me", {
                 headers: { "Authorization": "Bearer " + ${JSON.stringify(session.access_token)} }
               });
               const data = await res.json();
               out.textContent = "HTTP " + res.status + "\\n" + JSON.stringify(data, null, 2);
             }
           </script>`
        : ""
    }
  </div>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    const cookies = parseCookies(req);
    const session = cookies.sid ? sessions.get(cookies.sid) : null;

    if (url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderHtml(session));
      return;
    }

    if (url.pathname === "/login") {
      const state = b64url(crypto.randomBytes(16));
      const verifier = b64url(crypto.randomBytes(32));
      const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
      pendingStates.set(state, { verifier, createdAt: Date.now() });

      const authRedirect = new URL(AUTH_URL);
      authRedirect.searchParams.set("client_id", CLIENT_ID);
      authRedirect.searchParams.set("response_type", "code");
      authRedirect.searchParams.set("scope", SCOPES);
      authRedirect.searchParams.set("redirect_uri", REDIRECT_URI);
      authRedirect.searchParams.set("state", state);
      authRedirect.searchParams.set("code_challenge", challenge);
      authRedirect.searchParams.set("code_challenge_method", "S256");

      res.writeHead(302, { Location: authRedirect.toString() });
      res.end();
      return;
    }

    if (url.pathname === "/callback") {
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const err = url.searchParams.get("error_description") || url.searchParams.get("error");
      if (err) {
        res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderHtml(null, `Keycloak returned error: ${err}`));
        return;
      }
      const pending = state ? pendingStates.get(state) : null;
      if (!code || !pending) {
        res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderHtml(null, "Invalid or expired OIDC state / authorization code."));
        return;
      }
      pendingStates.delete(state);

      const body = new URLSearchParams({
        grant_type: "authorization_code",
        client_id: CLIENT_ID,
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: pending.verifier,
      });

      const tokenRes = await fetch(TOKEN_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      const tokens = await tokenRes.json();
      if (!tokenRes.ok || !tokens.access_token) {
        res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderHtml(null, `Token exchange failed: ${JSON.stringify(tokens)}`));
        return;
      }

      const verified = await verifyJwt(tokens.access_token);
      const sid = b64url(crypto.randomBytes(24));
      sessions.set(sid, {
        access_token: tokens.access_token,
        id_token: tokens.id_token,
        claims: verified.payload,
        trace: [
          `Frontend redirected browser → <code>${escapeHtml(AUTH_URL)}</code> (PKCE S256)`,
          `User signed in on Keycloak (<code>${escapeHtml(REALM)}</code>) → redirected back to <code>${escapeHtml(REDIRECT_URI)}?code=...</code>`,
          `Backend exchanged authorization code + PKCE verifier at <code>${escapeHtml(TOKEN_URL)}</code>`,
          `Backend verified JWT signature using live JWKS from <code>${escapeHtml(JWKS_URL)}</code> (kid: <code>${escapeHtml(verified.header.kid)}</code>)`,
        ],
      });

      res.writeHead(302, {
        "Set-Cookie": `sid=${sid}; HttpOnly; Path=/; SameSite=Lax`,
        Location: "/",
      });
      res.end();
      return;
    }

    if (url.pathname === "/api/me") {
      const auth = req.headers.authorization || "";
      if (!auth.startsWith("Bearer ")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Missing Bearer token" }));
        return;
      }
      try {
        const { payload } = await verifyJwt(auth.slice(7));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            verifiedBy: "Local Backend JWKS Guard",
            user: {
              keycloak_sub: payload.sub,
              email: payload.email,
              email_verified: payload.email_verified,
              username: payload.preferred_username,
              name: payload.name,
            },
          })
        );
      } catch (e) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: e.message }));
      }
      return;
    }

    if (url.pathname === "/logout") {
      const idToken = session?.id_token;
      if (cookies.sid) sessions.delete(cookies.sid);
      const outUrl = new URL(LOGOUT_URL);
      outUrl.searchParams.set("client_id", CLIENT_ID);
      outUrl.searchParams.set("post_logout_redirect_uri", `http://localhost:${PORT}/`);
      if (idToken) outUrl.searchParams.set("id_token_hint", idToken);
      res.writeHead(302, {
        "Set-Cookie": "sid=; HttpOnly; Path=/; Max-Age=0",
        Location: outUrl.toString(),
      });
      res.end();
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not Found");
  } catch (err) {
    res.writeHead(500, { "Content-Type": "text/plain" });
    res.end(`Server error: ${err.message}`);
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Keycloak Local Dev Demo running at http://localhost:${PORT}`);
});
