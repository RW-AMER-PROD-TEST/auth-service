# auth-service: design

Status: implemented (v1.1). Owner: platform team.

## 1. Problem

Internal services need one place to log users in and hand out short-lived,
verifiable access tokens. Each service must be able to check a token on its
own, without calling auth-service on every request.

## 2. Goals and non-goals

Goals
- Issue signed JWT access tokens (RS256) that any service can verify using the public JWKS.
- Keep access tokens short-lived (15 min). Use refresh tokens for long sessions (14 days).
- Detect stolen refresh tokens and shut the session down.
- Publish standard OIDC discovery so off-the-shelf client libraries work.

Non-goals (for v1)
- Authorization code flow with PKCE and a hosted login page. Planned for v2.
- Social login or federation with external IdPs.
- Persistent storage. v1 keeps users and sessions in memory (see section 8).

## 3. Shape of the solution

One FastAPI process with five small modules. Each has one job:

| Module | Job |
|---|---|
| `app/config.py` | Reads settings from environment variables |
| `app/keys.py` | Loads or generates the RSA signing key; publishes JWKS; supports key rotation |
| `app/tokens.py` | Signs and verifies access tokens |
| `app/sessions.py` | Tracks sessions and single-use refresh tokens |
| `app/users.py` | Stores users, checks passwords, locks accounts after repeated failures |
| `app/oidc.py` | Builds the OIDC discovery document |
| `app/main.py` | HTTP endpoints; wires the modules together |

```mermaid
flowchart LR
    C[Client] -->|POST /token| M[main.py]
    M --> U[users.py]
    M --> S[sessions.py]
    M --> T[tokens.py]
    T --> K[keys.py]
    API[Other services] -->|GET /.well-known/jwks.json| M
    API -.verify JWT locally.-> API
```

## 4. Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | Liveness probe |
| GET | `/.well-known/openid-configuration` | OIDC discovery |
| GET | `/.well-known/jwks.json` | Public keys for verifying tokens |
| POST | `/token` | `grant_type=password` or `grant_type=refresh_token` |
| GET | `/userinfo` | Claims about the logged-in user, filtered by scope |
| POST | `/logout` | Ends the session tied to the access token |

## 5. Data flow

### 5.1 Login (password grant)

1. Client posts email and password to `/token`.
2. `users.authenticate` hashes the password with scrypt and the user's salt,
   then compares in constant time (`hmac.compare_digest`).
3. On success, `sessions.create` opens a session and makes a random refresh token.
4. `tokens.issue_access_token` signs a JWT with the active key. The JWT carries
   `sub`, `sid` (session id), `scope`, `roles`, `iss`, `aud`, `exp` and `jti`.
5. Response: access token, refresh token, `expires_in`.

### 5.2 Refresh with rotation

1. Client posts its refresh token.
2. `sessions.rotate` marks that token as used and returns a new one.
3. A new access token is issued for the same session.

If a refresh token that was **already used** shows up again, someone else has
a copy. The store revokes the whole session, so both the thief's and the real
user's tokens stop working. The user logs in again. This follows the
OAuth 2.0 Security Best Current Practice (refresh token rotation).

### 5.3 Calling a protected endpoint

1. Client sends `Authorization: Bearer <jwt>`.
2. `tokens.verify` checks signature, issuer, audience and expiry against the JWKS.
3. `main.current_claims` also checks the session is still alive. This is how
   `/logout` takes effect before the access token expires.

Other services only do step 2. They accept that a logged-out token stays
valid for up to 15 minutes. That is the trade-off for not calling
auth-service on every request.

## 6. Key management

- Production loads the private key from `AUTH_SIGNING_KEY_PATH` (mounted secret).
  Without it, the service makes a fresh key at startup. That is fine for tests
  and local runs only, because every restart invalidates all tokens.
- `kid` is the first 16 hex chars of the SHA-256 of the public key, so the
  same key always gets the same id.
- `KeyRing.rotate` makes a new key active and keeps the previous one in JWKS,
  so tokens signed just before rotation still verify until they expire.
  Rotate at least every 90 days, and keep the old key for at least one access token TTL.

## 7. Security decisions

| Risk | Mitigation |
|---|---|
| Password guessing | scrypt (n=2^14, r=8, p=1); account locks after `AUTH_MAX_LOGIN_ATTEMPTS` failures |
| Timing attacks on password check | `hmac.compare_digest` |
| Stolen refresh token | Single-use tokens with reuse detection, which revokes the session |
| Token forged with a different key or alg | Only keys from our JWKS are accepted; RS256 only |
| Token for a different API | `aud` is checked on verify |
| Long-lived leaked access token | 15 min TTL |

Known gaps: no rate limiting by IP; locked accounts need manual unlock;
the password grant is legacy and will be removed once v2 ships PKCE.

## 8. Failure modes and trade-offs

- **In-memory state.** Users and sessions live in process memory. A restart
  logs everyone out, and you cannot run more than one replica. Simple, but
  will not scale. v2 moves sessions to Redis and users to Postgres.
- **auth-service down.** No new logins or refreshes. Existing access tokens
  keep working until they expire, because services verify them locally using
  cached JWKS. So an outage shows up to users after at most 15 minutes.
- **Key loss.** If the signing key secret is lost, all tokens become
  unverifiable and every user must log in again.

## 9. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_ISSUER` | `https://auth.example.com` | `iss` claim and base URL in discovery |
| `AUTH_AUDIENCE` | `rw-api` | `aud` claim |
| `AUTH_ACCESS_TTL` | `900` | Access token lifetime, seconds |
| `AUTH_REFRESH_TTL` | `1209600` | Session/refresh lifetime, seconds (14 days) |
| `AUTH_SIGNING_KEY_PATH` | unset | PEM private key; generated at startup if unset |
| `AUTH_MAX_LOGIN_ATTEMPTS` | `5` | Failed logins before lockout |
| `AUTH_SEED_USERS_PATH` | unset | JSON list of `{sub, email, name, password, roles}` loaded at startup. The only way to create users until v1.2 adds a user DB; keep the file out of git |

## 10. Testing

```
pip install -r requirements-dev.txt
python -m pytest
```

`tests/test_tokens.py` covers signing, expiry, audience and key rotation.
`tests/test_api.py` covers login, scope filtering, lockout, refresh rotation,
reuse detection and logout through the HTTP API.

## 11. Roadmap

- v1.2: Redis session store, multiple replicas.
- v2.0: Authorization code + PKCE, hosted login page, drop password grant.
- v2.1: ID tokens and `nonce` support for full OIDC compliance.
