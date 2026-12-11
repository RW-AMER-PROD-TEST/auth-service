from fastapi import Depends, FastAPI, Form, Header, HTTPException, status

from app.config import get_settings
from app.keys import KeyRing, load_or_generate
from app.oidc import discovery_document
from app.sessions import RefreshTokenReused, SessionStore
from app.tokens import InvalidToken, TokenIssuer
from app.users import UserStore

settings = get_settings()
keyring = KeyRing(load_or_generate(settings.signing_key_path))
issuer = TokenIssuer(settings, keyring)
sessions = SessionStore(settings.refresh_token_ttl)
users = UserStore(settings.max_login_attempts)
if settings.seed_users_path:
    users.load_file(settings.seed_users_path)

app = FastAPI(title="auth-service")


def _token_response(access: str, refresh: str, scope: str) -> dict:
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": settings.access_token_ttl,
        "refresh_token": refresh,
        "scope": scope,
    }


def current_claims(authorization: str = Header(default="")) -> dict:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")
    try:
        claims = issuer.verify(token)
    except InvalidToken:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    if sessions.get(claims["sid"]) is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session ended")
    return claims


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/.well-known/openid-configuration")
def openid_configuration():
    return discovery_document(settings)


@app.get("/.well-known/jwks.json")
def jwks():
    return keyring.jwks()


@app.post("/token")
def token(
    grant_type: str = Form(...),
    username: str | None = Form(None),
    password: str | None = Form(None),
    refresh_token: str | None = Form(None),
    scope: str = Form("openid profile email"),
):
    if grant_type == "password":
        if not username or not password:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_request")
        user = users.authenticate(username, password)
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid_grant")
        session = sessions.create(user.sub, scope)
        access = issuer.issue_access_token(user.sub, scope, user.roles, session.sid)
        return _token_response(access, session.current_refresh, scope)

    if grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_request")
        try:
            rotated = sessions.rotate(refresh_token)
        except RefreshTokenReused:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid_grant")
        if rotated is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid_grant")
        session, new_refresh = rotated
        user = users.get_by_sub(session.sub)
        if user is None or user.locked:
            sessions.revoke(session.sid)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid_grant")
        access = issuer.issue_access_token(user.sub, session.scope, user.roles, session.sid)
        return _token_response(access, new_refresh, session.scope)

    raise HTTPException(status.HTTP_400_BAD_REQUEST, "unsupported_grant_type")


@app.get("/userinfo")
def userinfo(claims: dict = Depends(current_claims)):
    user = users.get_by_sub(claims["sub"])
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    info = {"sub": user.sub}
    scopes = claims.get("scope", "").split()
    if "profile" in scopes:
        info["name"] = user.name
    if "email" in scopes:
        info["email"] = user.email
    return info


@app.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(claims: dict = Depends(current_claims)):
    sessions.revoke(claims["sid"])
