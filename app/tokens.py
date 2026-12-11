import time
import uuid

from authlib.jose import JoseError, JsonWebKey, jwt

from app.config import Settings
from app.keys import KeyRing


class InvalidToken(Exception):
    pass


class TokenIssuer:
    def __init__(self, settings: Settings, keyring: KeyRing):
        self.settings = settings
        self.keyring = keyring

    def issue_access_token(self, sub: str, scope: str, roles: list[str], sid: str) -> str:
        now = int(time.time())
        claims = {
            "iss": self.settings.issuer,
            "aud": self.settings.audience,
            "sub": sub,
            "sid": sid,
            "scope": scope,
            "roles": roles,
            "iat": now,
            "exp": now + self.settings.access_token_ttl,
            "jti": uuid.uuid4().hex,
        }
        header = {"alg": "RS256", "kid": self.keyring.active.kid, "typ": "at+jwt"}
        return jwt.encode(header, claims, self.keyring.active.private_pem).decode()

    def verify(self, token: str) -> dict:
        keyset = JsonWebKey.import_key_set(self.keyring.jwks())
        try:
            claims = jwt.decode(
                token,
                keyset,
                claims_options={
                    "iss": {"essential": True, "value": self.settings.issuer},
                    "aud": {"essential": True, "value": self.settings.audience},
                    "exp": {"essential": True},
                },
            )
            claims.validate()
        except (JoseError, ValueError) as exc:
            raise InvalidToken(str(exc)) from exc
        return dict(claims)
