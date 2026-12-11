import hashlib
import time
from dataclasses import dataclass

from authlib.jose import JsonWebKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass
class SigningKey:
    kid: str
    private_pem: bytes
    public_jwk: dict
    created_at: float


def load_or_generate(path: str | None = None) -> SigningKey:
    if path:
        with open(path, "rb") as fh:
            private = serialization.load_pem_private_key(fh.read(), password=None)
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kid = hashlib.sha256(public_pem).hexdigest()[:16]
    jwk = JsonWebKey.import_key(public_pem, {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid})
    return SigningKey(kid=kid, private_pem=private_pem, public_jwk=jwk.as_dict(), created_at=time.time())


class KeyRing:
    """The active signing key, plus retired keys that can still verify tokens."""

    def __init__(self, active: SigningKey):
        self.active = active
        self.retired: list[SigningKey] = []

    def rotate(self, new_key: SigningKey, keep: int = 1) -> None:
        self.retired.insert(0, self.active)
        self.retired = self.retired[:keep]
        self.active = new_key

    def jwks(self) -> dict:
        return {"keys": [k.public_jwk for k in [self.active, *self.retired]]}
