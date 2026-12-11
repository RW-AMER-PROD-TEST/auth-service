import hashlib
import hmac
import os
from dataclasses import dataclass, field


@dataclass
class User:
    sub: str
    email: str
    name: str
    password_hash: bytes
    salt: bytes
    roles: list[str] = field(default_factory=list)
    failed_logins: int = 0
    locked: bool = False


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return digest, salt


class UserStore:
    def __init__(self, max_attempts: int = 5):
        self._by_email: dict[str, User] = {}
        self._max_attempts = max_attempts

    def add(self, sub: str, email: str, name: str, password: str, roles: list[str] | None = None) -> User:
        digest, salt = hash_password(password)
        user = User(sub=sub, email=email.lower(), name=name, password_hash=digest, salt=salt, roles=roles or [])
        self._by_email[user.email] = user
        return user

    def clear(self) -> None:
        self._by_email.clear()

    def get_by_sub(self, sub: str) -> User | None:
        return next((u for u in self._by_email.values() if u.sub == sub), None)

    def authenticate(self, email: str, password: str) -> User | None:
        user = self._by_email.get(email.lower())
        if user is None or user.locked:
            return None
        digest, _ = hash_password(password, user.salt)
        if hmac.compare_digest(digest, user.password_hash):
            user.failed_logins = 0
            return user
        user.failed_logins += 1
        if user.failed_logins >= self._max_attempts:
            user.locked = True
        return None
