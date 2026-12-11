import os
from dataclasses import dataclass, field


def _env_int(name: str, default: int) -> int:
    return int(os.getenv(name, str(default)))


@dataclass(frozen=True)
class Settings:
    issuer: str = field(default_factory=lambda: os.getenv("AUTH_ISSUER", "https://auth.example.com"))
    audience: str = field(default_factory=lambda: os.getenv("AUTH_AUDIENCE", "rw-api"))
    access_token_ttl: int = field(default_factory=lambda: _env_int("AUTH_ACCESS_TTL", 900))
    refresh_token_ttl: int = field(default_factory=lambda: _env_int("AUTH_REFRESH_TTL", 1209600))
    signing_key_path: str | None = field(default_factory=lambda: os.getenv("AUTH_SIGNING_KEY_PATH"))
    max_login_attempts: int = field(default_factory=lambda: _env_int("AUTH_MAX_LOGIN_ATTEMPTS", 5))
    seed_users_path: str | None = field(default_factory=lambda: os.getenv("AUTH_SEED_USERS_PATH"))


def get_settings() -> Settings:
    return Settings()
