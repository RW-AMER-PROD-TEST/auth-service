import secrets
import threading
import time
from dataclasses import dataclass, field


class RefreshTokenReused(Exception):
    """A refresh token was presented after it had already been rotated."""


@dataclass
class Session:
    sid: str
    sub: str
    scope: str
    created_at: float
    expires_at: float
    current_refresh: str
    used_refresh: set[str] = field(default_factory=set)
    revoked: bool = False


class SessionStore:
    """In-memory sessions with single-use refresh tokens.

    Presenting a refresh token that was already rotated means it leaked,
    so the whole session is revoked (OAuth 2.0 Security BCP, section 4.14).
    """

    def __init__(self, refresh_ttl: int):
        self._refresh_ttl = refresh_ttl
        self._sessions: dict[str, Session] = {}
        self._by_refresh: dict[str, str] = {}
        self._lock = threading.Lock()

    def create(self, sub: str, scope: str) -> Session:
        now = time.time()
        refresh = secrets.token_urlsafe(32)
        session = Session(
            sid=secrets.token_hex(8),
            sub=sub,
            scope=scope,
            created_at=now,
            expires_at=now + self._refresh_ttl,
            current_refresh=refresh,
        )
        with self._lock:
            self._sessions[session.sid] = session
            self._by_refresh[refresh] = session.sid
        return session

    def get(self, sid: str) -> Session | None:
        session = self._sessions.get(sid)
        if session is None or session.revoked or session.expires_at < time.time():
            return None
        return session

    def rotate(self, refresh_token: str) -> tuple[Session, str] | None:
        with self._lock:
            sid = self._by_refresh.get(refresh_token)
            if sid is None:
                return None
            session = self._sessions[sid]
            if session.revoked or session.expires_at < time.time():
                return None
            if refresh_token in session.used_refresh:
                session.revoked = True
                raise RefreshTokenReused(sid)
            session.used_refresh.add(refresh_token)
            new_refresh = secrets.token_urlsafe(32)
            session.current_refresh = new_refresh
            self._by_refresh[new_refresh] = sid
            return session, new_refresh

    def revoke(self, sid: str) -> bool:
        with self._lock:
            session = self._sessions.get(sid)
            if session is None:
                return False
            session.revoked = True
            return True
