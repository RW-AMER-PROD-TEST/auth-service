import json

import pytest

from app.config import Settings
from app.keys import KeyRing, load_or_generate
from app.tokens import InvalidToken, TokenIssuer
from app.users import UserStore


def make_issuer(**overrides):
    return TokenIssuer(Settings(**overrides), KeyRing(load_or_generate()))


def test_roundtrip():
    issuer = make_issuer()
    claims = issuer.verify(issuer.issue_access_token("u-1", "openid", ["reader"], "sid-1"))
    assert claims["sub"] == "u-1"
    assert claims["roles"] == ["reader"]


def test_expired_token_rejected():
    issuer = make_issuer(access_token_ttl=-10)
    with pytest.raises(InvalidToken):
        issuer.verify(issuer.issue_access_token("u-1", "openid", [], "sid-1"))


def test_wrong_audience_rejected():
    issuer = make_issuer()
    token = issuer.issue_access_token("u-1", "openid", [], "sid-1")
    other = TokenIssuer(Settings(audience="someone-else"), issuer.keyring)
    with pytest.raises(InvalidToken):
        other.verify(token)


def test_user_store_loads_seed_file(tmp_path):
    seed = tmp_path / "users.json"
    seed.write_text(json.dumps([{"sub": "u-9", "email": "Bob@Example.com", "name": "Bob", "password": "pw-123"}]))
    store = UserStore()
    assert store.load_file(str(seed)) == 1
    assert store.authenticate("bob@example.com", "pw-123").sub == "u-9"


def test_retired_key_still_verifies_after_rotation():
    issuer = make_issuer()
    token = issuer.issue_access_token("u-1", "openid", [], "sid-1")
    issuer.keyring.rotate(load_or_generate())
    assert issuer.verify(token)["sub"] == "u-1"
