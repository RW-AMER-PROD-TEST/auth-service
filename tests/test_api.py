from tests.conftest import login


def bearer(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def refresh(client, token):
    return client.post("/token", data={"grant_type": "refresh_token", "refresh_token": token})


def test_discovery_and_jwks(client):
    doc = client.get("/.well-known/openid-configuration").json()
    assert doc["token_endpoint"].endswith("/token")
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert keys and keys[0]["alg"] == "RS256"


def test_password_grant_and_userinfo(client):
    info = client.get("/userinfo", headers=bearer(login(client).json())).json()
    assert info == {"sub": "u-1001", "name": "Alice Example", "email": "alice@example.com"}


def test_userinfo_respects_scope(client):
    info = client.get("/userinfo", headers=bearer(login(client, scope="openid").json())).json()
    assert info == {"sub": "u-1001"}


def test_bad_password_rejected(client):
    assert login(client, password="nope").status_code == 401


def test_account_locks_after_max_attempts(client):
    for _ in range(5):
        login(client, password="nope")
    assert login(client).status_code == 401


def test_refresh_rotation_and_reuse_detection(client):
    first = login(client).json()
    second = refresh(client, first["refresh_token"])
    assert second.status_code == 200
    assert second.json()["refresh_token"] != first["refresh_token"]

    assert refresh(client, first["refresh_token"]).status_code == 401
    # Reuse revokes the whole session, so the newest token is dead too.
    assert refresh(client, second.json()["refresh_token"]).status_code == 401


def test_logout_ends_session(client):
    headers = bearer(login(client).json())
    assert client.post("/logout", headers=headers).status_code == 204
    assert client.get("/userinfo", headers=headers).status_code == 401


def test_missing_bearer(client):
    assert client.get("/userinfo").status_code == 401


def test_unsupported_grant(client):
    assert client.post("/token", data={"grant_type": "client_credentials"}).status_code == 400
