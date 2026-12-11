import pytest
from fastapi.testclient import TestClient

from app import main

PASSWORD = "correct-horse"


@pytest.fixture
def client():
    main.users.clear()
    main.users.add("u-1001", "alice@example.com", "Alice Example", PASSWORD, roles=["admin"])
    return TestClient(main.app)


def login(client, password=PASSWORD, scope="openid profile email"):
    return client.post(
        "/token",
        data={"grant_type": "password", "username": "alice@example.com", "password": password, "scope": scope},
    )
