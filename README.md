# auth-service

Sample repository for workload UI testing.

OIDC-style authentication and session service. Issues RS256 JWT access
tokens, rotates refresh tokens with reuse detection, and publishes JWKS so
other services can verify tokens locally. See [docs/DESIGN.md](docs/DESIGN.md).

## Run

```
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## Test

```
pip install -r requirements-dev.txt
python -m pytest
```

## Status

Stable. See releases for the current version.
