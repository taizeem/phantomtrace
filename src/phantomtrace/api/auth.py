"""A single shared token, compared in constant time."""

import secrets

from fastapi import HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from phantomtrace.config import Settings

MIN_TOKEN_LENGTH = 32
_bearer = HTTPBearer(auto_error=False)


def token_matches(settings: Settings, supplied: str) -> bool:
    expected = settings.api_token
    if expected is None:
        return False
    # compare_digest takes the same time wherever the first difference is.
    return secrets.compare_digest(
        supplied.encode(), expected.get_secret_value().encode()
    )


def require_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(_bearer),  # noqa: B008
) -> None:
    settings: Settings = request.app.state.settings
    if credentials is None or not token_matches(settings, credentials.credentials):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "missing or invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
