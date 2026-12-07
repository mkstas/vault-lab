from fastapi import Request
from fastapi.responses import JSONResponse


class OAuthError(Exception):
    """Ошибка в формате RFC 6749: {"error": ..., "error_description": ...}."""

    def __init__(self, error: str, description: str = "", status_code: int = 400):
        super().__init__(description or error)
        self.error = error
        self.description = description
        self.status_code = status_code

    def to_dict(self) -> dict:
        body = {"error": self.error}
        if self.description:
            body["error_description"] = self.description
        return body


async def oauth_error_handler(request: Request, exc: OAuthError) -> JSONResponse:
    headers = {}
    if exc.error == "invalid_client":
        headers["WWW-Authenticate"] = 'Basic realm="vault"'
    return JSONResponse(
        status_code=exc.status_code,
        content=exc.to_dict(),
        headers=headers,
    )
