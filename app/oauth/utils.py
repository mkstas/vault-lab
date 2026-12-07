from fastapi import Request

from app.models.o_auth_client import OAuthClient
from app.oauth.errors import OAuthError


SUPPORTED_GRANTS = (
    "password",
    "authorization_code",
    "refresh_token",
    "client_credentials",
)

SUPPORTED_SCOPES = ("openid", "profile", "email", "offline_access")


def parse_scopes(scope: str | None) -> list[str]:
    if not scope:
        return []
    return [part for part in scope.replace(",", " ").split() if part]


def resolve_scopes(client: OAuthClient, scope: str | None, *, fallback_to_allowed: bool = True) -> list[str]:
    requested = parse_scopes(scope)
    allowed = list(client.scopes or [])

    if not requested and fallback_to_allowed:
        requested = allowed

    if not requested:
        raise OAuthError("invalid_scope", "At least one scope is required")

    unknown = [item for item in requested if item not in allowed]
    if unknown:
        raise OAuthError(
            "invalid_scope",
            f"Scopes not allowed for this client: {' '.join(unknown)}",
        )

    return requested


def request_meta(request: Request) -> tuple[str | None, str | None]:
    ip = request.client.host if request.client else None
    return ip, request.headers.get("user-agent")


def add_query_params(url: str, params: dict[str, str]) -> str:
    from urllib.parse import urlencode, urlsplit, urlunsplit

    parts = urlsplit(url)
    query = parts.query
    extra = urlencode(params)
    query = f"{query}&{extra}" if query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
