from fastapi import APIRouter

from app.core.security.jwt_rsa import build_jwks


router = APIRouter()


@router.get("/.well-known/jwks.json")
async def jwks() -> dict:
    return build_jwks()
