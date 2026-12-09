"""Единый асинхронный Redis-клиент: blacklist access-токенов и индексы семейств."""

from redis.asyncio import Redis

from app.config import Settings


_redis: Redis | None = None


def get_redis() -> Redis:
    global _redis
    if _redis is None:
        settings = Settings()
        _redis = Redis.from_url(settings.redis_url, decode_responses=True)
    return _redis


def set_redis_client(client: Redis | None) -> None:
    """Используется тестами (fakeredis) и при перезапуске приложения."""
    global _redis
    _redis = client


async def close_redis() -> None:
    global _redis
    if _redis is not None:
        await _redis.aclose()
        _redis = None


async def blacklist_jti(jti: str, ttl_sec: int) -> None:
    ttl_sec = int(ttl_sec)
    if not jti or ttl_sec <= 0:
        return
    await get_redis().setex(f"revoked:{jti}", ttl_sec, "1")


async def is_blacklisted(jti: str) -> bool:
    if not jti:
        return False
    return bool(await get_redis().exists(f"revoked:{jti}"))


async def register_family_jti(family_id: str, jti: str, ttl_sec: int) -> None:
    """Помним jti access-токенов семейства, чтобы отозвать их пачкой."""
    if not family_id or not jti:
        return
    ttl_sec = int(ttl_sec)
    if ttl_sec <= 0:
        return

    client = get_redis()
    key = f"family_jti:{family_id}"
    pipe = client.pipeline()
    pipe.sadd(key, jti)
    pipe.expire(key, ttl_sec)
    await pipe.execute()


async def blacklist_family_jtis(family_id: str, ttl_sec: int | None = None) -> int:
    if not family_id:
        return 0

    if ttl_sec is None:
        ttl_sec = Settings().access_token_ttl_sec

    jtis = await get_redis().smembers(f"family_jti:{family_id}")
    count = 0
    for jti in jtis:
        await blacklist_jti(jti, ttl_sec)
        count += 1
    return count
