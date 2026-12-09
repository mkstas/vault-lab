import pytest

from app.redis_client import (
    blacklist_family_jtis,
    blacklist_jti,
    is_blacklisted,
    register_family_jti,
)


@pytest.mark.asyncio
async def test_blacklist_jti_has_ttl(fake_redis):
    assert await is_blacklisted("access-jti") is False

    await blacklist_jti("access-jti", 60)

    assert await is_blacklisted("access-jti") is True
    ttl = await fake_redis.ttl("revoked:access-jti")
    assert 0 < ttl <= 60


@pytest.mark.asyncio
async def test_blacklist_family_revokes_all_access_tokens(fake_redis):
    await register_family_jti("family-1", "jti-1", 60)
    await register_family_jti("family-1", "jti-2", 60)

    count = await blacklist_family_jtis("family-1", ttl_sec=60)

    assert count == 2
    assert await is_blacklisted("jti-1") is True
    assert await is_blacklisted("jti-2") is True
