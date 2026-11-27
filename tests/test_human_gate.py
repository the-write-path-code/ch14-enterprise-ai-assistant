"""
Tests for Layer 11 — Human Gate.

Chapter 14 — Human Gate: HMAC-Signed Action-Bound Single-Use Verification.
"""

from __future__ import annotations

import asyncio
import json

import pytest
import redis.asyncio as aioredis

from sentinel.config import Settings
from sentinel.layers.human_gate import (
    check_human_gate,
    compute_action_digest,
    verify_and_approve_token,
)


@pytest.mark.asyncio
async def test_human_gate_happy_path(
    mock_redis: aioredis.Redis,
    test_settings: Settings,
) -> None:
    """
    Happy path: A request with no high-stakes action category passes through
    without creating a gate.
    """
    result_none = await check_human_gate(
        action_category=None,
        user_id="user_123",
        redis_conn=mock_redis,
        settings=test_settings,
    )
    assert result_none.passed is True

    result_not_gated = await check_human_gate(
        action_category="read_public_data",
        user_id="user_123",
        redis_conn=mock_redis,
        settings=test_settings,
    )
    assert result_not_gated.passed is True


@pytest.mark.asyncio
async def test_human_gate_intercept_action(
    mock_redis: aioredis.Redis,
    test_settings: Settings,
) -> None:
    """
    Attack scenario: A request triggering a gated action (e.g., data_deletion)
    is intercepted, returning passed=False, status=PENDING_APPROVAL, and an
    HMAC-signed <nonce>.<sig> token bound to the canonical action digest.
    """
    target_payload = {"record_id": "cust_9941", "table": "customers"}
    result = await check_human_gate(
        action_category="data_deletion",
        user_id="user_123",
        redis_conn=mock_redis,
        settings=test_settings,
        action_payload=target_payload,
    )

    assert result.passed is False
    assert "requires explicit human approval" in result.reason
    assert result.details["status"] == "PENDING_APPROVAL"
    assert result.details["action_category"] == "data_deletion"
    assert result.details["action_digest"] == compute_action_digest(target_payload)

    token = result.details["approval_token"]
    nonce_hex, sig_hex = token.split(".", 1)
    assert len(nonce_hex) == 32  # 16-byte nonce in hex
    assert len(sig_hex) == 64    # SHA-256 HMAC in hex


@pytest.mark.asyncio
async def test_human_gate_token_lifecycle_and_expiration(
    mock_redis: aioredis.Redis,
    test_settings: Settings,
) -> None:
    """
    Edge case:
    1. A generated token can be verified and atomically consumed once.
    2. Reusing the consumed token returns False.
    3. Non-existent or malformed tokens return False.
    """
    payload = {"policy_id": "ret_2026", "new_ttl_days": 30}
    result = await check_human_gate(
        action_category="policy_change",
        user_id="admin_user",
        redis_conn=mock_redis,
        settings=test_settings,
        action_payload=payload,
    )
    assert result.passed is False
    token = result.details["approval_token"]

    approved = await verify_and_approve_token(
        token,
        mock_redis,
        settings=test_settings,
        expected_action_category="policy_change",
        expected_action_payload=payload,
    )
    assert approved is True

    re_approved = await verify_and_approve_token(token, mock_redis, settings=test_settings)
    assert re_approved is False

    assert await verify_and_approve_token("unsigned_raw_token", mock_redis, settings=test_settings) is False
    assert await verify_and_approve_token("deadbeef.0000", mock_redis, settings=test_settings) is False


@pytest.mark.asyncio
async def test_human_gate_rejects_payload_substitution_and_tampering(
    mock_redis: aioredis.Redis,
    test_settings: Settings,
) -> None:
    """
    Security boundary:
    1. Token bound to cart total_cents=2000 cannot approve total_cents=40000.
    2. Mutating the stored Redis payload invalidates the HMAC signature.
    """
    cart_v1 = {"checkout_id": "chk_01", "expected_version": 2, "total_cents": 2000}
    gate_res = await check_human_gate(
        action_category="financial_approval",
        user_id="buyer_01",
        redis_conn=mock_redis,
        settings=test_settings,
        action_payload=cart_v1,
    )
    token_v1 = gate_res.details["approval_token"]

    # Attempt to spend token_v1 on a mutated cart total -> rejected (and consumed)
    cart_tampered = {"checkout_id": "chk_01", "expected_version": 2, "total_cents": 40000}
    approved_wrong_payload = await verify_and_approve_token(
        token_v1,
        mock_redis,
        settings=test_settings,
        expected_action_category="financial_approval",
        expected_action_payload=cart_tampered,
    )
    assert approved_wrong_payload is False

    # Issue a second token and tamper with the stored Redis JSON directly
    gate_res_2 = await check_human_gate(
        action_category="data_deletion",
        user_id="buyer_01",
        redis_conn=mock_redis,
        settings=test_settings,
        action_payload={"record_id": "r1"},
    )
    token_2 = gate_res_2.details["approval_token"]
    key_2 = f"human_gate:token:{token_2}"
    stored = json.loads(await mock_redis.get(key_2))
    stored["action_category"] = "access_grant"
    await mock_redis.setex(key_2, 3600, json.dumps(stored))

    assert await verify_and_approve_token(token_2, mock_redis, settings=test_settings) is False


@pytest.mark.asyncio
async def test_human_gate_atomic_single_use_under_concurrency(
    mock_redis: aioredis.Redis,
    test_settings: Settings,
) -> None:
    """
    Concurrency race: 10 concurrent callers attempting to consume the same valid
    token via GETDEL must result in strictly 1 True and 9 False outcomes.
    """
    payload = {"checkout_id": "chk_race", "expected_version": 1, "total_cents": 5000}
    gate_res = await check_human_gate(
        action_category="financial_approval",
        user_id="buyer_race",
        redis_conn=mock_redis,
        settings=test_settings,
        action_payload=payload,
    )
    token = gate_res.details["approval_token"]

    outcomes = await asyncio.gather(
        *[
            verify_and_approve_token(
                token,
                mock_redis,
                settings=test_settings,
                expected_action_category="financial_approval",
                expected_action_payload=payload,
            )
            for _ in range(10)
        ]
    )
    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 9
