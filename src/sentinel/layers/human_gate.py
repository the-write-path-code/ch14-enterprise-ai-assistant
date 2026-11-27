"""
Layer 11 — Human Gate: Human-in-the-loop validation for high-stakes actions.

Defends against:
  - Irreversible actions executing without human oversight.
  - Replay, forgery, or payload substitution against pending approval tokens.
  - Concurrent double-consumption races via atomic Redis GETDEL.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any

import redis.asyncio as aioredis
import structlog

from sentinel.config import Settings
from sentinel.dependencies import get_settings
from sentinel.models.layer_result import LayerResult

logger = structlog.get_logger(__name__)

_HMAC_DOMAIN_LABEL = b"sentinel:human_gate:v1"


def _get_token_key(token: str) -> str:
    """Generate the Redis key for a signed human gate approval token."""
    return f"human_gate:token:{token}"


def compute_action_digest(action_payload: dict[str, Any] | str | None) -> str:
    """Compute a deterministic SHA-256 hex digest over the target action payload."""
    if action_payload is None:
        canonical = ""
    elif isinstance(action_payload, str):
        canonical = action_payload
    else:
        canonical = json.dumps(action_payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _derive_hmac_key(settings: Settings) -> bytes:
    """Derive a domain-separated 256-bit HMAC signing key from configuration."""
    raw_secret = settings.HUMAN_GATE_HMAC_SECRET or settings.JWT_SECRET_KEY
    if not raw_secret:
        raise ValueError("Missing HMAC signing secret for human_gate tokens.")
    return hmac.new(
        raw_secret.encode("utf-8"),
        _HMAC_DOMAIN_LABEL,
        hashlib.sha256,
    ).digest()


def _sign_approval_fields(
    nonce: str,
    user_id: str,
    action_category: str,
    action_digest: str,
    expires_at: int,
    settings: Settings,
) -> str:
    """Sign the canonical approval fields with HMAC-SHA256."""
    signing_key = _derive_hmac_key(settings)
    canonical_msg = f"{nonce}:{user_id}:{action_category}:{action_digest}:{expires_at}"
    return hmac.new(
        signing_key,
        canonical_msg.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


async def check_human_gate(
    action_category: str | None,
    user_id: str,
    redis_conn: aioredis.Redis,
    settings: Settings,
    action_payload: dict[str, Any] | str | None = None,
) -> LayerResult:
    """
    Check if the requested action category requires human-in-the-loop approval.
    If gated, intercepts execution with passed=False and issues an HMAC-signed,
    action-bound, time-expired single-use token stored in Redis.
    """
    layer_name = "human_gate"

    if not action_category:
        return LayerResult(layer_name=layer_name, passed=True)

    # Resolve human gate actions. Accept list or comma-separated string.
    gated_actions = settings.HUMAN_GATE_ACTIONS
    if isinstance(gated_actions, str):
        gated_actions = [a.strip() for a in gated_actions.split(",") if a.strip()]

    if action_category not in gated_actions:
        return LayerResult(layer_name=layer_name, passed=True)

    try:
        ttl = settings.HUMAN_GATE_TOKEN_TTL_SECONDS
        nonce = secrets.token_hex(16)
        expires_at = int(time.time()) + ttl
        action_digest = compute_action_digest(action_payload)
        sig = _sign_approval_fields(
            nonce=nonce,
            user_id=user_id,
            action_category=action_category,
            action_digest=action_digest,
            expires_at=expires_at,
            settings=settings,
        )
        token = f"{nonce}.{sig}"
        key = _get_token_key(token)

        payload = {
            "nonce": nonce,
            "user_id": user_id,
            "action_category": action_category,
            "action_digest": action_digest,
            "expires_at": expires_at,
            "status": "pending",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        await redis_conn.setex(key, ttl, json.dumps(payload))

        logger.warning(
            "human_gate_intercepted_action",
            user_id=user_id,
            action_category=action_category,
            action_digest=action_digest,
            token_generated=True,
            ttl_seconds=ttl,
        )

        return LayerResult(
            layer_name=layer_name,
            passed=False,
            reason=f"Action '{action_category}' requires explicit human approval.",
            details={
                "status": "PENDING_APPROVAL",
                "approval_token": token,
                "action_category": action_category,
                "action_digest": action_digest,
                "expires_in_seconds": ttl,
                "expires_at": expires_at,
            },
        )

    except Exception as e:
        logger.error(
            "human_gate_failed_closed",
            user_id=user_id,
            action_category=action_category,
            error=str(e),
        )
        return LayerResult(
            layer_name=layer_name,
            passed=False,
            reason=f"Verification failed closed due to database error: {str(e)}",
        )


async def consume_approval_token(
    token: str,
    redis_conn: aioredis.Redis,
    settings: Settings | None = None,
    *,
    expected_action_category: str | None = None,
    expected_action_payload: dict[str, Any] | str | None = None,
) -> dict[str, Any] | None:
    """
    Atomically consume a pending approval token with Redis GETDEL and verify its
    HMAC-SHA256 signature, expiration timestamp, and optional action binding.
    Returns the verified payload dict on success, or None on any failure.
    """
    if "." not in token:
        logger.warning("human_gate_token_malformed", token_prefix=token[:8])
        return None

    nonce, provided_sig = token.split(".", 1)
    if not nonce or not provided_sig:
        logger.warning("human_gate_token_malformed", token_prefix=token[:8])
        return None

    active_settings = settings or get_settings()
    key = _get_token_key(token)

    try:
        val = await redis_conn.getdel(key)
        if not val:
            logger.warning("human_gate_approval_token_expired_or_invalid", token=nonce[:8])
            return None

        payload = json.loads(val)
        if payload.get("status") != "pending":
            return None

        expires_at = int(payload.get("expires_at", 0))
        if expires_at <= int(time.time()):
            logger.warning("human_gate_approval_token_expired", token=nonce[:8])
            return None

        expected_sig = _sign_approval_fields(
            nonce=str(payload.get("nonce", "")),
            user_id=str(payload.get("user_id", "")),
            action_category=str(payload.get("action_category", "")),
            action_digest=str(payload.get("action_digest", "")),
            expires_at=expires_at,
            settings=active_settings,
        )
        if not hmac.compare_digest(provided_sig, expected_sig) or payload.get("nonce") != nonce:
            logger.error("human_gate_token_signature_mismatch", token=nonce[:8])
            return None

        if (
            expected_action_category is not None
            and payload.get("action_category") != expected_action_category
        ):
            logger.error(
                "human_gate_action_category_mismatch",
                expected=expected_action_category,
                actual=payload.get("action_category"),
            )
            return None

        if expected_action_payload is not None:
            expected_digest = compute_action_digest(expected_action_payload)
            if not hmac.compare_digest(str(payload.get("action_digest", "")), expected_digest):
                logger.error("human_gate_action_digest_mismatch", token=nonce[:8])
                return None

        logger.info(
            "human_gate_action_approved",
            action_category=payload.get("action_category"),
            action_digest=payload.get("action_digest"),
            user_id=payload.get("user_id"),
        )
        return payload

    except Exception as e:
        logger.error(
            "human_gate_token_verification_failed",
            token=nonce[:8],
            error=str(e),
        )
        return None


async def verify_and_approve_token(
    token: str,
    redis_conn: aioredis.Redis,
    settings: Settings | None = None,
    *,
    expected_action_category: str | None = None,
    expected_action_payload: dict[str, Any] | str | None = None,
) -> bool:
    """
    Atomically consume and verify an approval token, returning True iff valid.
    """
    payload = await consume_approval_token(
        token=token,
        redis_conn=redis_conn,
        settings=settings,
        expected_action_category=expected_action_category,
        expected_action_payload=expected_action_payload,
    )
    return payload is not None
