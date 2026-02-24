from __future__ import annotations

import hashlib
import json
import math
from typing import Any

API_MAJOR = 1
DONE_TTL_SECONDS = 24 * 60 * 60


def inflight_ttl_seconds(wall_clock_limit: float) -> int:
    return math.ceil(wall_clock_limit) + 15


def idem_key(tenant_id: str, client_request_key: str) -> str:
    return f"idem:{API_MAJOR}:{tenant_id}:{client_request_key}"


def canonical_payload_hash(request_body: dict[str, Any]) -> str:
    """Best-effort canonicalization compatible with hash-first design.

    This uses deterministic key-sorted UTF-8 JSON rendering.
    """

    canonical = json.dumps(
        request_body,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
