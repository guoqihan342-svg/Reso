from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

CONTRACT_VERSION = "1.0.0"

TIERS = {"DRAFT", "PUBLISHABLE"}
STATUSES = {"OK", "BLOCKED", "TRUNCATED"}
BLOCK_REASON_ORDER = ["SECURITY", "SYNTAX", "POLICY", "CAPACITY"]
BLOCK_REASON_SET = set(BLOCK_REASON_ORDER)

ATTACHMENT_TYPES = {"code", "doc", "image"}
DOMAINS = {"code", "text", "qa", "other"}
RISKS = {"low", "medium", "high"}

TERMINATION_REASONS = {"TOKEN_LIMIT", "TIMEOUT", "RESOURCE_EXHAUSTED"}
EMPTY_REASONS = {"safety_filter", "model_empty"}
CITATIONS_INFO_VALUES = {"filtered", "truncated", "filtered_truncated", "full"}
RATELIMIT_REQUIRED_SUBTYPES = {
    "RATE_LIMIT_EXCEEDED",
    "TENANT_RATE_LIMIT",
    "CONCURRENCY_LIMIT",
    "QUEUE_FULL",
    "DAILY_BUDGET",
}
RATELIMIT_WINDOW_TYPES = {"fixed", "sliding"}
RATELIMIT_WINDOWS = {"minute", "hour", "day"}
RATELIMIT_HEADERS = {
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "X-RateLimit-Window-Type",
    "X-RateLimit-Window",
}
CORS_FORBIDDEN_EXPOSE_HEADERS = {"X-Billing-Receipt", "X-Idempotency-Mismatch"}
CORS_EXPOSE_HEADERS = [
    "X-Contract-Version", "X-Request-ID", "X-Trace-ID", "X-Service-Mode",
    "X-Exec-Started", "X-Block-Subtype", "X-Termination-Reason", "X-Empty-Reason",
    "X-Citations-Info", "X-Block-Reasons-Dropped-List", "Retry-After",
    "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset",
    "X-RateLimit-Window-Type", "X-RateLimit-Window", "X-Idempotency-Degraded",
]

TOP_LEVEL_FIELDS = {"client_request_key", "mode", "input", "meta", "options"}
INPUT_FIELDS = {"text", "attachments"}
META_FIELDS = {"tenant_id", "user_id", "domain", "risk", "channel"}
OPTIONS_FIELDS = {"max_tokens", "temperature", "top_p"}
ATTACHMENT_FIELDS = {"type", "asset_id", "size_bytes"}

_EXEC_STARTED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_DROPPED_LIST_RE = re.compile(r"^[A-Z_]+(?:, [A-Z_]+)*$")


@dataclass
class ValidationIssue:
    block_reason: str
    block_subtype: str


@dataclass
class BusinessValidation:
    issues: list[ValidationIssue]


def _has_unknown_keys(obj: dict[str, Any], allowed: set[str]) -> bool:
    return any(k not in allowed for k in obj.keys())


def _is_int_number(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _ordered_issues(issues: list[ValidationIssue]) -> list[ValidationIssue]:
    unique = {(i.block_reason, i.block_subtype): i for i in issues}
    flattened = list(unique.values())
    flattened.sort(key=lambda x: BLOCK_REASON_ORDER.index(x.block_reason))
    return flattened


def _validate_exec_started_format(exec_started: str) -> None:
    if not _EXEC_STARTED_RE.match(exec_started):
        raise ValueError("invalid X-Exec-Started format")
    datetime.strptime(exec_started, "%Y-%m-%dT%H:%M:%S.%fZ")


def _validate_uuid4_string(raw: str) -> None:
    parsed = uuid.UUID(raw)
    if parsed.version != 4:
        raise ValueError("request_id must be uuid v4")


def _validate_retry_after_header(value: str) -> None:
    if not value.isdigit():
        raise ValueError("Retry-After must be non-negative integer seconds")


def _is_non_negative_int_str(value: str) -> bool:
    return value.isdigit()


def _validate_ratelimit_headers(headers: dict[str, str]) -> None:
    if not RATELIMIT_HEADERS.issubset(headers.keys()):
        raise ValueError("ratelimit headers missing for ratelimit capacity subtype")
    if not _is_non_negative_int_str(headers["X-RateLimit-Limit"]):
        raise ValueError("invalid X-RateLimit-Limit")
    if headers["X-RateLimit-Remaining"] != "0":
        raise ValueError("X-RateLimit-Remaining must be 0")
    if not _is_non_negative_int_str(headers["X-RateLimit-Reset"]):
        raise ValueError("invalid X-RateLimit-Reset")
    if headers["X-RateLimit-Window-Type"] not in RATELIMIT_WINDOW_TYPES:
        raise ValueError("invalid X-RateLimit-Window-Type")
    if headers["X-RateLimit-Window"] not in RATELIMIT_WINDOWS:
        raise ValueError("invalid X-RateLimit-Window")


def validate_business_request(body: dict[str, Any]) -> BusinessValidation:
    issues: list[ValidationIssue] = []

    if _has_unknown_keys(body, TOP_LEVEL_FIELDS):
        return BusinessValidation([ValidationIssue("SYNTAX", "UNKNOWN_FIELD")])

    mode = body.get("mode")
    if mode not in TIERS:
        issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))

    input_obj = body.get("input")
    if not isinstance(input_obj, dict):
        issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
        return BusinessValidation(_ordered_issues(issues))

    if _has_unknown_keys(input_obj, INPUT_FIELDS):
        return BusinessValidation([ValidationIssue("SYNTAX", "UNKNOWN_FIELD")])

    text = input_obj.get("text")
    if not isinstance(text, str):
        issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
    elif len(text.encode("utf-8")) > 100 * 1024:
        issues.append(ValidationIssue("SYNTAX", "TEXT_TOO_LARGE"))

    attachments = input_obj.get("attachments", [])
    if attachments is None or not isinstance(attachments, list):
        issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
        attachments = []

    if len(attachments) > 10:
        issues.append(ValidationIssue("SYNTAX", "TOO_MANY_ATTACHMENTS"))

    seen_asset_ids: set[str] = set()
    duplicate_hit = False
    for item in attachments:
        if not isinstance(item, dict):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
            continue

        if _has_unknown_keys(item, ATTACHMENT_FIELDS):
            return BusinessValidation([ValidationIssue("SYNTAX", "UNKNOWN_FIELD")])

        a_type = item.get("type")
        if a_type not in ATTACHMENT_TYPES:
            issues.append(ValidationIssue("SYNTAX", "INVALID_ATTACHMENT_TYPE"))

        asset_id = item.get("asset_id")
        if not isinstance(asset_id, str):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
        elif asset_id in seen_asset_ids and not duplicate_hit:
            issues.append(ValidationIssue("SYNTAX", "DUPLICATE_ASSET_ID"))
            duplicate_hit = True
        else:
            seen_asset_ids.add(asset_id)

        size_bytes = item.get("size_bytes")
        if not _is_int_number(size_bytes) or size_bytes < 0:
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
        elif size_bytes > 100 * 1024 * 1024:
            issues.append(ValidationIssue("SYNTAX", "ATTACHMENT_TOO_LARGE"))

    meta = body.get("meta")
    if not isinstance(meta, dict):
        issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
    else:
        if _has_unknown_keys(meta, META_FIELDS):
            return BusinessValidation([ValidationIssue("SYNTAX", "UNKNOWN_FIELD")])
        if meta.get("domain") not in DOMAINS:
            issues.append(ValidationIssue("SYNTAX", "INVALID_DOMAIN"))
        if meta.get("risk") not in RISKS:
            issues.append(ValidationIssue("SYNTAX", "INVALID_RISK"))

    options = body.get("options")
    if options is not None:
        if not isinstance(options, dict):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))
        else:
            if _has_unknown_keys(options, OPTIONS_FIELDS):
                return BusinessValidation([ValidationIssue("SYNTAX", "UNKNOWN_FIELD")])
            _validate_options(options, issues)

    return BusinessValidation(_ordered_issues(issues))


def _validate_options(options: dict[str, Any], issues: list[ValidationIssue]) -> None:
    max_tokens = options.get("max_tokens")
    if max_tokens is not None:
        if not _is_int_number(max_tokens) or not (1 <= max_tokens <= 4000):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))

    temperature = options.get("temperature")
    if temperature is not None:
        if (
            not isinstance(temperature, (int, float))
            or isinstance(temperature, bool)
            or not (0.0 <= float(temperature) <= 2.0)
        ):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))

    top_p = options.get("top_p")
    if top_p is not None:
        if (
            not isinstance(top_p, (int, float))
            or isinstance(top_p, bool)
            or not (0.0 <= float(top_p) <= 1.0)
        ):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))


def _validate_citations(citations: list[dict[str, Any]]) -> None:
    for c in citations:
        if not isinstance(c, dict) or not isinstance(c.get("source"), str):
            raise ValueError("citations element must include source:string")


def build_response(
    *,
    mode: str,
    status: str,
    trace_id: str,
    text: str,
    citations: list[dict[str, Any]],
    block_reasons: list[str] | None = None,
    block_subtype: str | None = None,
    termination_reason: str | None = None,
    empty_reason: str | None = None,
    retry_after: int | None = None,
    exec_timing_requested: bool = False,
    exec_started: str | None = None,
    citations_info: str | None = None,
    service_mode: str = "NORMAL",
) -> tuple[dict[str, Any], dict[str, str]]:
    if mode not in TIERS:
        raise ValueError("invalid mode")
    if status not in STATUSES:
        raise ValueError("invalid status")
    if service_mode not in {"NORMAL", "DEGRADED"}:
        raise ValueError("invalid service_mode")
    if citations_info is not None and citations_info not in CITATIONS_INFO_VALUES:
        raise ValueError("invalid citations_info")

    incoming_reasons = list(dict.fromkeys(block_reasons or []))
    for reason in incoming_reasons:
        if reason not in BLOCK_REASON_SET:
            raise ValueError("invalid block reason")

    ordered = [r for r in BLOCK_REASON_ORDER if r in incoming_reasons]
    dropped = ordered[2:] if len(ordered) > 2 else []
    reasons = ordered[:2]

    if status == "TRUNCATED" and reasons:
        status = "BLOCKED"

    if status == "BLOCKED" and not reasons:
        raise ValueError("R7 violated")
    if status in {"OK", "TRUNCATED"} and reasons:
        raise ValueError("R7 violated")

    if status == "BLOCKED":
        text = ""
        citations = []

    if status == "TRUNCATED":
        if mode == "DRAFT":
            if not text.endswith("[TRUNCATED]"):
                raise ValueError("R4 violated")
        else:
            text = ""
            citations = []

    if status == "OK" and text == "" and empty_reason not in EMPTY_REASONS:
        raise ValueError("R5 violated")

    if status == "BLOCKED" and "CAPACITY" in reasons and retry_after is None:
        raise ValueError("R8 violated")

    if status == "TRUNCATED":
        if termination_reason not in TERMINATION_REASONS:
            raise ValueError("truncated requires termination_reason")
        if termination_reason in {"TIMEOUT", "RESOURCE_EXHAUSTED"} and retry_after is None:
            raise ValueError("truncated TIMEOUT/RESOURCE_EXHAUSTED requires Retry-After")

    if retry_after is not None:
        if retry_after < 0:
            raise ValueError("invalid Retry-After")
        if status == "TRUNCATED" and termination_reason == "TOKEN_LIMIT":
            raise ValueError("R9 violated")
        if status == "BLOCKED" and "CAPACITY" not in reasons:
            raise ValueError("Retry-After forbidden for non-capacity BLOCKED")
        if status == "OK":
            raise ValueError("Retry-After forbidden for OK")

    if status == "BLOCKED" and termination_reason is not None:
        raise ValueError("blocked must not carry termination_reason")
    if status == "BLOCKED" and exec_started is not None:
        raise ValueError("blocked must not carry exec_started")
    if exec_started is not None:
        _validate_exec_started_format(exec_started)

    _validate_citations(citations)

    request_id = str(uuid.uuid4())
    body = {
        "tier": mode,
        "status": status,
        "block_reasons": reasons,
        "request_id": request_id,
        "data": {
            "text": text,
            "citations": citations,
            "trace_id": trace_id,
        },
    }
    headers: dict[str, str] = {
        "X-Contract-Version": CONTRACT_VERSION,
        "X-Request-ID": request_id,
        "X-Trace-ID": trace_id,
        "X-Service-Mode": service_mode,
    }

    if status == "BLOCKED":
        if not block_subtype:
            raise ValueError("blocked requires subtype")
        headers["X-Block-Subtype"] = block_subtype
    if status == "TRUNCATED":
        headers["X-Termination-Reason"] = termination_reason  # type: ignore[assignment]
    if status == "OK" and text == "":
        headers["X-Empty-Reason"] = empty_reason  # type: ignore[assignment]

    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    if dropped:
        headers["X-Block-Reasons-Dropped-List"] = ", ".join(dropped)
    if citations_info and citations_info != "full":
        headers["X-Citations-Info"] = citations_info
    if exec_timing_requested and status in {"OK", "TRUNCATED"} and exec_started:
        headers["X-Exec-Started"] = exec_started

    return body, headers


def assert_contract_response(body: dict[str, Any], headers: dict[str, str]) -> None:
    status = body["status"]
    reasons = body["block_reasons"]
    text = body["data"]["text"]
    citations = body["data"]["citations"]
    tier = body["tier"]

    if status not in STATUSES:
        raise ValueError("DA7 violated")
    if tier not in TIERS:
        raise ValueError("tier invalid")
    if len(reasons) > 2:
        raise ValueError("R2 violated")

    if status == "OK" and reasons != []:
        raise ValueError("DA1 violated")
    if status == "BLOCKED" and not reasons:
        raise ValueError("DA2 violated")
    if status == "TRUNCATED" and "X-Termination-Reason" not in headers:
        raise ValueError("DA3 violated")
    if status == "OK" and text == "" and "X-Empty-Reason" not in headers:
        raise ValueError("DA4 violated")
    if status == "TRUNCATED" and headers.get("X-Termination-Reason") == "TOKEN_LIMIT" and "Retry-After" in headers:
        raise ValueError("DA5 violated")
    if "CAPACITY" in reasons and "Retry-After" not in headers:
        raise ValueError("DA6 violated")

    ordered = [r for r in BLOCK_REASON_ORDER if r in reasons]
    if reasons != ordered:
        raise ValueError("DA8 violated")

    # R3/R10 matrix checks
    if status == "BLOCKED" and (text != "" or citations != []):
        raise ValueError("R3/R10 violated")
    if status == "TRUNCATED" and tier == "PUBLISHABLE" and (text != "" or citations != []):
        raise ValueError("R4b violated")
    if status == "TRUNCATED" and tier == "DRAFT" and not text.endswith("[TRUNCATED]"):
        raise ValueError("R4 violated")

    if status == "BLOCKED" and "X-Termination-Reason" in headers:
        raise ValueError("DA9 violated")
    if status == "OK" and "X-Termination-Reason" in headers:
        raise ValueError("X-Termination-Reason forbidden for OK")

    if headers.get("X-Contract-Version") != CONTRACT_VERSION:
        raise ValueError("contract version mismatch")

    if "X-Request-ID" not in headers:
        raise ValueError("missing X-Request-ID")
    if "X-Trace-ID" not in headers:
        raise ValueError("missing X-Trace-ID")
    if headers.get("X-Service-Mode") not in {"NORMAL", "DEGRADED"}:
        raise ValueError("invalid X-Service-Mode")

    if status == "BLOCKED" and "X-Block-Subtype" not in headers:
        raise ValueError("blocked subtype missing")
    if status != "BLOCKED" and "X-Block-Subtype" in headers:
        raise ValueError("non-blocked must not carry X-Block-Subtype")

    if status == "TRUNCATED":
        tr = headers.get("X-Termination-Reason")
        if tr not in TERMINATION_REASONS:
            raise ValueError("invalid termination reason")

    if "Retry-After" in headers:
        _validate_retry_after_header(headers["Retry-After"])

    if status == "TRUNCATED" and headers.get("X-Termination-Reason") in {"TIMEOUT", "RESOURCE_EXHAUSTED"} and "Retry-After" not in headers:
        raise ValueError("truncated timeout/resource missing Retry-After")
    if status == "TRUNCATED" and headers.get("X-Termination-Reason") == "TOKEN_LIMIT" and "Retry-After" in headers:
        raise ValueError("Retry-After forbidden for TOKEN_LIMIT")
    if status == "BLOCKED" and "CAPACITY" not in reasons and "Retry-After" in headers:
        raise ValueError("Retry-After forbidden for non-capacity BLOCKED")
    if status == "OK" and "Retry-After" in headers:
        raise ValueError("Retry-After forbidden for OK")

    if status == "BLOCKED" and headers.get("X-Block-Subtype") in RATELIMIT_REQUIRED_SUBTYPES:
        _validate_ratelimit_headers(headers)
    else:
        if any(h in headers for h in RATELIMIT_HEADERS):
            raise ValueError("ratelimit headers forbidden for non-ratelimit subtype")

    request_id = body["request_id"]
    _validate_uuid4_string(request_id)
    if headers.get("X-Request-ID") != request_id:
        raise ValueError("request id mismatch")

    if "X-Trace-ID" not in headers or headers.get("X-Trace-ID") != body["data"]["trace_id"]:
        raise ValueError("trace id mismatch")

    if "X-Exec-Started" in headers:
        if status == "BLOCKED":
            raise ValueError("blocked must not carry X-Exec-Started")
        _validate_exec_started_format(headers["X-Exec-Started"])

    if "X-Empty-Reason" in headers:
        if headers["X-Empty-Reason"] not in EMPTY_REASONS:
            raise ValueError("invalid X-Empty-Reason")
        if not (status == "OK" and text == ""):
            raise ValueError("X-Empty-Reason forbidden unless OK with empty text")

    if "X-Citations-Info" in headers and headers["X-Citations-Info"] not in {
        "filtered",
        "truncated",
        "filtered_truncated",
    }:
        raise ValueError("invalid X-Citations-Info")

    if "X-Idempotency-Degraded" in headers and headers["X-Idempotency-Degraded"] != "true":
        raise ValueError("X-Idempotency-Degraded must be true")

    if "X-Billing-Receipt" in headers and not (tier == "PUBLISHABLE" and status == "OK"):
        raise ValueError("X-Billing-Receipt forbidden unless PUBLISHABLE && OK")

    if "X-Block-Reasons-Dropped-List" in headers:
        value = headers["X-Block-Reasons-Dropped-List"]
        if not _DROPPED_LIST_RE.match(value):
            raise ValueError("invalid dropped-list format")
        dropped = value.split(", ")
        if len(reasons) != 2:
            raise ValueError("dropped-list only valid when block_reasons truncated to 2")
        for item in dropped:
            if item not in BLOCK_REASON_SET:
                raise ValueError("invalid dropped reason")
            if item in reasons:
                raise ValueError("dropped reason must not duplicate kept reasons")


def cors_expose_headers_value() -> str:
    return ", ".join(CORS_EXPOSE_HEADERS)


def assert_cors_expose_headers(value: str) -> None:
    if value != cors_expose_headers_value():
        raise ValueError("Access-Control-Expose-Headers mismatch")
    parts = value.split(", ")
    for forbidden in CORS_FORBIDDEN_EXPOSE_HEADERS:
        if forbidden in parts:
            raise ValueError("forbidden header exposed in CORS")
