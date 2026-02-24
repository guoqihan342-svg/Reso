from __future__ import annotations

import uuid
from dataclasses import dataclass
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

TOP_LEVEL_FIELDS = {"client_request_key", "mode", "input", "meta", "options"}
INPUT_FIELDS = {"text", "attachments"}
META_FIELDS = {"tenant_id", "user_id", "domain", "risk", "channel"}
OPTIONS_FIELDS = {"max_tokens", "temperature", "top_p"}
ATTACHMENT_FIELDS = {"type", "asset_id", "size_bytes"}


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
        if not isinstance(temperature, (int, float)) or isinstance(temperature, bool) or not (0.0 <= float(temperature) <= 2.0):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))

    top_p = options.get("top_p")
    if top_p is not None:
        if not isinstance(top_p, (int, float)) or isinstance(top_p, bool) or not (0.0 <= float(top_p) <= 1.0):
            issues.append(ValidationIssue("SYNTAX", "BAD_REQUEST"))


def _ordered_issues(issues: list[ValidationIssue]) -> list[ValidationIssue]:
    unique = {(i.block_reason, i.block_subtype): i for i in issues}
    flattened = list(unique.values())
    flattened.sort(key=lambda x: BLOCK_REASON_ORDER.index(x.block_reason))
    return flattened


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

    reasons = list(dict.fromkeys(block_reasons or []))
    reasons = [r for r in BLOCK_REASON_ORDER if r in reasons]
    dropped = []
    if len(reasons) > 2:
        dropped = reasons[2:]
        reasons = reasons[:2]

    if (not reasons) != (status in {"OK", "TRUNCATED"}):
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
        if termination_reason not in TERMINATION_REASONS:
            raise ValueError("truncated requires termination_reason")
        headers["X-Termination-Reason"] = termination_reason
    if status == "OK" and text == "":
        headers["X-Empty-Reason"] = empty_reason  # type: ignore[assignment]

    if retry_after is not None:
        if status == "TRUNCATED" and termination_reason == "TOKEN_LIMIT":
            raise ValueError("R9 violated")
        headers["Retry-After"] = str(retry_after)

    if dropped:
        headers["X-Block-Reasons-Dropped-List"] = ", ".join(dropped)

    if citations_info and citations_info != "full":
        headers["X-Citations-Info"] = citations_info

    if exec_timing_requested and status in {"OK", "TRUNCATED"} and exec_started:
        headers["X-Exec-Started"] = exec_started

    return body, headers
