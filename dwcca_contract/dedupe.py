from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from datetime import datetime, timedelta, timezone

_UTC_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def normalized_text(text: str) -> str:
    # 1) Remove UTF-8 BOM in leading position.
    if text.startswith("\ufeff"):
        text = text[1:]

    # 2) NFC.
    text = unicodedata.normalize("NFC", text)

    # 3) Unicode simple case folding.
    text = text.casefold()

    # 4/5) Collapse Unicode white space runs to single U+0020 then trim.
    text = _collapse_unicode_whitespace(text).strip(" ")

    # 6) Replace all Unicode Cc with U+0020.
    text = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in text)

    # 7) Re-collapse and trim.
    text = _collapse_unicode_whitespace(text).strip(" ")
    return text


def _collapse_unicode_whitespace(text: str) -> str:
    out: list[str] = []
    in_ws = False
    for ch in text:
        if ch.isspace():
            if not in_ws:
                out.append(" ")
                in_ws = True
        else:
            out.append(ch)
            in_ws = False
    return "".join(out)


def attachments_fingerprint_raw32(attachments: list[dict[str, object]]) -> bytes:
    lines: list[tuple[str, int]] = []
    for a in attachments:
        asset_id = a["asset_id"]
        authoritative_size_bytes = a["authoritative_size_bytes"]
        if not isinstance(asset_id, str):
            raise ValueError("asset_id must be str")
        if not isinstance(authoritative_size_bytes, int):
            raise ValueError("authoritative_size_bytes must be int")
        lines.append((asset_id, authoritative_size_bytes))

    lines.sort(key=lambda x: [ord(c) for c in x[0]])
    payload = "".join(f"{asset}:{size}\n" for asset, size in lines).encode("utf-8")
    return hashlib.sha256(payload).digest()


def daily_salt_bytes(utc_date: str, key: bytes) -> bytes:
    if not _UTC_DATE_RE.match(utc_date):
        raise ValueError("utc_date must be YYYY-MM-DD")
    datetime.strptime(utc_date, "%Y-%m-%d")
    return hmac.new(key, utc_date.encode("utf-8"), digestmod=hashlib.sha256).digest()


def dedupe_hmac_input(normalized: str, attachments_fp_raw32: bytes, daily_salt: bytes) -> bytes:
    if len(attachments_fp_raw32) != 32:
        raise ValueError("attachments fingerprint must be 32 bytes")
    return (
        b"\x74\x00"
        + normalized.encode("utf-8")
        + b"\x00\x61\x00"
        + attachments_fp_raw32
        + b"\x00\x64\x00"
        + daily_salt
    )


def dedupe_candidates(
    *,
    normalized: str,
    attachments_fp_raw32: bytes,
    primary_key: bytes,
    secondary_key: bytes | None,
    snapshot_utc_date: str | None = None,
) -> list[str]:
    if snapshot_utc_date is None:
        snapshot_utc_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    if not _UTC_DATE_RE.match(snapshot_utc_date):
        raise ValueError("snapshot_utc_date must be YYYY-MM-DD")

    day = datetime.strptime(snapshot_utc_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    dates = [
        (day - timedelta(days=1)).strftime("%Y-%m-%d"),
        day.strftime("%Y-%m-%d"),
        (day + timedelta(days=1)).strftime("%Y-%m-%d"),
    ]

    keys: list[bytes] = [primary_key]
    if secondary_key is not None:
        keys.append(secondary_key)

    out: list[str] = []
    for k in keys:
        for d in dates:
            salt = daily_salt_bytes(d, k)
            digest = hmac.new(
                k,
                dedupe_hmac_input(normalized, attachments_fp_raw32, salt),
                digestmod=hashlib.sha256,
            ).hexdigest()
            out.append(digest)
    return out
