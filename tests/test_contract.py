import hashlib
import unittest

from dwcca_contract.contract import (
    assert_contract_response,
    assert_cors_expose_headers,
    build_response,
    cors_expose_headers_value,
    validate_business_request,
)
from dwcca_contract.dedupe import (
    attachments_fingerprint_raw32,
    dedupe_candidates,
    dedupe_hmac_input,
    daily_salt_bytes,
    normalized_text,
)
from dwcca_contract.idempotency import canonical_payload_hash, idem_key, inflight_ttl_seconds


class ContractTests(unittest.TestCase):
    def test_unknown_field_rejected_as_business_syntax(self) -> None:
        body = {
            "client_request_key": "a",
            "mode": "DRAFT",
            "input": {"text": "hi", "attachments": []},
            "meta": {"tenant_id": "t", "user_id": "u", "domain": "code", "risk": "low"},
            "x": 1,
        }
        result = validate_business_request(body)
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(result.issues[0].block_subtype, "UNKNOWN_FIELD")

    def test_duplicate_asset_id(self) -> None:
        body = {
            "client_request_key": "a",
            "mode": "PUBLISHABLE",
            "input": {
                "text": "hi",
                "attachments": [
                    {"type": "code", "asset_id": "id1", "size_bytes": 1},
                    {"type": "doc", "asset_id": "id1", "size_bytes": 2},
                ],
            },
            "meta": {"tenant_id": "t", "user_id": "u", "domain": "code", "risk": "low"},
        }
        result = validate_business_request(body)
        self.assertTrue(any(i.block_subtype == "DUPLICATE_ASSET_ID" for i in result.issues))

    def test_r4_draft_truncated_suffix_required(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="TRUNCATED",
                trace_id="tr",
                text="no suffix",
                citations=[],
                block_reasons=[],
                termination_reason="TOKEN_LIMIT",
            )

    def test_r4b_publishable_truncated_forces_empty(self) -> None:
        body, _ = build_response(
            mode="PUBLISHABLE",
            status="TRUNCATED",
            trace_id="tr",
            text="must be removed",
            citations=[{"source": "x"}],
            block_reasons=[],
            termination_reason="TIMEOUT",
            retry_after=1,
        )
        self.assertEqual(body["data"]["text"], "")
        self.assertEqual(body["data"]["citations"], [])

    def test_r8_blocked_capacity_requires_retry_after(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="BLOCKED",
                trace_id="tr",
                text="",
                citations=[],
                block_reasons=["CAPACITY"],
                block_subtype="SYSTEM_OVERLOAD",
            )

    def test_truncated_timeout_requires_retry_after(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="TRUNCATED",
                trace_id="tr",
                text="ok [TRUNCATED]",
                citations=[],
                block_reasons=[],
                termination_reason="TIMEOUT",
            )

    def test_r9_token_limit_cannot_carry_retry_after(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="TRUNCATED",
                trace_id="tr",
                text="ok [TRUNCATED]",
                citations=[],
                block_reasons=[],
                termination_reason="TOKEN_LIMIT",
                retry_after=1,
            )

    def test_r11_arbitration_blocked_wins(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="TRUNCATED",
            trace_id="tr",
            text="ok [TRUNCATED]",
            citations=[{"source": "a"}],
            block_reasons=["SYNTAX"],
            block_subtype="BAD_REQUEST",
        )
        self.assertEqual(body["status"], "BLOCKED")
        self.assertEqual(body["data"]["text"], "")
        self.assertNotIn("X-Termination-Reason", headers)

    def test_r2b_dropped_list_header(self) -> None:
        _, headers = build_response(
            mode="DRAFT",
            status="BLOCKED",
            trace_id="tr",
            text="",
            citations=[],
            block_reasons=["CAPACITY", "SYNTAX", "POLICY"],
            block_subtype="BAD_REQUEST",
        )
        self.assertEqual(headers["X-Block-Reasons-Dropped-List"], "CAPACITY")

    def test_citations_element_minimum_structure(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="OK",
                trace_id="tr",
                text="ok",
                citations=[{"title": "x"}],
                block_reasons=[],
            )

    def test_build_response_forbids_retry_after_on_ok(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="OK",
                trace_id="tr",
                text="hello",
                citations=[],
                block_reasons=[],
                retry_after=1,
            )

    def test_assert_contract_response_rejects_ok_with_retry_after(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="tr",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers["Retry-After"] = "1"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_non_capacity_blocked_retry_after(self) -> None:
        body = {
            "tier": "DRAFT",
            "status": "BLOCKED",
            "block_reasons": ["SYNTAX"],
            "request_id": "123e4567-e89b-42d3-a456-426614174000",
            "data": {"text": "", "citations": [], "trace_id": "tr"},
        }
        headers = {
            "X-Contract-Version": "1.0.0",
            "X-Request-ID": "123e4567-e89b-42d3-a456-426614174000",
            "X-Trace-ID": "tr",
            "X-Service-Mode": "NORMAL",
            "X-Block-Subtype": "BAD_REQUEST",
            "Retry-After": "1",
        }
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_ratelimit_headers_semantics(self) -> None:
        body = {
            "tier": "DRAFT",
            "status": "BLOCKED",
            "block_reasons": ["CAPACITY"],
            "request_id": "123e4567-e89b-42d3-a456-426614174000",
            "data": {"text": "", "citations": [], "trace_id": "tr"},
        }
        headers = {
            "X-Contract-Version": "1.0.0",
            "X-Request-ID": "123e4567-e89b-42d3-a456-426614174000",
            "X-Trace-ID": "tr",
            "X-Service-Mode": "NORMAL",
            "X-Block-Subtype": "RATE_LIMIT_EXCEEDED",
            "Retry-After": "1",
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "1",
            "X-RateLimit-Reset": "1700000000",
            "X-RateLimit-Window-Type": "sliding",
            "X-RateLimit-Window": "minute",
        }
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_forbids_ratelimit_headers_non_trigger(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="BLOCKED",
            trace_id="tr",
            text="",
            citations=[],
            block_reasons=["CAPACITY"],
            block_subtype="SYSTEM_OVERLOAD",
            retry_after=1,
        )
        headers["X-RateLimit-Limit"] = "100"
        headers["X-RateLimit-Remaining"] = "0"
        headers["X-RateLimit-Reset"] = "1700000000"
        headers["X-RateLimit-Window-Type"] = "fixed"
        headers["X-RateLimit-Window"] = "minute"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_ok_with_termination_reason(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="tr",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers["X-Termination-Reason"] = "TIMEOUT"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_invalid_dropped_list_semantics(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="BLOCKED",
            trace_id="tr",
            text="",
            citations=[],
            block_reasons=["SYNTAX"],
            block_subtype="BAD_REQUEST",
        )
        headers["X-Block-Reasons-Dropped-List"] = "SYNTAX"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_cors_expose_headers_forbidden_not_present(self) -> None:
        with self.assertRaises(ValueError):
            assert_cors_expose_headers(cors_expose_headers_value() + ", X-Billing-Receipt")

    def test_assert_contract_response_rejects_invalid_idem_degraded_value(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="tr",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers["X-Idempotency-Degraded"] = "false"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_invalid_billing_receipt_scope(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="tr",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers["X-Billing-Receipt"] = "r"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_cors_expose_headers_fixed_list(self) -> None:
        value = cors_expose_headers_value()
        assert_cors_expose_headers(value)
        with self.assertRaises(ValueError):
            assert_cors_expose_headers(value + ", X-Other")

    def test_exec_started_format_validation(self) -> None:
        with self.assertRaises(ValueError):
            build_response(
                mode="DRAFT",
                status="OK",
                trace_id="tr",
                text="ok",
                citations=[],
                block_reasons=[],
                exec_timing_requested=True,
                exec_started="2026-01-01 10:00:00",
            )

    def test_assert_contract_response_accepts_valid(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="TRUNCATED",
            trace_id="tr",
            text="ok [TRUNCATED]",
            citations=[],
            block_reasons=[],
            termination_reason="TIMEOUT",
            retry_after=1,
            exec_timing_requested=True,
            exec_started="2026-01-01T10:00:00.123Z",
        )
        assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_trace_mismatch(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="trace-a",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers["X-Trace-ID"] = "trace-b"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_publishable_truncated_non_empty(self) -> None:
        body = {
            "tier": "PUBLISHABLE",
            "status": "TRUNCATED",
            "block_reasons": [],
            "request_id": "123e4567-e89b-42d3-a456-426614174000",
            "data": {
                "text": "not empty",
                "citations": [{"source": "x"}],
                "trace_id": "tr",
            },
        }
        headers = {
            "X-Contract-Version": "1.0.0",
            "X-Request-ID": "123e4567-e89b-42d3-a456-426614174000",
            "X-Trace-ID": "tr",
            "X-Service-Mode": "NORMAL",
            "X-Termination-Reason": "TIMEOUT",
            "Retry-After": "1",
        }
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_invalid_retry_after_header(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="TRUNCATED",
            trace_id="tr",
            text="ok [TRUNCATED]",
            citations=[],
            block_reasons=[],
            termination_reason="TIMEOUT",
            retry_after=1,
        )
        headers["Retry-After"] = "1.5"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_missing_block_subtype(self) -> None:
        body = {
            "tier": "DRAFT",
            "status": "BLOCKED",
            "block_reasons": ["SYNTAX"],
            "request_id": "123e4567-e89b-42d3-a456-426614174000",
            "data": {"text": "", "citations": [], "trace_id": "tr"},
        }
        headers = {
            "X-Contract-Version": "1.0.0",
            "X-Request-ID": "123e4567-e89b-42d3-a456-426614174000",
            "X-Trace-ID": "tr",
            "X-Service-Mode": "NORMAL",
        }
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_ratelimit_headers_missing(self) -> None:
        body = {
            "tier": "DRAFT",
            "status": "BLOCKED",
            "block_reasons": ["CAPACITY"],
            "request_id": "123e4567-e89b-42d3-a456-426614174000",
            "data": {"text": "", "citations": [], "trace_id": "tr"},
        }
        headers = {
            "X-Contract-Version": "1.0.0",
            "X-Request-ID": "123e4567-e89b-42d3-a456-426614174000",
            "X-Trace-ID": "tr",
            "X-Service-Mode": "NORMAL",
            "X-Block-Subtype": "RATE_LIMIT_EXCEEDED",
            "Retry-After": "1",
        }
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_non_blocked_with_block_subtype(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="tr",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers["X-Block-Subtype"] = "BAD_REQUEST"
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_assert_contract_response_rejects_missing_service_mode(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="OK",
            trace_id="tr",
            text="hello",
            citations=[],
            block_reasons=[],
        )
        headers.pop("X-Service-Mode")
        with self.assertRaises(ValueError):
            assert_contract_response(body, headers)

    def test_normalized_text_7_steps(self) -> None:
        raw = "\ufeffＡ\t\n\r\u0007  B"
        got = normalized_text(raw)
        self.assertEqual(got, "ａ b")

    def test_attachments_fingerprint_empty(self) -> None:
        fp = attachments_fingerprint_raw32([])
        self.assertEqual(fp, hashlib.sha256(b"").digest())

    def test_hmac_input_layout(self) -> None:
        payload = dedupe_hmac_input("abc", b"x" * 32, b"y" * 32)
        self.assertTrue(payload.startswith(b"\x74\x00abc\x00\x61\x00"))
        self.assertIn(b"\x00\x64\x00", payload)

    def test_daily_salt_date_format(self) -> None:
        with self.assertRaises(ValueError):
            daily_salt_bytes("2026/01/01", b"k")

    def test_daily_salt_invalid_calendar_date(self) -> None:
        with self.assertRaises(ValueError):
            daily_salt_bytes("2026-02-30", b"k")

    def test_dedupe_candidates_date_format_validation(self) -> None:
        with self.assertRaises(ValueError):
            dedupe_candidates(
                normalized="abc",
                attachments_fp_raw32=hashlib.sha256(b"").digest(),
                primary_key=b"p",
                secondary_key=b"s",
                snapshot_utc_date="2026/01/01",
            )

    def test_dedupe_candidates_two_keys_three_dates(self) -> None:
        candidates = dedupe_candidates(
            normalized="abc",
            attachments_fp_raw32=hashlib.sha256(b"").digest(),
            primary_key=b"p",
            secondary_key=b"s",
            snapshot_utc_date="2025-01-01",
        )
        self.assertEqual(len(candidates), 6)

    def test_idem_key_and_hash(self) -> None:
        key = idem_key("tenant", "req")
        self.assertEqual(key, "idem:1:tenant:req")
        h1 = canonical_payload_hash({"b": 1, "a": 2})
        h2 = canonical_payload_hash({"a": 2, "b": 1})
        self.assertEqual(h1, h2)
        self.assertEqual(inflight_ttl_seconds(30.4), 46)


if __name__ == "__main__":
    unittest.main()
