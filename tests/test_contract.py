import hashlib
import unittest

from dwcca_contract.contract import build_response, validate_business_request
from dwcca_contract.dedupe import (
    attachments_fingerprint_raw32,
    dedupe_candidates,
    dedupe_hmac_input,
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
            retry_after=1,
        )
        self.assertEqual(headers["X-Block-Reasons-Dropped-List"], "CAPACITY")

    def test_blocked_includes_subtype_header(self) -> None:
        body, headers = build_response(
            mode="DRAFT",
            status="BLOCKED",
            trace_id="tr",
            text="ignored",
            citations=[{"source": "a"}],
            block_reasons=["SYNTAX"],
            block_subtype="BAD_REQUEST",
        )
        self.assertEqual(body["data"]["text"], "")
        self.assertEqual(body["data"]["citations"], [])
        self.assertEqual(headers["X-Block-Subtype"], "BAD_REQUEST")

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
        self.assertEqual(inflight_ttl_seconds(30.4), 45)


if __name__ == "__main__":
    unittest.main()
