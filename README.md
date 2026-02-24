# DWCCA Unified API v1.0.0 Contract Skeleton

This repository contains a reference Python implementation of the frozen contract rules for `POST /v2/generate`.

## Contents

- `dwcca_contract/contract.py`: frozen enums, schema checks, response semantics checks (R1-R11), and header obligations/prohibitions.
- `dwcca_contract/idempotency.py`: global hash-first primitives, canonical hash helper, and key/TTL constants.
- `dwcca_contract/dedupe.py`: normalized text (7-step), attachments fingerprint, HMAC byte layout, UTC snapshot three-day candidate generation, and key rotation read/write behavior.
- `tests/test_contract.py`: contract tests for the frozen assertions implemented here.

## Run tests

```bash
python -m unittest discover -s tests -p 'test_*.py'
```
