---
paths:
  - "internal/config/**"
  - "config.example.yaml"
  - "cmd/auth1/config*.go"
  - "testdata/example/**"
---

# Configuration

## Loading and validation

- `internal/config` loads YAML over the defaults in `Default()`, then `AUTH1_<PATH>` overrides (resolved
  against the schema's scalar key paths); `Validate()` applies TDD-08 §3.1.
- Adding a key means a field with a `koanf` tag, its default, and a line in `config.example.yaml` (tests
  check the example lists every key with its default).
- The example's secret files are empty placeholders under `testdata/example/`.
