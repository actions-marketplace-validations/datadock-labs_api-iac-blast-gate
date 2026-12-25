# Changelog

All notable changes to `@datadock-labs/api-iac-blast-gate` will be documented in this file.

## [1.0.0] - 2026-12-25

### Added
- Zero-dependency pure-JS safe YAML parser (`src/core/yaml.js`) supporting multi-document YAML, nested mappings/sequences, block scalars, flow collections, and bounded anchors/aliases.
- OpenAPI 3.x / Swagger 2.0 (JSON + YAML) and Protobuf (`.proto`) contract parser, `$ref` resolver, breaking-change diff engine, and OWASP API Top 10 (2023) static auditor (`src/core/apiContract.js`).
- Deterministic 6-rule IaC blast-radius scanner covering Terraform (`.tf`), IAM JSON, Kubernetes/Helm YAML, Docker Compose, and Dockerfiles (`src/core/iacGuard.js`).
- Safe directory and git-diff scanner (`src/core/scanner.js`) using `execFileSync` with option-injection protection.
- Policy configuration loader (`.datadock-policy.json`) and evaluation engine (`src/core/config.js`, `src/core/engine.js`).
- Reporters: SARIF 2.1.0, GitHub Step Summary Markdown, SHA-256 JSON integrity envelope, and RFC 4180 CRLF CSV with CWE-1236 formula neutralization.
- CLI (`bin/api-iac-gate.mjs`) and GitHub Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`).
- Deterministic `node:test` test suite covering parsers, breaking diffs, OWASP API Top 10, all 6 IaC rules + false-positive guards, real git repo diffs, reporters, CLI/Action, and repository hygiene.
