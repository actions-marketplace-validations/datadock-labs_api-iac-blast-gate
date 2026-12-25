# Test Matrix (`TESTS.md`)

Executed via `npm test` (`node --test test/*.test.mjs`).

## Test Suites
1. `test/yaml-and-parsers.test.mjs` — Pure-JS YAML multi-doc/nested/flow/block scalar/anchors parser, OpenAPI 3 JSON & YAML, Swagger 2 JSON, `$ref` resolution, Protobuf v3 messages/nested messages/enums/services/reserved tags.
2. `test/api-contract.test.mjs` — Breaking diffs (`API_ENDPOINT_REMOVED`, `API_REQUIRED_PARAM_ADDED`, `API_RESPONSE_SCHEMA_NARROWED`, `API_AUTH_REMOVED_OR_WEAKENED`, `PROTO_BREAKING_CHANGE`), non-breaking additions, and OWASP API Top 10 (2023) static checks.
3. `test/iac-guard.test.mjs` — All 6 IaC blast-radius rules across Terraform `.tf`, IAM JSON, Kubernetes YAML, Docker Compose, and Dockerfile, plus clean false-positive protection tests.
4. `test/scanner-and-engine.test.mjs` — Real temporary git repository `diff` mode (OpenAPI breaking diff + Protobuf breaking diff + IaC exposure), option-injection guard, `.datadock-policy.json` config overrides, `disableRules`, `ruleSeverities`, `failOn`/`strict`.
5. `test/reporters.test.mjs` — SARIF 2.1.0 schema & structure, Markdown summary table & escaping, JSON SHA-256 integrity envelope verification, RFC 4180 CRLF CSV & CWE-1236 formula injection neutralization.
6. `test/cli-and-action.test.mjs` — CLI `scan`, `diff`, `rules`, flags, exit codes `0`/`1`/`2`, GitHub Action `runAction` with `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, `sarif-file`, `csv-file`, and workflow annotations.
7. `test/hygiene.test.mjs` — `package.json` zero deps/ESM/MIT, `action.yml` `node24` & description `<= 125` chars & orange `alert-triangle` branding, UTF-8 no BOM & LF endings, zero outbound network imports/`fetch()`, dogfood self-scan `PASS` with `0` errors and `0` warnings.
