# API Contract Diff & IaC Blast-Radius Gate

Zero-dependency, zero-egress Node ESM CLI & GitHub Action (`node24`) that blocks breaking API contract changes (**OpenAPI 3.x / Swagger 2.0 / Protobuf**), flags **OWASP API Top 10 (2023)** misconfigurations, and stops high blast-radius **IaC** issues (**Terraform, IAM JSON, Kubernetes/Helm, Dockerfile, Docker Compose**) before merge.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero outbound network calls** (`externalEgress: false`, `piiCollected: false`)
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown, SHA-256 JSON envelope, RFC 4180 CSV (with CWE-1236 formula neutralization)
- **Safe git diff**: `execFileSync` with strict ref validation (option-injection resistant)

## GitHub Action Usage (`node24`)

```yaml
name: API & IaC Blast Gate

on:
  pull_request:

jobs:
  gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: datadock-labs/api-iac-blast-gate@v1
        with:
          fail-on: error
          sarif-file: api-iac-gate.sarif
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: api-iac-gate.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `base-ref` | `""` | Base git ref/SHA for PR diff mode. Auto-detected on `pull_request` events when empty. |
| `head-ref` | `""` | Head git ref/SHA for PR diff mode. Defaults to `HEAD`. |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable. |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `write-summary` | `true` | Write Markdown summary table to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `api-breaking` | Count of API contract/security findings. |
| `iac-findings` | Count of IaC blast-radius findings. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `sarif-file` | Written SARIF report path, if requested. |

## CLI Usage

```bash
# Static scan of API specs (OWASP API Top 10) and IaC files
node bin/api-iac-gate.mjs scan .

# Git PR diff mode (compares base vs head OpenAPI/Swagger/Proto + scans changed IaC)
node bin/api-iac-gate.mjs diff --base origin/main --head HEAD --sarif results.sarif --csv findings.csv

# Machine-readable JSON with SHA-256 integrity envelope
node bin/api-iac-gate.mjs scan . --json

# List all deterministic rules
node bin/api-iac-gate.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/git/runtime error.

## Rules

### API Contract Diff & OWASP API Top 10 (2023)

| Rule ID | Severity | Description |
| --- | --- | --- |
| `API_ENDPOINT_REMOVED` | `error` | Removed path or HTTP method between base and head OpenAPI/Swagger specs. |
| `API_REQUIRED_PARAM_ADDED` | `error` | New required parameter, optional→required change, or new required request body field. |
| `API_RESPONSE_SCHEMA_NARROWED` | `error` | Removed `2xx` response, removed response property, or incompatible type change. |
| `API_AUTH_REMOVED_OR_WEAKENED` | `error` / `warning` | Auth removed on diff (`error`), or OWASP API Top 10 static risks: cleartext `http://` server, wildcard `*` CORS, non-public `security: []`, sensitive query param (`warning`). |
| `PROTO_BREAKING_CHANGE` | `error` | `.proto` removed message/enum/service/RPC, changed field number/type/label, reused tag, or unreserved field/enum deletion. |

### IaC Blast-Radius Rules

| Rule ID | Severity | Description |
| --- | --- | --- |
| `IAC_PUBLIC_INGRESS_EXPOSURE` | `error` | `0.0.0.0/0` or `::/0` ingress on SSH (`22`), RDP (`3389`), DB (`5432`/`3306`/`6379`/`27017`/`1433`/`9200`), or unrestricted port ranges (Terraform, K8s `hostPort`, Compose). |
| `IAC_WILDCARD_IAM_PRIVILEGE` | `error` | `Effect: Allow` IAM policy granting `*` or `service:*` action on `*` resource (Terraform HCL/JSON, IAM JSON). |
| `IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET` | `error` | `encrypted = false`, `storage_encrypted = false`, `publicly_accessible = true`, public S3 ACL, or disabled S3 public access block. |
| `K8S_PRIVILEGED_OR_ROOT_CONTAINER` | `error` / `warning` | `privileged: true`, `allowPrivilegeEscalation: true`, `runAsUser: 0`, `hostNetwork`/`hostPID`/`hostIPC`, `SYS_ADMIN`/`NET_ADMIN`/`ALL`, or `automountServiceAccountToken: true`. |
| `K8S_MISSING_RESOURCE_LIMITS` | `warning` | Workload container missing `resources.limits.cpu`/`memory` or using mutable `:latest` image tag. |
| `DOCKERFILE_UNSAFE_PRACTICE` | `error` / `warning` | Missing/root final `USER`, `curl/wget | sh`, `ADD http(s)://`, or hard-coded secrets in `ENV`/`ARG` (placeholders ignored). |

## Configuration (`.datadock-policy.json`)

```json
{
  "failOn": "error",
  "strict": false,
  "allowPublicPorts": [80, 443],
  "disableRules": [],
  "ruleSeverities": {
    "K8S_MISSING_RESOURCE_LIMITS": "error"
  },
  "ignorePaths": ["examples/legacy"]
}
```

## License

MIT © 2026 DataDock Labs

## Companion IDE Tools (DataDock Labs)

- **JetBrains IDEs (Free, Offline):** [API Contract & OWASP Guard on JetBrains Marketplace](https://plugins.jetbrains.com/plugin/37728-api-contract--owasp-guard)
- **VS Code & `stdio` MCP (Free, Offline):** [AI-Agent Safety Rail & Policy Workbench on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=datadock-labs.ai-agent-safety-rail)
