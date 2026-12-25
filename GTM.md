# Go-To-Market Notes (`GTM.md`)

## Positioning
**API Contract Diff & IaC Blast-Radius Gate** targets platform, API, and DevSecOps teams that want a single deterministic, offline PR gate covering both breaking API contract changes (OpenAPI/Swagger/Protobuf + OWASP API Top 10) and cloud/container blast-radius misconfigurations (Terraform, IAM, Kubernetes, Docker) without vendor lock-in, SaaS tokens, or data egress.

## Differentiators
- Zero runtime/dev dependencies — instant startup on `node24` GitHub Actions runners.
- Zero external egress / zero API keys — safe for regulated and air-gapped CI.
- Dual-domain PR diff: catches breaking API specs and risky IaC changes in one SARIF 2.1.0 report & Step Summary table.

## Distribution (Post-Launch / Policy-Compliant)
- GitHub Marketplace Action (free, open-source MIT, `node24`).
- npm CLI package `@datadock-labs/api-iac-blast-gate`.
- Technical developer notes on GitHub Discussions, Show HN, and relevant engineering communities when live.
