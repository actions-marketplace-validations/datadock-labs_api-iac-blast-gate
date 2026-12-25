# Operations Runbook (`OPS.md`)

## Architecture & Guarantees
- **Package:** `@datadock-labs/api-iac-blast-gate` (Node ESM, `>=18`, GitHub Action `runs: using: "node24"`).
- **Dependencies:** Zero runtime and zero dev dependencies.
- **Network / Data:** Zero outbound network egress (`externalEgress: false`), zero API keys, zero PII collection (`piiCollected: false`).
- **Git Execution Safety:** Uses `execFileSync('git', [...])` without shell invocation; all refs are rejected if empty, starting with `-`, or containing whitespace/NUL.

## Verification
```bash
npm test
node bin/api-iac-gate.mjs scan . --json
```

## Release Checklist
1. Confirm `action.yml` specifies `using: "node24"` and `description` is `<= 125` characters.
2. Confirm `package.json` has `dependencies: {}` and `devDependencies: {}`.
3. Confirm all files are UTF-8 (no BOM) with LF line endings.
4. Run `npm test` — all tests must pass with zero failures.
5. Tag release (`v1.0.0` and moving major tag `v1`) only after user/orchestrator approval.
