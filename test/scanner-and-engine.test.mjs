import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  GitDiffError,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  scanGitDiff,
  validateGitRef,
} from '../src/index.js';

function createTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function git(cwd, args) {
  execFileSync('git', args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
}

describe('Scanner, Real Git Diff & Policy Engine', () => {
  it('rejects option-injection and malformed git refs', () => {
    for (const bad of ['', '--upload-pack=evil', '-c', 'HEAD\0x', 'main branch']) {
      assert.throws(() => validateGitRef(bad, 'base-ref'), GitDiffError);
    }
    assert.equal(validateGitRef('origin/main', 'base-ref'), 'origin/main');
    assert.equal(validateGitRef('HEAD~1', 'head-ref'), 'HEAD~1');
  });

  it('runs real git repo diff across OpenAPI, Protobuf, and Terraform changes', () => {
    const tmp = createTempDir('api-iac-git-');
    try {
      git(tmp, ['init', '-b', 'main']);
      git(tmp, ['config', 'user.email', 'test@datadock.local']);
      git(tmp, ['config', 'user.name', 'Test User']);

      fs.writeFileSync(path.join(tmp, 'openapi.yaml'), `
openapi: "3.0.3"
info:
  title: Core API
  version: "1.0.0"
security:
  - bearerAuth: []
paths:
  /users:
    get:
      responses:
        "200":
          description: OK
  /users/{id}:
    delete:
      responses:
        "204":
          description: Deleted
`);
      fs.writeFileSync(path.join(tmp, 'user.proto'), `
syntax = "proto3";
message User {
  string id = 1;
  string email = 2;
}
`);
      git(tmp, ['add', '.']);
      git(tmp, ['commit', '-m', 'base contracts']);

      git(tmp, ['checkout', '-b', 'feat/breaking']);
      fs.writeFileSync(path.join(tmp, 'openapi.yaml'), `
openapi: "3.0.3"
info:
  title: Core API
  version: "2.0.0"
security:
  - bearerAuth: []
paths:
  /users:
    get:
      security: []
      responses:
        "200":
          description: OK
`);
      fs.writeFileSync(path.join(tmp, 'user.proto'), `
syntax = "proto3";
message User {
  string id = 1;
}
`);
      fs.writeFileSync(path.join(tmp, 'main.tf'), `
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`);
      git(tmp, ['add', '.']);
      git(tmp, ['commit', '-m', 'breaking changes']);

      const config = resolveConfig({ rootDir: tmp });
      const scan = scanGitDiff(tmp, { baseRef: 'main', headRef: 'HEAD' }, config);
      assert.equal(scan.mode, 'diff');
      assert.equal(scan.apiDiffPairs.length, 2);

      const report = runPolicyGate(scan, config);
      assert.equal(report.status, 'fail');
      assert.equal(report.failed, true);
      assert.ok(report.findings.some((f) => f.ruleId === 'API_ENDPOINT_REMOVED'));
      assert.ok(report.findings.some((f) => f.ruleId === 'API_AUTH_REMOVED_OR_WEAKENED' && f.severity === 'error'));
      assert.ok(report.findings.some((f) => f.ruleId === 'PROTO_BREAKING_CHANGE'));
      assert.ok(report.findings.some((f) => f.ruleId === 'IAC_PUBLIC_INGRESS_EXPOSURE'));
      assert.equal(report.externalEgress, false);
      assert.equal(report.piiCollected, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('loads .datadock-policy.json and honors disableRules, ruleSeverities, failOn, and strict', () => {
    const tmp = createTempDir('api-iac-cfg-');
    try {
      fs.writeFileSync(path.join(tmp, '.datadock-policy.json'), JSON.stringify({
        failOn: 'warning',
        disableRules: ['K8S_MISSING_RESOURCE_LIMITS'],
        ruleSeverities: {
          IAC_PUBLIC_INGRESS_EXPOSURE: 'warning',
        },
      }));
      fs.writeFileSync(path.join(tmp, 'sg.tf'), `
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`);
      fs.writeFileSync(path.join(tmp, 'deploy.yaml'), `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: ghcr.io/acme/web:latest
`);
      const config = resolveConfig({ rootDir: tmp });
      const report = runPolicyGate(scanDirectory(tmp, config), config);
      assert.equal(report.status, 'fail');
      assert.equal(report.counts.errors, 0);
      assert.equal(report.counts.warnings, 1);
      assert.equal(report.findings[0].ruleId, 'IAC_PUBLIC_INGRESS_EXPOSURE');
      assert.equal(report.findings[0].severity, 'warning');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('passes when failOn is none even with errors', () => {
    const tmp = createTempDir('api-iac-none-');
    try {
      fs.writeFileSync(path.join(tmp, 'Dockerfile'), 'FROM alpine\nUSER root\n');
      const config = resolveConfig({ rootDir: tmp, overrides: { failOn: 'none' } });
      const report = runPolicyGate(scanDirectory(tmp, config), config);
      assert.equal(report.status, 'pass');
      assert.equal(report.failed, false);
      assert.ok(report.counts.warnings >= 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('detects deleted API contract file in git diff mode', () => {
    const tmp = createTempDir('api-iac-del-');
    try {
      git(tmp, ['init', '-b', 'main']);
      git(tmp, ['config', 'user.email', 'test@datadock.local']);
      git(tmp, ['config', 'user.name', 'Test User']);
      fs.writeFileSync(path.join(tmp, 'orders.proto'), 'syntax = "proto3";\nmessage Order { string id = 1; }\n');
      git(tmp, ['add', '.']);
      git(tmp, ['commit', '-m', 'add proto']);
      git(tmp, ['checkout', '-b', 'feat/drop']);
      fs.unlinkSync(path.join(tmp, 'orders.proto'));
      git(tmp, ['add', '-A']);
      git(tmp, ['commit', '-m', 'drop proto']);

      const report = runPolicyGate(scanGitDiff(tmp, { baseRef: 'main', headRef: 'HEAD' }));
      assert.equal(report.status, 'fail');
      assert.ok(report.findings.some((f) => f.ruleId === 'PROTO_BREAKING_CHANGE' && f.message.includes('Removed API contract file')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
