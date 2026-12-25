import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'api-iac-gate.mjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'api-iac-cli-'));
}

describe('CLI & GitHub node24 Action Entry Point', () => {
  it('CLI --help, --version, and rules --json succeed with exit 0', () => {
    const helpRes = spawnSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
    assert.equal(helpRes.status, 0);
    assert.ok(helpRes.stdout.includes('api-iac-gate diff --base'));

    const verRes = spawnSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' });
    assert.equal(verRes.status, 0);
    assert.equal(verRes.stdout.trim(), '1.0.0');

    const rulesRes = spawnSync(process.execPath, [CLI_PATH, 'rules', '--json'], { encoding: 'utf8' });
    assert.equal(rulesRes.status, 0);
    const rules = JSON.parse(rulesRes.stdout);
    assert.equal(rules.length, 11);
  });

  it('CLI returns exit 0 on clean directory and writes SARIF/CSV files', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'Dockerfile'), 'FROM node:22-alpine\nUSER 10001\n');
      const sarifPath = path.join(tmp, 'out.sarif');
      const csvPath = path.join(tmp, 'out.csv');
      const res = spawnSync(
        process.execPath,
        [CLI_PATH, 'scan', tmp, '--json', '--sarif', sarifPath, '--csv', csvPath],
        { encoding: 'utf8' },
      );
      assert.equal(res.status, 0);
      const report = JSON.parse(res.stdout);
      assert.equal(report.status, 'pass');
      assert.ok(fs.existsSync(sarifPath));
      assert.ok(fs.existsSync(csvPath));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI returns exit 1 when policy violation is detected and exit 2 on invalid usage', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'bad.tf'), `
resource "aws_db_instance" "db" {
  storage_encrypted = false
}
`);
      const failRes = spawnSync(process.execPath, [CLI_PATH, 'scan', tmp], { encoding: 'utf8' });
      assert.equal(failRes.status, 1);
      assert.ok(failRes.stdout.includes('IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET'));

      const usageRes = spawnSync(process.execPath, [CLI_PATH, 'diff'], { encoding: 'utf8' });
      assert.equal(usageRes.status, 2);
      assert.ok(usageRes.stderr.includes('--base'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('runAction writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, SARIF, and CSV', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'iam.json'), JSON.stringify({
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }],
      }));
      const ghOutput = path.join(tmp, 'gh_output.txt');
      const ghSummary = path.join(tmp, 'gh_summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        INPUT_PATH: '.',
        'INPUT_FAIL-ON': 'error',
        'INPUT_SARIF-FILE': 'reports/gate.sarif',
        'INPUT_CSV-FILE': 'reports/gate.csv',
        'INPUT_WRITE-SUMMARY': 'true',
        GITHUB_OUTPUT: ghOutput,
        GITHUB_STEP_SUMMARY: ghSummary,
      });

      assert.equal(report.status, 'fail');
      assert.equal(report.counts.iacFindings, 1);
      const outText = fs.readFileSync(ghOutput, 'utf8');
      assert.ok(outText.includes('status=fail'));
      assert.ok(outText.includes('iac-findings=1'));
      assert.ok(outText.includes('errors=1'));
      assert.ok(outText.includes('sarif-file=reports/gate.sarif'));
      assert.ok(fs.readFileSync(ghSummary, 'utf8').includes('IAC_WILDCARD_IAM_PRIVILEGE'));
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'gate.sarif')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'gate.csv')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
