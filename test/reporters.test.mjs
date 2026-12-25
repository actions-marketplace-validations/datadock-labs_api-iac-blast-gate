import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
} from '../src/index.js';

const SAMPLE_REPORT = {
  tool: {
    name: 'API Contract Diff & IaC Blast-Radius Gate',
    version: '1.0.0',
    informationUri: 'https://github.com/datadock-labs/api-iac-blast-gate',
  },
  mode: 'diff',
  baseRef: 'main',
  headRef: 'HEAD',
  status: 'fail',
  failed: true,
  failOn: 'error',
  strict: false,
  counts: {
    filesScanned: 3,
    apiSpecsScanned: 1,
    apiSpecsDiffed: 1,
    iacFilesScanned: 2,
    apiBreaking: 1,
    iacFindings: 1,
    errors: 1,
    warnings: 1,
    total: 2,
  },
  rulesEvaluated: ['API_ENDPOINT_REMOVED', 'K8S_MISSING_RESOURCE_LIMITS'],
  findings: [
    {
      ruleId: 'API_ENDPOINT_REMOVED',
      severity: 'error',
      file: 'api/openapi.yaml',
      line: 12,
      message: '=SUM(1,2) removed endpoint | pipe',
      remediation: 'Restore endpoint',
    },
    {
      ruleId: 'K8S_MISSING_RESOURCE_LIMITS',
      severity: 'warning',
      file: 'k8s/app.yaml',
      line: 20,
      message: '+cmd missing limits',
      remediation: 'Set cpu/memory limits',
    },
  ],
  summarySha256: 'abc123',
  externalEgress: false,
  piiCollected: false,
  durationMs: 4,
};

describe('Reporters (SARIF 2.1.0, Markdown, JSON, CSV)', () => {
  it('emits valid SARIF 2.1.0 with rules, results, locations, and zero-egress properties', () => {
    const sarif = JSON.parse(formatSarif(SAMPLE_REPORT));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
    assert.equal(sarif.runs[0].results.length, 2);
    assert.equal(sarif.runs[0].results[0].level, 'error');
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 12);
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'api/openapi.yaml');
  });

  it('emits Markdown PR summary table with escaped pipes and metrics', () => {
    const md = formatMarkdown(SAMPLE_REPORT);
    assert.ok(md.includes('FAIL'));
    assert.ok(md.includes('API_ENDPOINT_REMOVED'));
    assert.ok(md.includes('\\| pipe'));
    assert.ok(md.includes('`main` .. `HEAD`'));
    assert.ok(md.includes('`false` / `false`'));
  });

  it('emits JSON report with verifiable SHA-256 integrity envelope', () => {
    const parsed = JSON.parse(formatJson(SAMPLE_REPORT));
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const copy = { ...parsed };
    delete copy.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(copy)).digest('hex');
    assert.equal(parsed.integrity.sha256, expected);
  });

  it('emits RFC 4180 CRLF CSV with CWE-1236 formula injection neutralization', () => {
    const csv = formatCsv(SAMPLE_REPORT);
    assert.ok(csv.includes('\r\n'));
    assert.ok(!csv.replace(/\r\n/g, '').includes('\n'));
    const lines = csv.trim().split('\r\n');
    assert.equal(lines.length, 3);
    assert.equal(lines[0], 'severity,ruleId,file,line,message,remediation');
    assert.ok(lines[1].includes("'=SUM(1,2)"));
    assert.ok(lines[2].includes("'+cmd"));
  });
});
