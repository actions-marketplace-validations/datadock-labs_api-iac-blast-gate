import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveConfig, runPolicyGate, scanDirectory } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function collectTextFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) collectTextFiles(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

describe('Package, Node24 Action & Repository Hygiene', () => {
  it('package.json has zero dependencies, ESM type, MIT license, bin, exports, and Node >= 18', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.name, '@datadock-labs/api-iac-blast-gate');
    assert.equal(pkg.version, '1.0.0');
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.bin['api-iac-gate'], './bin/api-iac-gate.mjs');
    assert.equal(pkg.exports['.'], './src/index.js');
    assert.equal(pkg.engines.node, '>=18');
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
  });

  it('action.yml uses node24, description <= 125 chars, orange alert-triangle branding, and all inputs/outputs', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.ok(yml.includes('name: "API Contract Diff & IaC Blast-Radius Gate"'));
    assert.ok(yml.includes('using: "node24"'));
    assert.ok(yml.includes('main: "bin/action-entry.mjs"'));
    assert.ok(yml.includes('icon: alert-triangle'));
    assert.ok(yml.includes('color: orange'));

    const descMatch = yml.match(/^description:\s*"([^"]+)"/m);
    assert.ok(descMatch, 'action.yml must have top-level description');
    assert.ok(
      descMatch[1].length <= 125,
      `action.yml description too long (${descMatch[1].length} > 125): ${descMatch[1]}`,
    );

    for (const input of [
      'path:',
      'base-ref:',
      'head-ref:',
      'fail-on:',
      'strict:',
      'config:',
      'disable-rules:',
      'sarif-file:',
      'csv-file:',
      'write-summary:',
    ]) {
      assert.ok(yml.includes(input), `action.yml missing input ${input}`);
    }

    for (const output of [
      'status:',
      'api-breaking:',
      'iac-findings:',
      'errors:',
      'warnings:',
      'sarif-file:',
    ]) {
      assert.ok(yml.includes(output), `action.yml missing output ${output}`);
    }
  });

  it('all repository files are UTF-8 without BOM and use LF line endings', () => {
    const files = collectTextFiles(REPO_ROOT);
    assert.ok(files.length >= 20);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const buf = fs.readFileSync(abs);
      assert.ok(
        !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
        `UTF-8 BOM found in ${rel}`,
      );
      const text = buf.toString('utf8');
      assert.ok(!text.includes('\r\n'), `CRLF line endings found in ${rel}`);
    }
  });

  it('source files contain zero outbound network imports or fetch calls', () => {
    const srcFiles = collectTextFiles(path.join(REPO_ROOT, 'src')).concat(
      collectTextFiles(path.join(REPO_ROOT, 'bin')),
    );
    for (const abs of srcFiles) {
      const rel = path.relative(REPO_ROOT, abs);
      const text = fs.readFileSync(abs, 'utf8');
      assert.ok(!/from\s+['"]node:(?:http|https|http2|net|tls|dns|dgram)['"]/.test(text), `Network module import in ${rel}`);
      assert.ok(!/\bfetch\s*\(/.test(text), `fetch() call found in ${rel}`);
    }
  });

  it('passes dogfood self-scan with zero errors and zero warnings', () => {
    const config = resolveConfig({ rootDir: REPO_ROOT });
    const scan = scanDirectory(REPO_ROOT, config);
    const report = runPolicyGate(scan, config);
    assert.equal(report.status, 'pass');
    assert.equal(report.counts.errors, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.counts.warnings, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.externalEgress, false);
    assert.equal(report.piiCollected, false);
  });
});
