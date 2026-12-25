import { auditApiSpec, diffApiSpecs, parseOpenApiSpec, parseProtoSpec } from './apiContract.js';
import {
  scanDockerfile,
  scanDockerCompose,
  scanIamJson,
  scanKubernetesYaml,
  scanTerraform,
} from './iacGuard.js';
import { createDefaultConfig, shouldFailGate } from './config.js';
import { sha256Hex } from './utils.js';

export const TOOL_NAME = 'API Contract Diff & IaC Blast-Radius Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/api-iac-blast-gate';

export const ALL_RULES = [
  {
    id: 'API_ENDPOINT_REMOVED',
    title: 'API Endpoint or Method Removed',
    category: 'api-contract',
    defaultSeverity: 'error',
    description: 'Detects removed paths or HTTP methods between base and head OpenAPI/Swagger specifications.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'API_REQUIRED_PARAM_ADDED',
    title: 'Required API Parameter or Body Field Added',
    category: 'api-contract',
    defaultSeverity: 'error',
    description: 'Detects new required parameters, optional-to-required changes, or new required request body fields.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'API_RESPONSE_SCHEMA_NARROWED',
    title: 'API Response Schema Narrowed',
    category: 'api-contract',
    defaultSeverity: 'error',
    description: 'Detects removed 2xx success responses, deleted response properties, or incompatible response field type changes.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'API_AUTH_REMOVED_OR_WEAKENED',
    title: 'API Authentication Removed or OWASP API Risk',
    category: 'api-security',
    defaultSeverity: 'error',
    description: 'Detects removed authentication requirements on diff, or OWASP API Top 10 (2023) risks such as cleartext HTTP servers, wildcard CORS, empty security overrides, and sensitive query parameters.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'PROTO_BREAKING_CHANGE',
    title: 'Protobuf Breaking Change',
    category: 'api-contract',
    defaultSeverity: 'error',
    description: 'Detects removed messages/enums/services/RPCs, changed field numbers/types, reused tags, or unreserved field deletions in .proto contracts.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'IAC_PUBLIC_INGRESS_EXPOSURE',
    title: 'IaC Public Ingress Exposure',
    category: 'iac-blast-radius',
    defaultSeverity: 'error',
    description: 'Detects 0.0.0.0/0 or ::/0 ingress rules exposing SSH, RDP, databases, or unrestricted port ranges.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'IAC_WILDCARD_IAM_PRIVILEGE',
    title: 'IaC Wildcard IAM Privilege',
    category: 'iac-blast-radius',
    defaultSeverity: 'error',
    description: 'Detects Allow IAM policies granting wildcard actions (* or service:*) on wildcard resource (*).',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET',
    title: 'Unencrypted Storage or Public Bucket',
    category: 'iac-blast-radius',
    defaultSeverity: 'error',
    description: 'Detects unencrypted RDS/EBS/storage resources, publicly accessible databases, or public S3 bucket ACL/policy settings.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
    title: 'Privileged or Root Container',
    category: 'iac-blast-radius',
    defaultSeverity: 'error',
    description: 'Detects privileged containers, privilege escalation, root UID, host namespaces, dangerous capabilities, or explicit automountServiceAccountToken.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'K8S_MISSING_RESOURCE_LIMITS',
    title: 'Missing Container Resource Limits or :latest Tag',
    category: 'iac-blast-radius',
    defaultSeverity: 'warning',
    description: 'Flags Kubernetes workload containers missing CPU/memory limits or referencing mutable :latest image tags.',
    helpUri: `${TOOL_URI}#rules`,
  },
  {
    id: 'DOCKERFILE_UNSAFE_PRACTICE',
    title: 'Unsafe Dockerfile Practice',
    category: 'iac-blast-radius',
    defaultSeverity: 'error',
    description: 'Detects missing/root final USER, remote ADD URLs, curl/wget piped to shell, and hard-coded secrets in ENV/ARG.',
    helpUri: `${TOOL_URI}#rules`,
  },
];

const API_RULE_IDS = new Set([
  'API_ENDPOINT_REMOVED',
  'API_REQUIRED_PARAM_ADDED',
  'API_RESPONSE_SCHEMA_NARROWED',
  'API_AUTH_REMOVED_OR_WEAKENED',
  'PROTO_BREAKING_CHANGE',
]);

const IAC_RULE_IDS = new Set([
  'IAC_PUBLIC_INGRESS_EXPOSURE',
  'IAC_WILDCARD_IAM_PRIVILEGE',
  'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET',
  'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
  'K8S_MISSING_RESOURCE_LIMITS',
  'DOCKERFILE_UNSAFE_PRACTICE',
]);

function applyRulePolicy(rawFindings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => r.toUpperCase()));
  const overrides = config.ruleSeverities || {};
  const result = [];

  for (const f of rawFindings) {
    const id = String(f.ruleId || '').toUpperCase();
    if (disabled.has(id)) continue;
    const override = overrides[id];
    if (override === 'off') continue;
    const severity = override || (f.severity === 'error' ? 'error' : 'warning');
    result.push({
      ruleId: id,
      severity,
      file: f.file || '.',
      line: Number.isInteger(f.line) && f.line > 0 ? f.line : 1,
      message: String(f.message || ''),
      remediation: String(f.remediation || ''),
    });
  }

  result.sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === 'error' ? -1 : 1;
    const fileCmp = a.file.localeCompare(b.file);
    if (fileCmp !== 0) return fileCmp;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  return result;
}

export function runPolicyGate(scanResult, configInput = {}) {
  const startedAt = Date.now();
  const config = { ...createDefaultConfig(), ...configInput };
  const files = scanResult?.files || [];
  const apiDiffPairs = scanResult?.apiDiffPairs || [];
  const rawFindings = [];

  let apiSpecsScanned = 0;
  let apiSpecsDiffed = 0;
  let iacFilesScanned = 0;

  // 1. Run API contract breaking-change diffs
  for (const pair of apiDiffPairs) {
    apiSpecsDiffed += 1;
    if (pair.deleted) {
      rawFindings.push({
        ruleId: pair.kind === 'proto' ? 'PROTO_BREAKING_CHANGE' : 'API_ENDPOINT_REMOVED',
        severity: 'error',
        file: pair.path,
        line: 1,
        message: `Removed API contract file '${pair.path}'.`,
        remediation: 'Restore the contract file or migrate consumers before deleting it.',
      });
      continue;
    }

    if (pair.kind === 'openapi') {
      const baseSpec = parseOpenApiSpec(pair.baseContent, pair.path);
      const headSpec = parseOpenApiSpec(pair.headContent, pair.path);
      if (baseSpec && headSpec) {
        rawFindings.push(...diffApiSpecs(baseSpec, headSpec));
      }
    } else if (pair.kind === 'proto') {
      const baseProto = parseProtoSpec(pair.baseContent, pair.path);
      const headProto = parseProtoSpec(pair.headContent, pair.path);
      rawFindings.push(...diffApiSpecs(baseProto, headProto));
    }
  }

  // 2. Run static API Top 10 & IaC blast-radius checks across scanned files
  for (const fileEntry of files) {
    if (fileEntry.isBinary || fileEntry.skippedLarge) continue;
    const { path: relPath, content, kind } = fileEntry;

    if (kind === 'openapi') {
      apiSpecsScanned += 1;
      const spec = parseOpenApiSpec(content, relPath);
      if (spec) rawFindings.push(...auditApiSpec(spec));
    } else if (kind === 'proto') {
      apiSpecsScanned += 1;
    } else if (kind === 'terraform') {
      iacFilesScanned += 1;
      rawFindings.push(...scanTerraform(content, relPath, config));
    } else if (kind === 'iam-json') {
      iacFilesScanned += 1;
      rawFindings.push(...scanIamJson(content, relPath));
    } else if (kind === 'kubernetes') {
      iacFilesScanned += 1;
      rawFindings.push(...scanKubernetesYaml(content, relPath, config));
    } else if (kind === 'docker-compose') {
      iacFilesScanned += 1;
      rawFindings.push(...scanDockerCompose(content, relPath, config));
    } else if (kind === 'dockerfile') {
      iacFilesScanned += 1;
      rawFindings.push(...scanDockerfile(content, relPath));
    }
  }

  const findings = applyRulePolicy(rawFindings, config);
  const errors = findings.filter((f) => f.severity === 'error').length;
  const warnings = findings.filter((f) => f.severity === 'warning').length;
  const apiBreaking = findings.filter((f) => API_RULE_IDS.has(f.ruleId)).length;
  const iacFindings = findings.filter((f) => IAC_RULE_IDS.has(f.ruleId)).length;

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: config.failOn,
    strict: config.strict,
  });

  const disabledSet = new Set((config.disableRules || []).map((r) => r.toUpperCase()));
  const rulesEvaluated = ALL_RULES
    .filter((r) => !disabledSet.has(r.id) && (config.ruleSeverities || {})[r.id] !== 'off')
    .map((r) => r.id);

  const summarySeed = JSON.stringify({
    mode: scanResult?.mode || 'scan',
    apiSpecsScanned,
    apiSpecsDiffed,
    iacFilesScanned,
    findings: findings.map((f) => `${f.severity}:${f.ruleId}:${f.file}:${f.line}:${f.message}`),
  });

  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
    },
    mode: scanResult?.mode || 'scan',
    baseRef: scanResult?.baseRef || null,
    headRef: scanResult?.headRef || null,
    status: failed ? 'fail' : 'pass',
    failed,
    failOn: config.failOn,
    strict: Boolean(config.strict),
    counts: {
      filesScanned: files.length,
      apiSpecsScanned,
      apiSpecsDiffed,
      iacFilesScanned,
      apiBreaking,
      iacFindings,
      errors,
      warnings,
      total: findings.length,
    },
    rulesEvaluated,
    findings,
    summarySha256: sha256Hex(summarySeed),
    externalEgress: false,
    piiCollected: false,
    durationMs: Date.now() - startedAt,
  };
}
