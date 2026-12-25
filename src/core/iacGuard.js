import { getBasename, getLineNumber, stripQuotes, toPosixPath } from './utils.js';
import { parseYamlDocuments } from './yaml.js';

const SENSITIVE_PORTS = new Map([
  [22, 'SSH'],
  [3389, 'RDP'],
  [5432, 'PostgreSQL'],
  [3306, 'MySQL'],
  [6379, 'Redis'],
  [27017, 'MongoDB'],
  [1433, 'MSSQL'],
  [9200, 'Elasticsearch'],
]);

const K8S_WORKLOAD_KINDS = new Set([
  'Pod',
  'Deployment',
  'StatefulSet',
  'DaemonSet',
  'ReplicaSet',
  'Job',
  'CronJob',
]);

const PUBLIC_CIDRS = new Set(['0.0.0.0/0', '::/0']);
const SECRET_ENV_NAME_RE = /(?:^|_)(?:SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|SECRET_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|DB_PASS|TOKEN)(?:$|_)/i;
const PLACEHOLDER_VALUE_RE = /^(?:changeme|change[_-]?me|example|dummy|sample|test|placeholder|todo|none|null|redacted|xxx+|your[_-].*|<[^>]+>|\$\{?.*\}?|%\{?.*\}?|""|''|false|true|0|1)$/i;

function isPlaceholderSecret(val) {
  const cleaned = stripQuotes(String(val || '').trim());
  if (!cleaned || cleaned.length < 4) return true;
  if (cleaned.startsWith('$') || cleaned.startsWith('{{')) return true;
  if (PLACEHOLDER_VALUE_RE.test(cleaned)) return true;
  if (/^(?:example|dummy|fake|test|sample|placeholder|mock)[_-]/i.test(cleaned)) return true;
  return false;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function extractHclBlocks(text, keyword) {
  const blocks = [];
  const re = new RegExp(`\\b${keyword}\\s+"([^"]+)"(?:\\s+"([^"]+)")?\\s*\\{`, 'g');
  let m;
  while ((m = re.exec(text)) !== null) {
    const startBrace = m.index + m[0].length - 1;
    let depth = 0;
    let inString = false;
    let endBrace = -1;
    for (let i = startBrace; i < text.length; i += 1) {
      const ch = text[i];
      if (ch === '\\' && inString) {
        i += 1;
        continue;
      }
      if (ch === '"') {
        inString = !inString;
        continue;
      }
      if (inString) continue;
      if (ch === '#') {
        while (i < text.length && text[i] !== '\n') i += 1;
        continue;
      }
      if (ch === '{') depth += 1;
      else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          endBrace = i;
          break;
        }
      }
    }
    if (endBrace !== -1) {
      blocks.push({
        type: m[1],
        name: m[2] || '',
        body: text.slice(startBrace + 1, endBrace),
        startIndex: m.index,
        line: getLineNumber(text, m.index),
      });
    }
  }
  return blocks;
}

function extractNamedSubBlocks(body, keyword) {
  const subs = [];
  const re = new RegExp(`\\b${keyword}\\s*\\{`, 'g');
  let m;
  while ((m = re.exec(body)) !== null) {
    const startBrace = m.index + m[0].length - 1;
    let depth = 0;
    let inString = false;
    let endBrace = -1;
    for (let i = startBrace; i < body.length; i += 1) {
      const ch = body[i];
      if (ch === '\\' && inString) {
        i += 1;
        continue;
      }
      if (ch === '"') {
        inString = !inString;
        continue;
      }
      if (inString) continue;
      if (ch === '{') depth += 1;
      else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          endBrace = i;
          break;
        }
      }
    }
    if (endBrace !== -1) {
      subs.push({
        body: body.slice(startBrace + 1, endBrace),
        offset: m.index,
      });
    }
  }
  return subs;
}

function stripHclComments(source) {
  const lines = String(source || '').split('\n');
  return lines
    .map((line) => {
      let inDouble = false;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line[i];
        if (ch === '\\' && inDouble) {
          i += 1;
          continue;
        }
        if (ch === '"') {
          inDouble = !inDouble;
          continue;
        }
        if (!inDouble && (ch === '#' || (ch === '/' && line[i + 1] === '/'))) {
          return line.slice(0, i);
        }
      }
      return line;
    })
    .join('\n');
}

function parseHclStringList(body, attrName) {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*\\[([^\\]]*)\\]`);
  const m = body.match(re);
  if (!m) return [];
  return m[1]
    .split(',')
    .map((s) => stripQuotes(s.trim()))
    .filter(Boolean);
}

function checkPortExposure(fromPort, toPort, protocol, allowedPorts) {
  const proto = String(protocol || 'tcp').toLowerCase();
  if (proto === '-1' || proto === 'all') {
    return { exposed: true, label: 'all protocols/ports' };
  }
  if (!Number.isInteger(fromPort) || !Number.isInteger(toPort)) {
    return { exposed: false, label: '' };
  }
  if (fromPort === 0 && toPort === 0) {
    return { exposed: true, label: 'all ports (0-0)' };
  }
  if (fromPort === 0 && toPort >= 65535) {
    return { exposed: true, label: 'all ports (0-65535)' };
  }
  for (const [port, service] of SENSITIVE_PORTS.entries()) {
    if (allowedPorts.has(port)) continue;
    if (port >= fromPort && port <= toPort) {
      return { exposed: true, label: `port ${port} (${service})` };
    }
  }
  if (toPort - fromPort >= 1000) {
    return { exposed: true, label: `wide port range ${fromPort}-${toPort}` };
  }
  return { exposed: false, label: '' };
}

function auditIamPolicyObject(policyObj, filePath, rawText, findings) {
  if (!isPlainObject(policyObj)) return;
  const statements = Array.isArray(policyObj.Statement)
    ? policyObj.Statement
    : (isPlainObject(policyObj.Statement) ? [policyObj.Statement] : []);

  for (const stmt of statements) {
    if (!isPlainObject(stmt)) continue;
    const effect = String(stmt.Effect || 'Allow').toLowerCase();
    if (effect !== 'allow') continue;

    const actions = Array.isArray(stmt.Action) ? stmt.Action : (stmt.Action ? [stmt.Action] : []);
    const resources = Array.isArray(stmt.Resource) ? stmt.Resource : (stmt.Resource ? [stmt.Resource] : []);

    const hasWildcardAction = actions.some((a) => {
      const s = String(a).trim();
      return s === '*' || s === '*:*' || /^[a-z0-9-]+:\*$/i.test(s);
    });
    const hasWildcardResource = resources.some((r) => String(r).trim() === '*');

    if (hasWildcardAction && hasWildcardResource) {
      const idx = rawText.indexOf(String(actions.find((a) => String(a).includes('*')) || '*'));
      findings.push({
        ruleId: 'IAC_WILDCARD_IAM_PRIVILEGE',
        severity: 'error',
        file: filePath,
        line: getLineNumber(rawText, Math.max(0, idx)),
        message: `IAM policy allows wildcard action (${actions.join(', ')}) on wildcard resource '*'.`,
        remediation: 'Apply least-privilege by scoping Action and Resource to specific operations and ARNs.',
      });
    }
  }
}

export function scanTerraform(content, filePath, options = {}) {
  const findings = [];
  const raw = String(content || '');
  const cleaned = stripHclComments(raw);
  const posixPath = toPosixPath(filePath);
  const allowedPorts = new Set(options.allowPublicPorts || [80, 443]);

  // Scan resources
  const resources = extractHclBlocks(cleaned, 'resource');
  for (const res of resources) {
    // 1. Security Group / Network ACL ingress exposure
    if (
      res.type === 'aws_security_group' ||
      res.type === 'aws_security_group_rule' ||
      res.type === 'aws_vpc_security_group_ingress_rule' ||
      res.type === 'google_compute_firewall' ||
      res.type === 'azurerm_network_security_rule'
    ) {
      const ingressBlocks = res.type === 'aws_security_group'
        ? extractNamedSubBlocks(res.body, 'ingress')
        : [{ body: res.body, offset: 0 }];

      for (const ing of ingressBlocks) {
        if (res.type === 'aws_security_group_rule') {
          const typeMatch = ing.body.match(/\btype\s*=\s*"([^"]+)"/);
          if (typeMatch && typeMatch[1].toLowerCase() !== 'ingress') continue;
        }
        const cidrs = [
          ...parseHclStringList(ing.body, 'cidr_blocks'),
          ...parseHclStringList(ing.body, 'ipv6_cidr_blocks'),
          ...parseHclStringList(ing.body, 'source_ranges'),
        ];
        const singleCidrMatch = ing.body.match(/\bcidr_ipv[46]\s*=\s*"([^"]+)"/);
        if (singleCidrMatch) cidrs.push(singleCidrMatch[1]);
        const azureMatch = ing.body.match(/\bsource_address_prefix\s*=\s*"([^"]+)"/);
        if (azureMatch && (azureMatch[1] === '*' || azureMatch[1] === 'Internet')) {
          cidrs.push('0.0.0.0/0');
        }

        const publicCidr = cidrs.find((c) => PUBLIC_CIDRS.has(c.trim()));
        if (!publicCidr) continue;

        const fromMatch = ing.body.match(/\bfrom_port\s*=\s*(-?\d+)/);
        const toMatch = ing.body.match(/\bto_port\s*=\s*(-?\d+)/);
        const protoMatch = ing.body.match(/\b(?:ip_)?protocol\s*=\s*"?([^"\s]+)"?/);
        const fromPort = fromMatch ? Number(fromMatch[1]) : NaN;
        const toPort = toMatch ? Number(toMatch[1]) : NaN;
        const proto = protoMatch ? protoMatch[1] : 'tcp';

        const check = checkPortExposure(fromPort, toPort, proto, allowedPorts);
        if (check.exposed) {
          const line = getLineNumber(cleaned, res.startIndex + ing.offset);
          findings.push({
            ruleId: 'IAC_PUBLIC_INGRESS_EXPOSURE',
            severity: 'error',
            file: posixPath,
            line,
            message: `Terraform '${res.type}.${res.name}' exposes ${check.label} to ${publicCidr}.`,
            remediation: 'Restrict ingress CIDRs to trusted internal/VPN ranges or require a bastion/SSM Session Manager.',
          });
        }
      }
    }

    // 2. Embedded IAM policy JSON inside resource block (jsonencode or heredoc)
    if (
      res.type === 'aws_iam_policy' ||
      res.type === 'aws_iam_role_policy' ||
      res.type === 'aws_iam_user_policy' ||
      res.type === 'aws_iam_group_policy' ||
      res.type === 'aws_s3_bucket_policy'
    ) {
      const actionAll = /["']?Action["']?\s*[:=]\s*(?:["']\*["']|\[\s*["']\*["']\s*\])/i.test(res.body);
      const actionSvcWildcard = /["']?Action["']?\s*[:=]\s*(?:["'][a-z0-9-]+:\*["']|\[\s*["'][a-z0-9-]+:\*["']\s*\])/i.test(res.body);
      const resourceAll = /["']?Resource["']?\s*[:=]\s*(?:["']\*["']|\[\s*["']\*["']\s*\])/i.test(res.body);
      const isDeny = /["']?Effect["']?\s*[:=]\s*["']Deny["']/i.test(res.body);
      if ((actionAll || actionSvcWildcard) && resourceAll && !isDeny) {
        findings.push({
          ruleId: 'IAC_WILDCARD_IAM_PRIVILEGE',
          severity: 'error',
          file: posixPath,
          line: res.line,
          message: `Terraform '${res.type}.${res.name}' grants wildcard IAM Action on Resource '*'.`,
          remediation: 'Replace wildcard Action/Resource with scoped least-privilege permissions.',
        });
      }
    }

    // 3. Unencrypted storage or public bucket / DB
    if (res.type === 'aws_s3_bucket' || res.type === 'aws_s3_bucket_acl') {
      const aclMatch = res.body.match(/\bacl\s*=\s*"([^"]+)"/);
      if (aclMatch && /^(?:public-read|public-read-write|authenticated-read)$/i.test(aclMatch[1])) {
        findings.push({
          ruleId: 'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET',
          severity: 'error',
          file: posixPath,
          line: res.line,
          message: `S3 resource '${res.type}.${res.name}' sets public ACL '${aclMatch[1]}'.`,
          remediation: 'Use private ACL and enable aws_s3_bucket_public_access_block.',
        });
      }
    }

    if (res.type === 'aws_s3_bucket_public_access_block') {
      const disabledAttr = res.body.match(/\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b/);
      if (disabledAttr) {
        findings.push({
          ruleId: 'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET',
          severity: 'error',
          file: posixPath,
          line: res.line,
          message: `S3 public access block '${res.name}' disables '${disabledAttr[1]}'.`,
          remediation: `Set ${disabledAttr[1]} = true to prevent accidental public exposure.`,
        });
      }
    }

    if (/\bpublicly_accessible\s*=\s*true\b/.test(res.body)) {
      findings.push({
        ruleId: 'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET',
        severity: 'error',
        file: posixPath,
        line: res.line,
        message: `Resource '${res.type}.${res.name}' sets publicly_accessible = true.`,
        remediation: 'Place databases and storage inside private subnets with publicly_accessible = false.',
      });
    }

    if (/\b(?:storage_encrypted|encrypted)\s*=\s*false\b/.test(res.body)) {
      findings.push({
        ruleId: 'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET',
        severity: 'error',
        file: posixPath,
        line: res.line,
        message: `Resource '${res.type}.${res.name}' disables encryption at rest.`,
        remediation: 'Set encrypted = true / storage_encrypted = true using a KMS key.',
      });
    }
  }

  // Scan data "aws_iam_policy_document"
  const dataBlocks = extractHclBlocks(cleaned, 'data');
  for (const data of dataBlocks) {
    if (data.type !== 'aws_iam_policy_document') continue;
    const statements = extractNamedSubBlocks(data.body, 'statement');
    for (const stmt of statements) {
      const effectMatch = stmt.body.match(/\beffect\s*=\s*"([^"]+)"/);
      const effect = effectMatch ? effectMatch[1].toLowerCase() : 'allow';
      if (effect !== 'allow') continue;
      const actions = parseHclStringList(stmt.body, 'actions');
      const resourcesList = parseHclStringList(stmt.body, 'resources');
      const hasWildAction = actions.some((a) => a === '*' || a === '*:*' || /^[a-z0-9-]+:\*$/i.test(a));
      const hasWildRes = resourcesList.some((r) => r === '*');
      if (hasWildAction && hasWildRes) {
        findings.push({
          ruleId: 'IAC_WILDCARD_IAM_PRIVILEGE',
          severity: 'error',
          file: posixPath,
          line: getLineNumber(cleaned, data.startIndex + stmt.offset),
          message: `IAM policy document '${data.name}' allows wildcard actions (${actions.join(', ')}) on resource '*'.`,
          remediation: 'Scope IAM actions and resources to explicit least-privilege ARNs.',
        });
      }
    }
  }

  return findings;
}

export function scanIamJson(content, filePath) {
  const findings = [];
  const raw = String(content || '');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return findings;
  }
  auditIamPolicyObject(parsed, toPosixPath(filePath), raw, findings);
  return findings;
}

function getPodSpecFromK8sDoc(doc) {
  if (!isPlainObject(doc)) return null;
  if (doc.kind === 'Pod' && isPlainObject(doc.spec)) return doc.spec;
  if (doc.kind === 'CronJob' && isPlainObject(doc.spec?.jobTemplate?.spec?.template?.spec)) {
    return doc.spec.jobTemplate.spec.template.spec;
  }
  if (isPlainObject(doc.spec?.template?.spec)) return doc.spec.template.spec;
  return null;
}

function findLineForKey(rawText, needle, docStartLine = 1) {
  const lines = rawText.split('\n');
  for (let i = Math.max(0, docStartLine - 1); i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return docStartLine;
}

function auditContainerSecurityContext(ctx, containerName, docKind, filePath, rawText, docStartLine, findings) {
  if (!isPlainObject(ctx)) return;
  if (ctx.privileged === true) {
    findings.push({
      ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
      severity: 'error',
      file: filePath,
      line: findLineForKey(rawText, 'privileged', docStartLine),
      message: `${docKind} container '${containerName}' runs with privileged: true.`,
      remediation: 'Set privileged: false and grant only the minimum required Linux capabilities.',
    });
  }
  if (ctx.allowPrivilegeEscalation === true) {
    findings.push({
      ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
      severity: 'error',
      file: filePath,
      line: findLineForKey(rawText, 'allowPrivilegeEscalation', docStartLine),
      message: `${docKind} container '${containerName}' sets allowPrivilegeEscalation: true.`,
      remediation: 'Set allowPrivilegeEscalation: false in container securityContext.',
    });
  }
  if (ctx.runAsUser === 0) {
    findings.push({
      ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
      severity: 'error',
      file: filePath,
      line: findLineForKey(rawText, 'runAsUser', docStartLine),
      message: `${docKind} container '${containerName}' runs as root (runAsUser: 0).`,
      remediation: 'Set runAsNonRoot: true and a non-zero runAsUser (e.g. 10001).',
    });
  }
  const caps = Array.isArray(ctx.capabilities?.add) ? ctx.capabilities.add : [];
  for (const cap of caps) {
    const upper = String(cap).toUpperCase();
    if (upper === 'SYS_ADMIN' || upper === 'ALL' || upper === 'NET_ADMIN') {
      findings.push({
        ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
        severity: 'error',
        file: filePath,
        line: findLineForKey(rawText, String(cap), docStartLine),
        message: `${docKind} container '${containerName}' adds dangerous capability '${upper}'.`,
        remediation: 'Drop ALL capabilities and avoid adding SYS_ADMIN/NET_ADMIN/ALL.',
      });
    }
  }
}

export function scanKubernetesYaml(content, filePath, options = {}) {
  const findings = [];
  const raw = String(content || '');
  const posixPath = toPosixPath(filePath);
  const docs = parseYamlDocuments(raw);
  const allowedPorts = new Set(options.allowPublicPorts || [80, 443]);

  for (const { data: doc, startLine } of docs) {
    if (!isPlainObject(doc)) continue;
    const kind = typeof doc.kind === 'string' ? doc.kind : '';
    const apiVersion = typeof doc.apiVersion === 'string' ? doc.apiVersion : '';
    if (!kind || !apiVersion) continue;
    if (!K8S_WORKLOAD_KINDS.has(kind)) continue;

    const podSpec = getPodSpecFromK8sDoc(doc);
    if (!podSpec) continue;

    // Pod-level checks
    if (podSpec.hostNetwork === true) {
      findings.push({
        ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
        severity: 'error',
        file: posixPath,
        line: findLineForKey(raw, 'hostNetwork', startLine),
        message: `${kind} enables hostNetwork: true.`,
        remediation: 'Remove hostNetwork: true unless strictly required by a node-level daemon.',
      });
    }
    if (podSpec.hostPID === true) {
      findings.push({
        ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
        severity: 'error',
        file: posixPath,
        line: findLineForKey(raw, 'hostPID', startLine),
        message: `${kind} enables hostPID: true.`,
        remediation: 'Remove hostPID: true to maintain process namespace isolation.',
      });
    }
    if (podSpec.hostIPC === true) {
      findings.push({
        ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
        severity: 'error',
        file: posixPath,
        line: findLineForKey(raw, 'hostIPC', startLine),
        message: `${kind} enables hostIPC: true.`,
        remediation: 'Remove hostIPC: true to avoid sharing host IPC namespaces.',
      });
    }
    if (podSpec.automountServiceAccountToken === true) {
      findings.push({
        ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
        severity: 'warning',
        file: posixPath,
        line: findLineForKey(raw, 'automountServiceAccountToken', startLine),
        message: `${kind} explicitly enables automountServiceAccountToken: true.`,
        remediation: 'Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.',
      });
    }
    if (podSpec.securityContext?.runAsUser === 0) {
      findings.push({
        ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
        severity: 'error',
        file: posixPath,
        line: findLineForKey(raw, 'runAsUser', startLine),
        message: `${kind} pod securityContext sets runAsUser: 0 (root).`,
        remediation: 'Set runAsNonRoot: true and a non-zero UID.',
      });
    }

    const containers = [
      ...(Array.isArray(podSpec.containers) ? podSpec.containers : []),
      ...(Array.isArray(podSpec.initContainers) ? podSpec.initContainers : []),
    ];

    for (const c of containers) {
      if (!isPlainObject(c)) continue;
      const name = String(c.name || 'unnamed');
      auditContainerSecurityContext(c.securityContext, name, kind, posixPath, raw, startLine, findings);

      // hostPort on sensitive port
      const ports = Array.isArray(c.ports) ? c.ports : [];
      for (const p of ports) {
        const hp = Number(p?.hostPort);
        if (Number.isInteger(hp) && SENSITIVE_PORTS.has(hp) && !allowedPorts.has(hp)) {
          findings.push({
            ruleId: 'IAC_PUBLIC_INGRESS_EXPOSURE',
            severity: 'error',
            file: posixPath,
            line: findLineForKey(raw, 'hostPort', startLine),
            message: `${kind} container '${name}' binds sensitive hostPort ${hp} (${SENSITIVE_PORTS.get(hp)}).`,
            remediation: 'Use a ClusterIP Service instead of exposing sensitive host ports.',
          });
        }
      }

      // Resource limits check on workloads
      const limits = c.resources?.limits;
      const hasCpu = limits && limits.cpu !== undefined && limits.cpu !== null && limits.cpu !== '';
      const hasMem = limits && limits.memory !== undefined && limits.memory !== null && limits.memory !== '';
      if (!hasCpu || !hasMem) {
        const missing = [!hasCpu ? 'cpu' : null, !hasMem ? 'memory' : null].filter(Boolean).join('/');
        findings.push({
          ruleId: 'K8S_MISSING_RESOURCE_LIMITS',
          severity: 'warning',
          file: posixPath,
          line: findLineForKey(raw, name, startLine),
          message: `${kind} container '${name}' is missing resources.limits (${missing}).`,
          remediation: 'Define explicit resources.limits.cpu and resources.limits.memory to bound blast radius.',
        });
      }

      // Mutable :latest tag
      const image = typeof c.image === 'string' ? c.image.trim() : '';
      if (image && !image.includes('{{') && /:latest$/i.test(image)) {
        findings.push({
          ruleId: 'K8S_MISSING_RESOURCE_LIMITS',
          severity: 'warning',
          file: posixPath,
          line: findLineForKey(raw, image, startLine),
          message: `${kind} container '${name}' uses mutable image tag '${image}'.`,
          remediation: 'Pin container images to an immutable version tag or SHA-256 digest.',
        });
      }
    }
  }

  return findings;
}

export function scanDockerCompose(content, filePath, options = {}) {
  const findings = [];
  const raw = String(content || '');
  const posixPath = toPosixPath(filePath);
  const docs = parseYamlDocuments(raw);
  const allowedPorts = new Set(options.allowPublicPorts || [80, 443]);

  for (const { data: doc, startLine } of docs) {
    if (!isPlainObject(doc) || !isPlainObject(doc.services)) continue;
    for (const [svcName, svc] of Object.entries(doc.services)) {
      if (!isPlainObject(svc)) continue;
      if (svc.privileged === true) {
        findings.push({
          ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
          severity: 'error',
          file: posixPath,
          line: findLineForKey(raw, 'privileged', startLine),
          message: `Docker Compose service '${svcName}' runs with privileged: true.`,
          remediation: 'Disable privileged mode and grant only required Linux capabilities.',
        });
      }
      if (svc.network_mode === 'host') {
        findings.push({
          ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
          severity: 'error',
          file: posixPath,
          line: findLineForKey(raw, 'network_mode', startLine),
          message: `Docker Compose service '${svcName}' uses network_mode: host.`,
          remediation: 'Use an isolated bridge network instead of host networking.',
        });
      }
      if (svc.pid === 'host') {
        findings.push({
          ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
          severity: 'error',
          file: posixPath,
          line: findLineForKey(raw, 'pid:', startLine),
          message: `Docker Compose service '${svcName}' shares the host PID namespace (pid: host).`,
          remediation: 'Remove pid: host unless strictly necessary.',
        });
      }
      const capAdd = Array.isArray(svc.cap_add) ? svc.cap_add : [];
      for (const cap of capAdd) {
        const upper = String(cap).toUpperCase();
        if (upper === 'SYS_ADMIN' || upper === 'ALL') {
          findings.push({
            ruleId: 'K8S_PRIVILEGED_OR_ROOT_CONTAINER',
            severity: 'error',
            file: posixPath,
            line: findLineForKey(raw, String(cap), startLine),
            message: `Docker Compose service '${svcName}' adds dangerous capability '${upper}'.`,
            remediation: 'Remove SYS_ADMIN/ALL from cap_add.',
          });
        }
      }
      const ports = Array.isArray(svc.ports) ? svc.ports : [];
      for (const p of ports) {
        if (typeof p === 'string') {
          // e.g., "0.0.0.0:5432:5432" or "22:22"
          const m = p.match(/^(?:(0\.0\.0\.0|\[::\]|::):)?(\d+):(\d+)/);
          if (m) {
            const hostPort = Number(m[2]);
            if (SENSITIVE_PORTS.has(hostPort) && !allowedPorts.has(hostPort)) {
              findings.push({
                ruleId: 'IAC_PUBLIC_INGRESS_EXPOSURE',
                severity: 'error',
                file: posixPath,
                line: findLineForKey(raw, p, startLine),
                message: `Docker Compose service '${svcName}' publishes sensitive port ${hostPort} (${SENSITIVE_PORTS.get(hostPort)}) externally ('${p}').`,
                remediation: `Bind to localhost ('127.0.0.1:${hostPort}:${m[3]}') or keep the service on an internal network.`,
              });
            }
          }
        }
      }
    }
  }

  return findings;
}

export function scanDockerfile(content, filePath) {
  const findings = [];
  const raw = String(content || '');
  const posixPath = toPosixPath(filePath);
  const lines = raw.split(/\r?\n/);

  let lastUser = null;
  let lastUserLine = 1;
  let fromCount = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^FROM\s+/i.test(trimmed)) {
      fromCount += 1;
      lastUser = null;
      continue;
    }

    const userMatch = trimmed.match(/^USER\s+([^\s#]+)/i);
    if (userMatch) {
      lastUser = stripQuotes(userMatch[1]);
      lastUserLine = lineNo;
      continue;
    }

    // ADD with remote http(s) URL
    if (/^ADD\s+(?:--[^\s]+\s+)*https?:\/\//i.test(trimmed)) {
      findings.push({
        ruleId: 'DOCKERFILE_UNSAFE_PRACTICE',
        severity: 'warning',
        file: posixPath,
        line: lineNo,
        message: 'Dockerfile uses ADD with a remote HTTP(S) URL without checksum verification.',
        remediation: 'Use curl/wget in a RUN instruction with SHA-256 verification, then remove temporary archives.',
      });
      continue;
    }

    // curl/wget piped to shell
    if (/^RUN\s+.*?\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/i.test(trimmed)) {
      findings.push({
        ruleId: 'DOCKERFILE_UNSAFE_PRACTICE',
        severity: 'error',
        file: posixPath,
        line: lineNo,
        message: 'Dockerfile pipes remote script directly into a shell (curl/wget | sh).',
        remediation: 'Download the artifact, verify its cryptographic checksum/signature, then execute it.',
      });
      continue;
    }

    // Hard-coded secret in ENV or ARG
    const envArgMatch = trimmed.match(/^(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(.+)$/);
    if (envArgMatch) {
      const varName = envArgMatch[1];
      const varVal = envArgMatch[2].trim();
      if (SECRET_ENV_NAME_RE.test(varName) && !isPlaceholderSecret(varVal)) {
        findings.push({
          ruleId: 'DOCKERFILE_UNSAFE_PRACTICE',
          severity: 'error',
          file: posixPath,
          line: lineNo,
          message: `Hard-coded secret value assigned to ${varName} in Dockerfile.`,
          remediation: 'Inject secrets at runtime via environment/secret managers or BuildKit --mount=type=secret.',
        });
      }
    }
  }

  // Final stage USER check
  if (fromCount > 0) {
    if (!lastUser) {
      findings.push({
        ruleId: 'DOCKERFILE_UNSAFE_PRACTICE',
        severity: 'warning',
        file: posixPath,
        line: Math.max(1, lines.length),
        message: 'Dockerfile final stage does not specify a non-root USER (defaults to root).',
        remediation: 'Add a dedicated non-root user and switch to it with USER <appuser>.',
      });
    } else if (/^(?:root|0)(?::(?:root|0))?$/i.test(lastUser)) {
      findings.push({
        ruleId: 'DOCKERFILE_UNSAFE_PRACTICE',
        severity: 'warning',
        file: posixPath,
        line: lastUserLine,
        message: `Dockerfile final stage runs as privileged user '${lastUser}'.`,
        remediation: 'Switch to a non-root user (e.g. USER 10001:10001) before CMD/ENTRYPOINT.',
      });
    }
  }

  return findings;
}

export function isDockerfilePath(filePath) {
  const base = getBasename(filePath);
  return /^Dockerfile(?:\..+)?$/i.test(base) || /\.dockerfile$/i.test(base);
}

export function isDockerComposePath(filePath) {
  const base = getBasename(filePath).toLowerCase();
  return /^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$/i.test(base);
}
