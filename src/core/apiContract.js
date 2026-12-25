import { findLineOf, getLineNumber, toPosixPath } from './utils.js';
import { parseYaml } from './yaml.js';

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
const SENSITIVE_PARAM_RE = /^(?:password|passwd|pwd|secret|client_secret|api_?key|access_?token|refresh_?token|auth_?token|id_?token|token|bearer|authorization|private_?key|ssn|social_security|credit_?card|card_number|cvv)$/i;
const PUBLIC_PATH_RE = /^\/(?:healthz?|readyz?|livez?|ping|status|metrics|login|signin|sign-in|logout|signup|register|auth\/token|oauth\/token|public|docs|swagger|openapi)/i;
const LOCAL_HOST_RE = /^http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal)(?::\d+|\/|$)/i;

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function isOpenApiDocument(doc) {
  if (!isPlainObject(doc)) return false;
  if (typeof doc.openapi === 'string' && doc.openapi.startsWith('3')) return true;
  if (typeof doc.swagger === 'string' && doc.swagger.startsWith('2')) return true;
  if (isPlainObject(doc.paths) && isPlainObject(doc.info)) return true;
  return false;
}

function resolveRef(rootDoc, schemaOrObj, seen = new Set()) {
  if (!isPlainObject(schemaOrObj)) return schemaOrObj;
  const ref = schemaOrObj.$ref;
  if (typeof ref !== 'string' || !ref.startsWith('#/')) return schemaOrObj;
  if (seen.has(ref)) return {};
  seen.add(ref);
  const parts = ref.slice(2).split('/').map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur = rootDoc;
  for (const part of parts) {
    if (!isPlainObject(cur) || !Object.prototype.hasOwnProperty.call(cur, part)) {
      return schemaOrObj;
    }
    cur = cur[part];
  }
  return resolveRef(rootDoc, cur, seen);
}

function extractSchemaShape(rootDoc, rawSchema, depth = 0) {
  if (depth > 8 || !isPlainObject(rawSchema)) {
    return { type: 'unknown', required: [], properties: {}, items: null, nullable: false };
  }
  const schema = resolveRef(rootDoc, rawSchema);
  if (!isPlainObject(schema)) {
    return { type: 'unknown', required: [], properties: {}, items: null, nullable: false };
  }

  let type = typeof schema.type === 'string' ? schema.type.toLowerCase() : '';
  const nullable = Boolean(schema.nullable);
  const required = new Set(Array.isArray(schema.required) ? schema.required.map(String) : []);
  const properties = {};

  const mergeSubSchema = (sub) => {
    const shape = extractSchemaShape(rootDoc, sub, depth + 1);
    for (const r of shape.required) required.add(r);
    for (const [k, v] of Object.entries(shape.properties)) {
      properties[k] = v;
    }
    if (!type && shape.type && shape.type !== 'unknown') type = shape.type;
  };

  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf) mergeSubSchema(sub);
  }

  if (isPlainObject(schema.properties)) {
    if (!type) type = 'object';
    for (const [propName, propSchema] of Object.entries(schema.properties)) {
      properties[propName] = extractSchemaShape(rootDoc, propSchema, depth + 1);
    }
  }

  let items = null;
  if (schema.items) {
    if (!type) type = 'array';
    items = extractSchemaShape(rootDoc, schema.items, depth + 1);
  }

  if (!type) {
    if (Array.isArray(schema.oneOf) || Array.isArray(schema.anyOf)) type = 'union';
    else type = 'unknown';
  }

  return {
    type,
    required: Array.from(required).sort(),
    properties,
    items,
    nullable,
    enum: Array.isArray(schema.enum) ? schema.enum.map(String) : null,
  };
}

function getSecurityRequirementKeys(security) {
  if (!Array.isArray(security)) return null;
  const keys = [];
  for (const item of security) {
    if (isPlainObject(item)) {
      const schemeNames = Object.keys(item).sort();
      if (schemeNames.length > 0) keys.push(schemeNames.join('+'));
    }
  }
  return Array.from(new Set(keys)).sort();
}

export function parseOpenApiSpec(content, filePath = 'openapi.yaml') {
  const raw = String(content || '');
  const posixPath = toPosixPath(filePath);
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let doc = null;
  if (trimmed.startsWith('{') || posixPath.toLowerCase().endsWith('.json')) {
    try {
      doc = JSON.parse(raw);
    } catch {
      return null;
    }
  } else {
    doc = parseYaml(raw);
  }

  if (!isOpenApiDocument(doc)) return null;

  const isSwagger2 = typeof doc.swagger === 'string' && doc.swagger.startsWith('2');
  const version = isSwagger2 ? doc.swagger : String(doc.openapi || '3.0.0');

  // Servers (OpenAPI 3) or host/schemes (Swagger 2)
  const servers = [];
  if (Array.isArray(doc.servers)) {
    for (const srv of doc.servers) {
      if (isPlainObject(srv) && typeof srv.url === 'string') {
        servers.push(srv.url.trim());
      }
    }
  } else if (isSwagger2 && Array.isArray(doc.schemes)) {
    const host = typeof doc.host === 'string' ? doc.host : '';
    const basePath = typeof doc.basePath === 'string' ? doc.basePath : '';
    for (const scheme of doc.schemes) {
      if (typeof scheme === 'string' && host) {
        servers.push(`${scheme}://${host}${basePath}`);
      }
    }
  }

  const globalSecurity = getSecurityRequirementKeys(doc.security);
  const endpoints = {};

  const pathsObj = isPlainObject(doc.paths) ? doc.paths : {};
  for (const [apiPath, pathItem] of Object.entries(pathsObj)) {
    if (!isPlainObject(pathItem)) continue;
    const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const [methodRaw, op] of Object.entries(pathItem)) {
      const method = methodRaw.toLowerCase();
      if (!HTTP_METHODS.has(method) || !isPlainObject(op)) continue;

      const opLine = findLineOf(raw, apiPath);
      const endpointKey = `${method.toUpperCase()} ${apiPath}`;

      // Parameters
      const opParams = Array.isArray(op.parameters) ? op.parameters : [];
      const mergedParams = {};
      let swaggerBodySchema = null;

      for (const rawParam of [...pathParams, ...opParams]) {
        const param = resolveRef(doc, rawParam);
        if (!isPlainObject(param)) continue;
        if (isSwagger2 && param.in === 'body' && param.schema) {
          swaggerBodySchema = extractSchemaShape(doc, param.schema);
          continue;
        }
        const name = String(param.name || '').trim();
        const loc = String(param.in || 'query').trim().toLowerCase();
        if (!name) continue;
        const pSchema = isPlainObject(param.schema)
          ? extractSchemaShape(doc, param.schema)
          : { type: String(param.type || 'string').toLowerCase(), required: [], properties: {}, items: null, nullable: false };
        mergedParams[`${loc}:${name}`] = {
          name,
          in: loc,
          required: loc === 'path' ? true : Boolean(param.required),
          type: pSchema.type,
        };
      }

      // Request body (OpenAPI 3 or Swagger 2 body param)
      let requestBody = null;
      if (isPlainObject(op.requestBody)) {
        const rb = resolveRef(doc, op.requestBody);
        const contentObj = isPlainObject(rb.content) ? rb.content : {};
        const preferred =
          contentObj['application/json'] ||
          contentObj['multipart/form-data'] ||
          contentObj['application/x-www-form-urlencoded'] ||
          Object.values(contentObj)[0];
        if (isPlainObject(preferred) && isPlainObject(preferred.schema)) {
          requestBody = {
            required: Boolean(rb.required),
            schema: extractSchemaShape(doc, preferred.schema),
          };
        } else {
          requestBody = {
            required: Boolean(rb.required),
            schema: { type: 'object', required: [], properties: {}, items: null, nullable: false },
          };
        }
      } else if (swaggerBodySchema) {
        requestBody = {
          required: true,
          schema: swaggerBodySchema,
        };
      }

      // 2xx responses
      const responses = {};
      if (isPlainObject(op.responses)) {
        for (const [statusCode, rawResp] of Object.entries(op.responses)) {
          const code = String(statusCode).trim();
          const resp = resolveRef(doc, rawResp);
          if (!isPlainObject(resp)) continue;

          let schema = null;
          if (isPlainObject(resp.content)) {
            const preferred = resp.content['application/json'] || Object.values(resp.content)[0];
            if (isPlainObject(preferred) && isPlainObject(preferred.schema)) {
              schema = extractSchemaShape(doc, preferred.schema);
            }
          } else if (isSwagger2 && isPlainObject(resp.schema)) {
            schema = extractSchemaShape(doc, resp.schema);
          }

          const headers = {};
          if (isPlainObject(resp.headers)) {
            for (const [hk, hv] of Object.entries(resp.headers)) {
              headers[hk.toLowerCase()] = isPlainObject(hv) ? hv : {};
            }
          }

          responses[code] = { schema, headers };
        }
      }

      const explicitSecurity = Object.prototype.hasOwnProperty.call(op, 'security')
        ? getSecurityRequirementKeys(op.security)
        : null;
      const effectiveSecurity = explicitSecurity !== null ? explicitSecurity : (globalSecurity || []);

      endpoints[endpointKey] = {
        method: method.toUpperCase(),
        path: apiPath,
        line: opLine,
        operationId: typeof op.operationId === 'string' ? op.operationId : '',
        parameters: mergedParams,
        requestBody,
        responses,
        explicitSecurity,
        effectiveSecurity,
        hasCorsWildcard:
          Boolean(op['x-cors-allow-origin'] === '*') ||
          (Array.isArray(op['x-cors']) && op['x-cors'].includes('*')) ||
          Object.values(responses).some((r) => {
            const h = r.headers?.['access-control-allow-origin'];
            return h && (
              h.example === '*' ||
              h.default === '*' ||
              h.schema?.default === '*' ||
              h.schema?.example === '*' ||
              h.schema?.enum?.includes('*')
            );
          }),
      };
    }
  }

  return {
    kind: 'openapi',
    file: posixPath,
    version,
    servers,
    globalSecurity: globalSecurity || [],
    endpoints,
    rawCorsWildcard: /access-control-allow-origin['"]?\s*:\s*['"]?\*['"]?/i.test(raw) ||
      /['"]?x-cors-allow-origin['"]?\s*:\s*['"]?\*['"]?/i.test(raw),
    raw,
  };
}

function stripProtoComments(source) {
  let out = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '\\' && (inSingle || inDouble)) {
      out += ch + (next || '');
      i += 1;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === '/' && next === '/') {
        while (i < source.length && source[i] !== '\n') i += 1;
        out += '\n';
        continue;
      }
      if (ch === '/' && next === '*') {
        i += 2;
        while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
          if (source[i] === '\n') out += '\n';
          i += 1;
        }
        i += 1;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

function parseReservedList(body, targetNumbers, targetNames) {
  const re = /reserved\s+([^;]+);/g;
  let match;
  while ((match = re.exec(body)) !== null) {
    const parts = match[1].split(',');
    for (const part of parts) {
      const token = part.trim();
      const rangeMatch = token.match(/^(\d+)\s+to\s+(\d+|max)$/);
      if (rangeMatch) {
        const start = Number(rangeMatch[1]);
        const end = rangeMatch[2] === 'max' ? start + 1000 : Number(rangeMatch[2]);
        for (let n = start; n <= Math.min(end, start + 1000); n += 1) {
          targetNumbers.add(n);
        }
      } else if (/^\d+$/.test(token)) {
        targetNumbers.add(Number(token));
      } else {
        const nameMatch = token.match(/^["']([^"']+)["']$/);
        if (nameMatch) targetNames.add(nameMatch[1]);
      }
    }
  }
}

export function parseProtoSpec(content, filePath = 'service.proto') {
  const raw = String(content || '');
  const posixPath = toPosixPath(filePath);
  const cleaned = stripProtoComments(raw);

  const messages = {};
  const enums = {};
  const services = {};

  function parseBlockEnd(startBraceIdx) {
    let depth = 0;
    for (let i = startBraceIdx; i < cleaned.length; i += 1) {
      if (cleaned[i] === '{') depth += 1;
      else if (cleaned[i] === '}') {
        depth -= 1;
        if (depth === 0) return i;
      }
    }
    return cleaned.length - 1;
  }

  function stripNestedBlocks(blockBody) {
    let out = '';
    let depth = 0;
    for (let i = 0; i < blockBody.length; i += 1) {
      const ch = blockBody[i];
      if (ch === '{') {
        depth += 1;
        continue;
      }
      if (ch === '}') {
        depth = Math.max(0, depth - 1);
        continue;
      }
      if (depth === 0) out += ch;
    }
    return out;
  }

  function scanContainer(text, baseOffset, prefix) {
    const headerRe = /\b(message|enum|service)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/g;
    let m;
    while ((m = headerRe.exec(text)) !== null) {
      const kind = m[1];
      const name = m[2];
      const fullName = prefix ? `${prefix}.${name}` : name;
      const braceOpen = m.index + m[0].length - 1;
      let depth = 0;
      let braceClose = -1;
      for (let i = braceOpen; i < text.length; i += 1) {
        if (text[i] === '{') depth += 1;
        else if (text[i] === '}') {
          depth -= 1;
          if (depth === 0) {
            braceClose = i;
            break;
          }
        }
      }
      if (braceClose === -1) break;
      const inner = text.slice(braceOpen + 1, braceClose);
      const declLine = getLineNumber(cleaned, baseOffset + m.index);

      if (kind === 'message') {
        const directBody = stripNestedBlocks(inner);
        const fields = {};
        const fieldsByNumber = {};
        const reservedNumbers = new Set();
        const reservedNames = new Set();
        parseReservedList(directBody, reservedNumbers, reservedNames);

        const fieldRe = /(?:^|[;\n])\s*(optional|required|repeated)?\s*(map<[^>]+>|[A-Za-z_.][A-Za-z0-9_.]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)(?:\s*\[[^\]]*\])?\s*;/g;
        let fm;
        while ((fm = fieldRe.exec(directBody)) !== null) {
          const label = (fm[1] || '').trim();
          const type = fm[2].trim();
          if (['option', 'reserved', 'syntax', 'package', 'import', 'message', 'enum', 'service', 'rpc', 'returns'].includes(type)) {
            continue;
          }
          const fieldName = fm[3].trim();
          const fieldNumber = Number(fm[4]);
          fields[fieldName] = {
            name: fieldName,
            number: fieldNumber,
            type,
            label,
            line: declLine,
          };
          fieldsByNumber[fieldNumber] = fields[fieldName];
        }

        messages[fullName] = {
          name: fullName,
          line: declLine,
          fields,
          fieldsByNumber,
          reservedNumbers: Array.from(reservedNumbers).sort((a, b) => a - b),
          reservedNames: Array.from(reservedNames).sort(),
        };

        scanContainer(inner, baseOffset + braceOpen + 1, fullName);
      } else if (kind === 'enum') {
        const values = {};
        const reservedNumbers = new Set();
        const reservedNames = new Set();
        parseReservedList(inner, reservedNumbers, reservedNames);
        const valRe = /(?:^|[;\n])\s*([A-Z_a-z][A-Za-z0-9_]*)\s*=\s*(-?\d+)(?:\s*\[[^\]]*\])?\s*;/g;
        let vm;
        while ((vm = valRe.exec(inner)) !== null) {
          const valName = vm[1];
          if (valName === 'option') continue;
          values[valName] = Number(vm[2]);
        }
        enums[fullName] = {
          name: fullName,
          line: declLine,
          values,
          reservedNumbers: Array.from(reservedNumbers).sort((a, b) => a - b),
          reservedNames: Array.from(reservedNames).sort(),
        };
      } else if (kind === 'service') {
        const rpcs = {};
        const rpcRe = /\brpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z_.][A-Za-z0-9_.]*)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z_.][A-Za-z0-9_.]*)\s*\)/g;
        let rm;
        while ((rm = rpcRe.exec(inner)) !== null) {
          rpcs[rm[1]] = {
            name: rm[1],
            inputType: rm[3],
            inputStream: Boolean(rm[2]),
            outputType: rm[5],
            outputStream: Boolean(rm[4]),
            line: getLineNumber(cleaned, baseOffset + braceOpen + 1 + rm.index),
          };
        }
        services[fullName] = {
          name: fullName,
          line: declLine,
          rpcs,
        };
      }

      headerRe.lastIndex = braceClose + 1;
    }
  }

  scanContainer(cleaned, 0, '');
  // Ensure brace helper stays unused-free for clarity
  void parseBlockEnd;

  return {
    kind: 'proto',
    file: posixPath,
    messages,
    enums,
    services,
    raw,
  };
}

function isBreakingTypeChange(baseType, headType) {
  const b = String(baseType || 'unknown').toLowerCase();
  const h = String(headType || 'unknown').toLowerCase();
  if (b === h || b === 'unknown' || h === 'unknown') return false;
  // Widening integer -> number is backwards compatible for responses only in JSON
  if (b === 'integer' && h === 'number') return false;
  return true;
}

function diffResponseSchemas(baseSchema, headSchema, prefix, endpointKey, file, line, findings) {
  if (!baseSchema || !headSchema) return;

  if (isBreakingTypeChange(baseSchema.type, headSchema.type)) {
    findings.push({
      ruleId: 'API_RESPONSE_SCHEMA_NARROWED',
      severity: 'error',
      file,
      line,
      message: `${endpointKey} response field '${prefix || 'body'}' changed type from '${baseSchema.type}' to '${headSchema.type}'.`,
      remediation: 'Keep the existing response field type or introduce a new versioned field/endpoint.',
    });
    return;
  }

  if (baseSchema.type === 'object' && headSchema.type === 'object') {
    for (const [propName, baseProp] of Object.entries(baseSchema.properties || {})) {
      const propPath = prefix ? `${prefix}.${propName}` : propName;
      if (!Object.prototype.hasOwnProperty.call(headSchema.properties || {}, propName)) {
        findings.push({
          ruleId: 'API_RESPONSE_SCHEMA_NARROWED',
          severity: 'error',
          file,
          line,
          message: `${endpointKey} removed response property '${propPath}'.`,
          remediation: 'Retain deprecated response fields until consumers migrate, or bump the API major version.',
        });
      } else {
        diffResponseSchemas(baseProp, headSchema.properties[propName], propPath, endpointKey, file, line, findings);
      }
    }
  }

  if (baseSchema.type === 'array' && headSchema.type === 'array' && baseSchema.items && headSchema.items) {
    diffResponseSchemas(baseSchema.items, headSchema.items, `${prefix}[]`, endpointKey, file, line, findings);
  }
}

function diffOpenApiSpecs(base, head) {
  const findings = [];
  const file = head.file || base.file || 'openapi.yaml';

  for (const [endpointKey, baseEp] of Object.entries(base.endpoints || {})) {
    const headEp = (head.endpoints || {})[endpointKey];
    if (!headEp) {
      findings.push({
        ruleId: 'API_ENDPOINT_REMOVED',
        severity: 'error',
        file,
        line: baseEp.line || 1,
        message: `Removed API endpoint '${endpointKey}'.`,
        remediation: 'Keep the endpoint deprecated for a transition period or release a new API major version.',
      });
      continue;
    }

    const line = headEp.line || baseEp.line || 1;

    // 1. Required parameter added or optional turned required
    for (const [pKey, headParam] of Object.entries(headEp.parameters || {})) {
      const baseParam = (baseEp.parameters || {})[pKey];
      if (!baseParam && headParam.required) {
        findings.push({
          ruleId: 'API_REQUIRED_PARAM_ADDED',
          severity: 'error',
          file,
          line,
          message: `Added required ${headParam.in} parameter '${headParam.name}' on '${endpointKey}'.`,
          remediation: 'Make the new parameter optional with a safe default value, or version the endpoint.',
        });
      } else if (baseParam && !baseParam.required && headParam.required) {
        findings.push({
          ruleId: 'API_REQUIRED_PARAM_ADDED',
          severity: 'error',
          file,
          line,
          message: `Changed parameter '${headParam.name}' (${headParam.in}) from optional to required on '${endpointKey}'.`,
          remediation: 'Keep the parameter optional to preserve backwards compatibility with existing clients.',
        });
      }
    }

    // 2. Request body required properties added
    const baseReqSchema = baseEp.requestBody?.schema;
    const headReqSchema = headEp.requestBody?.schema;
    if (headEp.requestBody?.required && !baseEp.requestBody?.required) {
      findings.push({
        ruleId: 'API_REQUIRED_PARAM_ADDED',
        severity: 'error',
        file,
        line,
        message: `Request body became required on '${endpointKey}'.`,
        remediation: 'Keep the request body optional or create a new API version.',
      });
    }
    if (headReqSchema && Array.isArray(headReqSchema.required)) {
      const baseReqSet = new Set(baseReqSchema?.required || []);
      for (const reqProp of headReqSchema.required) {
        if (!baseReqSet.has(reqProp)) {
          findings.push({
            ruleId: 'API_REQUIRED_PARAM_ADDED',
            severity: 'error',
            file,
            line,
            message: `Added required request body field '${reqProp}' on '${endpointKey}'.`,
            remediation: 'Make the new request body field optional with a server-side default.',
          });
        }
      }
    }

    // 3. 2xx response removals and schema narrowing
    for (const [statusCode, baseResp] of Object.entries(baseEp.responses || {})) {
      if (!/^2\d\d$/.test(statusCode)) continue;
      const headResp = (headEp.responses || {})[statusCode];
      if (!headResp) {
        findings.push({
          ruleId: 'API_RESPONSE_SCHEMA_NARROWED',
          severity: 'error',
          file,
          line,
          message: `Removed '${statusCode}' success response from '${endpointKey}'.`,
          remediation: 'Preserve existing 2xx response status codes and schemas for active consumers.',
        });
        continue;
      }
      if (baseResp.schema && headResp.schema) {
        diffResponseSchemas(baseResp.schema, headResp.schema, '', endpointKey, file, line, findings);
      }
    }

    // 4. Auth requirement removed or weakened
    const baseSec = baseEp.effectiveSecurity || [];
    const headSec = headEp.effectiveSecurity || [];
    if (baseSec.length > 0 && headSec.length === 0) {
      findings.push({
        ruleId: 'API_AUTH_REMOVED_OR_WEAKENED',
        severity: 'error',
        file,
        line,
        message: `Removed authentication requirement (was: ${baseSec.join(', ')}) on '${endpointKey}'.`,
        remediation: 'Restore explicit security scheme requirements on the endpoint or global spec.',
      });
    } else if (baseSec.length > 0 && headSec.length > 0) {
      const removedSchemes = baseSec.filter((s) => !headSec.includes(s));
      if (removedSchemes.length === baseSec.length) {
        findings.push({
          ruleId: 'API_AUTH_REMOVED_OR_WEAKENED',
          severity: 'warning',
          file,
          line,
          message: `Replaced authentication schemes on '${endpointKey}' (${baseSec.join(', ')} -> ${headSec.join(', ')}).`,
          remediation: 'Confirm existing client tokens remain accepted during the authentication migration.',
        });
      }
    }
  }

  return findings;
}

function diffProtoSpecs(base, head) {
  const findings = [];
  const file = head.file || base.file || 'service.proto';

  // Messages
  for (const [msgName, baseMsg] of Object.entries(base.messages || {})) {
    const headMsg = (head.messages || {})[msgName];
    if (!headMsg) {
      findings.push({
        ruleId: 'PROTO_BREAKING_CHANGE',
        severity: 'error',
        file,
        line: baseMsg.line || 1,
        message: `Removed Protobuf message '${msgName}'.`,
        remediation: 'Deprecate the message instead of removing it, or bump the proto package major version.',
      });
      continue;
    }

    const reservedNums = new Set(headMsg.reservedNumbers || []);
    const reservedNames = new Set(headMsg.reservedNames || []);

    for (const [fieldName, baseField] of Object.entries(baseMsg.fields || {})) {
      const headFieldByName = (headMsg.fields || {})[fieldName];
      const headFieldByNum = (headMsg.fieldsByNumber || {})[baseField.number];

      if (!headFieldByName) {
        if (headFieldByNum && headFieldByNum.name !== fieldName) {
          findings.push({
            ruleId: 'PROTO_BREAKING_CHANGE',
            severity: 'error',
            file,
            line: headFieldByNum.line || headMsg.line || 1,
            message: `Reused field number ${baseField.number} in message '${msgName}' ('${fieldName}' -> '${headFieldByNum.name}').`,
            remediation: `Add 'reserved ${baseField.number};' and assign a new field number to '${headFieldByNum.name}'.`,
          });
        } else if (!reservedNums.has(baseField.number) && !reservedNames.has(fieldName)) {
          findings.push({
            ruleId: 'PROTO_BREAKING_CHANGE',
            severity: 'error',
            file,
            line: headMsg.line || 1,
            message: `Deleted field '${msgName}.${fieldName}' (=${baseField.number}) without marking it reserved.`,
            remediation: `Reserve both the tag and name: reserved ${baseField.number}; reserved "${fieldName}";`,
          });
        }
        continue;
      }

      if (headFieldByName.number !== baseField.number) {
        findings.push({
          ruleId: 'PROTO_BREAKING_CHANGE',
          severity: 'error',
          file,
          line: headFieldByName.line || headMsg.line || 1,
          message: `Changed field number of '${msgName}.${fieldName}' from ${baseField.number} to ${headFieldByName.number}.`,
          remediation: 'Never change existing Protobuf field numbers; add a new field instead.',
        });
      }

      if (headFieldByName.type !== baseField.type || headFieldByName.label !== baseField.label) {
        findings.push({
          ruleId: 'PROTO_BREAKING_CHANGE',
          severity: 'error',
          file,
          line: headFieldByName.line || headMsg.line || 1,
          message: `Changed field definition of '${msgName}.${fieldName}' (${baseField.label} ${baseField.type} -> ${headFieldByName.label} ${headFieldByName.type}).`,
          remediation: 'Keep wire-type and cardinality unchanged, or introduce a new field.',
        });
      }
    }
  }

  // Enums
  for (const [enumName, baseEnum] of Object.entries(base.enums || {})) {
    const headEnum = (head.enums || {})[enumName];
    if (!headEnum) {
      findings.push({
        ruleId: 'PROTO_BREAKING_CHANGE',
        severity: 'error',
        file,
        line: baseEnum.line || 1,
        message: `Removed Protobuf enum '${enumName}'.`,
        remediation: 'Retain the enum definition or bump the proto package version.',
      });
      continue;
    }
    const reservedNums = new Set(headEnum.reservedNumbers || []);
    for (const [valName, valNum] of Object.entries(baseEnum.values || {})) {
      if (!Object.prototype.hasOwnProperty.call(headEnum.values || {}, valName)) {
        if (!reservedNums.has(valNum)) {
          findings.push({
            ruleId: 'PROTO_BREAKING_CHANGE',
            severity: 'error',
            file,
            line: headEnum.line || 1,
            message: `Removed enum value '${enumName}.${valName}' (=${valNum}) without reserving tag ${valNum}.`,
            remediation: `Reserve the removed enum tag number: reserved ${valNum};`,
          });
        }
      } else if (headEnum.values[valName] !== valNum) {
        findings.push({
          ruleId: 'PROTO_BREAKING_CHANGE',
          severity: 'error',
          file,
          line: headEnum.line || 1,
          message: `Changed enum value number '${enumName}.${valName}' from ${valNum} to ${headEnum.values[valName]}.`,
          remediation: 'Keep existing enum tag numbers stable.',
        });
      }
    }
  }

  // Services & RPCs
  for (const [svcName, baseSvc] of Object.entries(base.services || {})) {
    const headSvc = (head.services || {})[svcName];
    if (!headSvc) {
      findings.push({
        ruleId: 'PROTO_BREAKING_CHANGE',
        severity: 'error',
        file,
        line: baseSvc.line || 1,
        message: `Removed Protobuf service '${svcName}'.`,
        remediation: 'Keep the service deprecated or release a new package major version.',
      });
      continue;
    }
    for (const [rpcName, baseRpc] of Object.entries(baseSvc.rpcs || {})) {
      const headRpc = (headSvc.rpcs || {})[rpcName];
      if (!headRpc) {
        findings.push({
          ruleId: 'PROTO_BREAKING_CHANGE',
          severity: 'error',
          file,
          line: headSvc.line || 1,
          message: `Removed RPC '${svcName}.${rpcName}'.`,
          remediation: 'Deprecate the RPC rather than deleting it in place.',
        });
        continue;
      }
      if (
        headRpc.inputType !== baseRpc.inputType ||
        headRpc.outputType !== baseRpc.outputType ||
        headRpc.inputStream !== baseRpc.inputStream ||
        headRpc.outputStream !== baseRpc.outputStream
      ) {
        findings.push({
          ruleId: 'PROTO_BREAKING_CHANGE',
          severity: 'error',
          file,
          line: headRpc.line || headSvc.line || 1,
          message: `Changed RPC signature of '${svcName}.${rpcName}' (${baseRpc.inputStream ? 'stream ' : ''}${baseRpc.inputType} -> ${baseRpc.outputStream ? 'stream ' : ''}${baseRpc.outputType} vs ${headRpc.inputStream ? 'stream ' : ''}${headRpc.inputType} -> ${headRpc.outputStream ? 'stream ' : ''}${headRpc.outputType}).`,
          remediation: 'Create a new RPC method name for incompatible request/response signatures.',
        });
      }
    }
  }

  return findings;
}

export function diffApiSpecs(base, head) {
  if (!base || !head) return [];
  if (base.kind === 'openapi' && head.kind === 'openapi') {
    return diffOpenApiSpecs(base, head);
  }
  if (base.kind === 'proto' && head.kind === 'proto') {
    return diffProtoSpecs(base, head);
  }
  return [];
}

/**
 * Static OWASP API Top 10 (2023) audit on a single OpenAPI/Swagger document.
 */
export function auditApiSpec(spec) {
  const findings = [];
  if (!spec || spec.kind !== 'openapi') return findings;

  const raw = spec.raw || '';
  const file = spec.file || 'openapi.yaml';

  // Non-localhost cleartext HTTP server URL (API8:2023 Security Misconfiguration)
  for (const url of spec.servers || []) {
    if (url.toLowerCase().startsWith('http://') && !LOCAL_HOST_RE.test(url)) {
      findings.push({
        ruleId: 'API_AUTH_REMOVED_OR_WEAKENED',
        severity: 'warning',
        file,
        line: findLineOf(raw, url),
        message: `Cleartext HTTP server URL '${url}' exposes API traffic without TLS (OWASP API8:2023).`,
        remediation: 'Use https:// for all non-local API server endpoints.',
      });
    }
  }

  // Wildcard CORS header / extension (API8:2023 Security Misconfiguration)
  const hasEndpointCorsWildcard = Object.values(spec.endpoints || {}).some((ep) => ep.hasCorsWildcard);
  if (spec.rawCorsWildcard || hasEndpointCorsWildcard) {
    findings.push({
      ruleId: 'API_AUTH_REMOVED_OR_WEAKENED',
      severity: 'warning',
      file,
      line: findLineOf(raw, 'Access-Control-Allow-Origin') > 1
        ? findLineOf(raw, 'Access-Control-Allow-Origin')
        : findLineOf(raw, '*'),
      message: 'Wildcard (*) CORS Access-Control-Allow-Origin weakens API origin isolation (OWASP API8:2023).',
      remediation: 'Restrict CORS origins to an explicit allowlist of trusted domains.',
    });
  }

  for (const [endpointKey, ep] of Object.entries(spec.endpoints || {})) {
    // Explicit security: [] override when global security exists on non-public route
    if (
      Array.isArray(spec.globalSecurity) &&
      spec.globalSecurity.length > 0 &&
      Array.isArray(ep.explicitSecurity) &&
      ep.explicitSecurity.length === 0 &&
      !PUBLIC_PATH_RE.test(ep.path)
    ) {
      findings.push({
        ruleId: 'API_AUTH_REMOVED_OR_WEAKENED',
        severity: 'warning',
        file,
        line: ep.line || 1,
        message: `Endpoint '${endpointKey}' overrides global security with empty 'security: []' (OWASP API2:2023).`,
        remediation: 'Remove the empty security override unless the endpoint is intentionally public.',
      });
    }

    // Sensitive data carried in URL query parameters (API2/API3:2023)
    for (const param of Object.values(ep.parameters || {})) {
      if (param.in === 'query' && SENSITIVE_PARAM_RE.test(param.name)) {
        findings.push({
          ruleId: 'API_AUTH_REMOVED_OR_WEAKENED',
          severity: 'warning',
          file,
          line: findLineOf(raw, param.name, Math.max(0, raw.indexOf(ep.path))),
          message: `Sensitive parameter '${param.name}' passed in query string on '${endpointKey}' (OWASP API2:2023).`,
          remediation: 'Move credentials, tokens, or sensitive identifiers into HTTP headers or the encrypted request body.',
        });
      }
    }
  }

  return findings;
}
