/**
 * Pure-JS, zero-dependency, safe YAML subset parser.
 * Supports multi-document YAML (`---`), nested mappings and sequences,
 * flow arrays/objects, block scalars (`|`, `>`), comments, quoted strings,
 * booleans, numbers, nulls, and bounded anchors/aliases.
 */

const MAX_ALIAS_EXPANSIONS = 256;

export class YamlParseError extends Error {
  constructor(message, line = 1) {
    super(`YAML parse error at line ${line}: ${message}`);
    this.name = 'YamlParseError';
    this.line = line;
  }
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '\\' && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line;
}

function unescapeDoubleQuoted(str) {
  return str.replace(/\\(["\\\/bfnrt]|u[0-9a-fA-F]{4})/g, (m, esc) => {
    switch (esc) {
      case '"': return '"';
      case '\\': return '\\';
      case '/': return '/';
      case 'b': return '\b';
      case 'f': return '\f';
      case 'n': return '\n';
      case 'r': return '\r';
      case 't': return '\t';
      default:
        if (esc.startsWith('u')) {
          return String.fromCharCode(parseInt(esc.slice(1), 16));
        }
        return m;
    }
  });
}

function parseScalar(raw, anchors, aliasState) {
  const value = String(raw ?? '').trim();
  if (value === '') return null;

  // Alias lookup with safety bound
  if (/^\*[A-Za-z0-9_-]+$/.test(value)) {
    const name = value.slice(1);
    if (Object.prototype.hasOwnProperty.call(anchors, name)) {
      aliasState.count += 1;
      if (aliasState.count > MAX_ALIAS_EXPANSIONS) {
        return null;
      }
      return structuredCloneSafe(anchors[name]);
    }
    return value;
  }

  // Strip leading anchor declaration &name
  let working = value;
  let anchorName = null;
  const anchorMatch = working.match(/^&([A-Za-z0-9_-]+)\s*(.*)$/);
  if (anchorMatch) {
    anchorName = anchorMatch[1];
    working = anchorMatch[2].trim();
  }

  // Flow sequence / mapping
  if (working.startsWith('[') || working.startsWith('{')) {
    const parsedFlow = parseFlowValue(working, anchors, aliasState);
    if (anchorName) anchors[anchorName] = parsedFlow;
    return parsedFlow;
  }

  let result;
  if (working.startsWith('"') && working.endsWith('"') && working.length >= 2) {
    result = unescapeDoubleQuoted(working.slice(1, -1));
  } else if (working.startsWith("'") && working.endsWith("'") && working.length >= 2) {
    result = working.slice(1, -1).replace(/''/g, "'");
  } else if (/^(?:null|~)$/i.test(working)) {
    result = null;
  } else if (/^(?:true)$/i.test(working)) {
    result = true;
  } else if (/^(?:false)$/i.test(working)) {
    result = false;
  } else if (/^-?(?:0|[1-9]\d*)$/.test(working)) {
    const num = Number(working);
    result = Number.isSafeInteger(num) ? num : working;
  } else if (/^-?(?:0|[1-9]\d*)\.\d+(?:[eE][+-]?\d+)?$/.test(working)) {
    result = Number(working);
  } else if (working === '[]') {
    result = [];
  } else if (working === '{}') {
    result = {};
  } else {
    result = working;
  }

  if (anchorName) anchors[anchorName] = result;
  return result;
}

function structuredCloneSafe(val) {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(structuredCloneSafe);
  const out = {};
  for (const [k, v] of Object.entries(val)) {
    out[k] = structuredCloneSafe(v);
  }
  return out;
}

function splitFlowTopLevel(inner) {
  const parts = [];
  let start = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === '\\' && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;

    if (ch === '[') depthBracket += 1;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === '{') depthBrace += 1;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === ',' && depthBracket === 0 && depthBrace === 0) {
      const token = inner.slice(start, i).trim();
      if (token.length > 0) parts.push(token);
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail.length > 0) parts.push(tail);
  return parts;
}

function splitMappingEntry(text) {
  let inSingle = false;
  let inDouble = false;
  let depthBracket = 0;
  let depthBrace = 0;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\\' && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;

    if (ch === '[') depthBracket += 1;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === '{') depthBrace += 1;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === ':' && depthBracket === 0 && depthBrace === 0) {
      const next = text[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        const rawKey = text.slice(0, i).trim();
        if (!rawKey) return null;
        const rawVal = text.slice(i + 1).trim();
        return { key: parseKey(rawKey), rawVal };
      }
    }
  }
  return null;
}

function parseKey(rawKey) {
  const k = rawKey.trim();
  if (k.startsWith('"') && k.endsWith('"') && k.length >= 2) {
    return unescapeDoubleQuoted(k.slice(1, -1));
  }
  if (k.startsWith("'") && k.endsWith("'") && k.length >= 2) {
    return k.slice(1, -1).replace(/''/g, "'");
  }
  return k;
}

function parseFlowValue(str, anchors, aliasState) {
  const trimmed = str.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowTopLevel(inner).map((item) => parseScalar(item, anchors, aliasState));
  }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitFlowTopLevel(inner)) {
      const entry = splitMappingEntry(part);
      if (!entry) continue;
      if (entry.key === '<<' && entry.rawVal.startsWith('*')) {
        const merged = parseScalar(entry.rawVal, anchors, aliasState);
        if (merged && typeof merged === 'object' && !Array.isArray(merged)) {
          Object.assign(obj, merged);
        }
      } else {
        obj[entry.key] = parseScalar(entry.rawVal, anchors, aliasState);
      }
    }
    return obj;
  }
  return trimmed;
}

function preprocessDocument(lines) {
  const entries = [];
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = lines[i].lineNo;
    const raw = lines[i].text.replace(/\t/g, '  ');
    const stripped = stripInlineComment(raw);
    if (!stripped.trim()) continue;
    const indent = stripped.length - stripped.trimStart().length;
    entries.push({
      lineNo,
      indent,
      text: stripped.trim(),
      raw,
    });
  }
  return entries;
}

function parseBlockScalar(entries, startIndex, parentIndent, indicator) {
  const folded = indicator.startsWith('>');
  const chompStrip = indicator.endsWith('-');
  const lines = [];
  let baseIndent = null;
  let i = startIndex;

  while (i < entries.length) {
    const entry = entries[i];
    if (entry.indent <= parentIndent) break;
    if (baseIndent === null) baseIndent = entry.indent;
    const rawSlice = entry.raw.slice(Math.min(baseIndent, entry.raw.length));
    lines.push(rawSlice.trimEnd());
    i += 1;
  }

  let text = folded
    ? lines.join(' ').replace(/\s+/g, ' ').trim()
    : lines.join('\n');
  if (!chompStrip && text && !text.endsWith('\n')) {
    text += '\n';
  }
  return { value: text, nextIndex: i };
}

function parseNode(entries, index, minIndent, anchors, aliasState) {
  if (index >= entries.length) return { value: null, nextIndex: index };
  const current = entries[index];
  if (current.indent < minIndent) return { value: null, nextIndex: index };

  // Sequence
  if (current.text === '-' || current.text.startsWith('- ')) {
    return parseSequence(entries, index, current.indent, anchors, aliasState);
  }

  // Mapping
  const mapping = splitMappingEntry(current.text);
  if (mapping) {
    return parseMapping(entries, index, current.indent, anchors, aliasState);
  }

  // Scalar or flow value spanning multiple lines
  if ((current.text.startsWith('[') && !current.text.endsWith(']')) ||
      (current.text.startsWith('{') && !current.text.endsWith('}'))) {
    let buf = current.text;
    let j = index + 1;
    const closeChar = current.text.startsWith('[') ? ']' : '}';
    while (j < entries.length && !buf.trimEnd().endsWith(closeChar)) {
      buf += ` ${entries[j].text}`;
      j += 1;
    }
    return {
      value: parseScalar(buf, anchors, aliasState),
      nextIndex: j,
    };
  }

  return {
    value: parseScalar(current.text, anchors, aliasState),
    nextIndex: index + 1,
  };
}

function parseSequence(entries, startIndex, seqIndent, anchors, aliasState) {
  const list = [];
  let i = startIndex;

  while (i < entries.length) {
    const entry = entries[i];
    if (entry.indent < seqIndent) break;
    if (entry.indent > seqIndent) break;
    if (!(entry.text === '-' || entry.text.startsWith('- '))) break;

    const rest = entry.text === '-' ? '' : entry.text.slice(2).trim();
    const itemContentIndent = entry.indent + 2;

    if (!rest) {
      if (i + 1 < entries.length && entries[i + 1].indent > seqIndent) {
        const nested = parseNode(entries, i + 1, entries[i + 1].indent, anchors, aliasState);
        list.push(nested.value);
        i = nested.nextIndex;
      } else {
        list.push(null);
        i += 1;
      }
      continue;
    }

    // Inline mapping starting right after `- `
    const inlineMap = splitMappingEntry(rest);
    if (inlineMap && !rest.startsWith('{') && !rest.startsWith('[')) {
      const obj = {};
      const firstVal = inlineMap.rawVal;
      i += 1;

      if (firstVal === '|' || firstVal === '>' || firstVal === '|-' || firstVal === '>-' || firstVal === '|+' || firstVal === '>+') {
        const block = parseBlockScalar(entries, i, seqIndent, firstVal);
        obj[inlineMap.key] = block.value;
        i = block.nextIndex;
      } else if (firstVal === '') {
        if (i < entries.length && entries[i].indent >= itemContentIndent) {
          const nested = parseNode(entries, i, itemContentIndent, anchors, aliasState);
          obj[inlineMap.key] = nested.value;
          i = nested.nextIndex;
        } else {
          obj[inlineMap.key] = null;
        }
      } else if ((firstVal.startsWith('[') && !firstVal.endsWith(']')) ||
                 (firstVal.startsWith('{') && !firstVal.endsWith('}'))) {
        let buf = firstVal;
        const closeChar = firstVal.startsWith('[') ? ']' : '}';
        while (i < entries.length && !buf.trimEnd().endsWith(closeChar)) {
          buf += ` ${entries[i].text}`;
          i += 1;
        }
        obj[inlineMap.key] = parseScalar(buf, anchors, aliasState);
      } else {
        obj[inlineMap.key] = parseScalar(firstVal, anchors, aliasState);
      }

      // Consume remaining sibling keys of this list-item mapping
      if (i < entries.length && entries[i].indent >= itemContentIndent &&
          !(entries[i].text === '-' || entries[i].text.startsWith('- '))) {
        const siblingMap = parseMapping(entries, i, entries[i].indent, anchors, aliasState);
        if (siblingMap.value && typeof siblingMap.value === 'object' && !Array.isArray(siblingMap.value)) {
          Object.assign(obj, siblingMap.value);
        }
        i = siblingMap.nextIndex;
      }
      list.push(obj);
      continue;
    }

    // Multi-line flow value after `- `
    if ((rest.startsWith('[') && !rest.endsWith(']')) ||
        (rest.startsWith('{') && !rest.endsWith('}'))) {
      let buf = rest;
      let j = i + 1;
      const closeChar = rest.startsWith('[') ? ']' : '}';
      while (j < entries.length && !buf.trimEnd().endsWith(closeChar)) {
        buf += ` ${entries[j].text}`;
        j += 1;
      }
      list.push(parseScalar(buf, anchors, aliasState));
      i = j;
      continue;
    }

    list.push(parseScalar(rest, anchors, aliasState));
    i += 1;
  }

  return { value: list, nextIndex: i };
}

function parseMapping(entries, startIndex, mapIndent, anchors, aliasState) {
  const obj = {};
  let i = startIndex;

  while (i < entries.length) {
    const entry = entries[i];
    if (entry.indent < mapIndent) break;
    if (entry.indent > mapIndent) break;
    if (entry.text === '-' || entry.text.startsWith('- ')) break;

    const mapping = splitMappingEntry(entry.text);
    if (!mapping) break;

    const key = mapping.key;
    let rawVal = mapping.rawVal;
    let anchorName = null;
    const anchorMatch = rawVal.match(/^&([A-Za-z0-9_-]+)(?:\s+(.*))?$/);
    if (anchorMatch) {
      anchorName = anchorMatch[1];
      rawVal = (anchorMatch[2] || '').trim();
    }

    i += 1;
    let value;

    if (rawVal === '|' || rawVal === '>' || rawVal === '|-' || rawVal === '>-' || rawVal === '|+' || rawVal === '>+') {
      const block = parseBlockScalar(entries, i, mapIndent, rawVal);
      value = block.value;
      i = block.nextIndex;
    } else if (rawVal === '') {
      if (i < entries.length && entries[i].indent > mapIndent) {
        const nested = parseNode(entries, i, entries[i].indent, anchors, aliasState);
        value = nested.value;
        i = nested.nextIndex;
      } else if (i < entries.length && entries[i].indent === mapIndent &&
                 (entries[i].text === '-' || entries[i].text.startsWith('- '))) {
        const nestedSeq = parseSequence(entries, i, mapIndent, anchors, aliasState);
        value = nestedSeq.value;
        i = nestedSeq.nextIndex;
      } else {
        value = null;
      }
    } else if ((rawVal.startsWith('[') && !rawVal.endsWith(']')) ||
               (rawVal.startsWith('{') && !rawVal.endsWith('}'))) {
      let buf = rawVal;
      const closeChar = rawVal.startsWith('[') ? ']' : '}';
      while (i < entries.length && !buf.trimEnd().endsWith(closeChar)) {
        buf += ` ${entries[i].text}`;
        i += 1;
      }
      value = parseScalar(buf, anchors, aliasState);
    } else {
      value = parseScalar(rawVal, anchors, aliasState);
    }

    if (anchorName) {
      anchors[anchorName] = value;
    }

    if (key === '<<' && value && typeof value === 'object') {
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            for (const [mk, mv] of Object.entries(item)) {
              if (!Object.prototype.hasOwnProperty.call(obj, mk)) obj[mk] = mv;
            }
          }
        }
      } else if (!Array.isArray(value)) {
        for (const [mk, mv] of Object.entries(value)) {
          if (!Object.prototype.hasOwnProperty.call(obj, mk)) obj[mk] = mv;
        }
      }
    } else {
      obj[key] = value;
    }
  }

  return { value: obj, nextIndex: i };
}

export function parseYamlDocuments(text) {
  const normalized = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawLines = normalized.split('\n');

  const docChunks = [];
  let currentChunk = [];
  let currentStartLine = 1;

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const line = rawLines[idx];
    const trimmed = line.trim();
    if (/^---(?:\s|$)/.test(trimmed)) {
      if (currentChunk.length > 0) {
        docChunks.push({ lines: currentChunk, startLine: currentStartLine });
      }
      currentChunk = [];
      currentStartLine = idx + 2;
      continue;
    }
    if (/^\.\.\.(?:\s|$)/.test(trimmed)) {
      if (currentChunk.length > 0) {
        docChunks.push({ lines: currentChunk, startLine: currentStartLine });
      }
      currentChunk = [];
      currentStartLine = idx + 2;
      continue;
    }
    currentChunk.push({ lineNo: idx + 1, text: line });
  }
  if (currentChunk.length > 0) {
    docChunks.push({ lines: currentChunk, startLine: currentStartLine });
  }

  const documents = [];
  for (const chunk of docChunks) {
    const entries = preprocessDocument(chunk.lines);
    if (entries.length === 0) continue;
    const anchors = Object.create(null);
    const aliasState = { count: 0 };
    const parsed = parseNode(entries, 0, 0, anchors, aliasState);
    if (parsed.value !== null && parsed.value !== undefined) {
      documents.push({
        startLine: entries[0].lineNo,
        data: parsed.value,
      });
    }
  }

  return documents;
}

export function parseYaml(text) {
  const docs = parseYamlDocuments(text);
  return docs.length > 0 ? docs[0].data : null;
}
