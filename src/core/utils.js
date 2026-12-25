import crypto from 'node:crypto';
import path from 'node:path';

export function toPosixPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getBasename(filePath) {
  return path.posix.basename(toPosixPath(filePath));
}

export function getDirname(filePath) {
  const dir = path.posix.dirname(toPosixPath(filePath));
  return dir === '.' ? '' : dir;
}

export function getLineNumber(text, index) {
  if (!text || index <= 0) return 1;
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function findLineOf(text, needle, startIndex = 0) {
  if (!text || !needle) return 1;
  const idx = text.indexOf(needle, startIndex);
  if (idx === -1) return 1;
  return getLineNumber(text, idx);
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function hasUtf8BomBuffer(buffer) {
  return (
    buffer &&
    buffer.length >= 3 &&
    buffer[0] === 0xef &&
    buffer[1] === 0xbb &&
    buffer[2] === 0xbf
  );
}

export function isBinaryBuffer(buffer) {
  if (!buffer || buffer.length === 0) return false;
  const sampleLen = Math.min(buffer.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function stripQuotes(value) {
  const trimmed = String(value ?? '').trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function globToRegExp(glob) {
  let out = '^';
  const normalized = toPosixPath(glob);
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchesIgnorePattern(relPath, pattern) {
  const normalizedPath = toPosixPath(relPath).replace(/\/+$/, '');
  const normalizedPattern = toPosixPath(pattern).replace(/\/+$/, '');
  if (!normalizedPattern) return false;
  if (/[*?]/.test(normalizedPattern)) {
    return globToRegExp(normalizedPattern).test(normalizedPath);
  }
  if (!normalizedPattern.includes('/')) {
    return normalizedPath.split('/').includes(normalizedPattern);
  }
  return (
    normalizedPath === normalizedPattern ||
    normalizedPath.startsWith(`${normalizedPattern}/`)
  );
}

export function isIgnoredPath(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath);
  return ignorePaths.some((pattern) => matchesIgnorePattern(normalized, pattern));
}

export function escapeCsvCell(value) {
  let str = String(value ?? '');
  // Formula injection neutralization (CWE-1236)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function escapeGitHubAnnotationValue(value) {
  return String(value || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
