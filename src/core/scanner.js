import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  getBasename,
  hasUtf8BomBuffer,
  isBinaryBuffer,
  isIgnoredPath,
  toPosixPath,
} from './utils.js';
import { isDockerfilePath, isDockerComposePath } from './iacGuard.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

export class GitDiffError extends Error {
  constructor(message) {
    super(message);
    this.name = 'GitDiffError';
  }
}

export function detectFileKind(relPath, content = '') {
  const posix = toPosixPath(relPath);
  const lower = posix.toLowerCase();
  const base = getBasename(posix);

  if (lower.endsWith('.proto')) return 'proto';
  if (lower.endsWith('.tf') || lower.endsWith('.tfvars')) return 'terraform';
  if (isDockerfilePath(posix)) return 'dockerfile';
  if (isDockerComposePath(posix)) return 'docker-compose';

  if (lower.endsWith('.json')) {
    const trimmed = String(content || '').trim();
    if (trimmed.startsWith('{')) {
      if (/"openapi"\s*:\s*"3/i.test(trimmed) || /"swagger"\s*:\s*"2/i.test(trimmed)) {
        return 'openapi';
      }
      if (/"Statement"\s*:/i.test(trimmed) && (/"Action"\s*:/i.test(trimmed) || /"Effect"\s*:/i.test(trimmed))) {
        return 'iam-json';
      }
    }
    return 'other';
  }

  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) {
    const text = String(content || '');
    if (/^\s*["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]/m.test(text)) {
      return 'openapi';
    }
    if (/^\s*apiVersion\s*:/m.test(text) && /^\s*kind\s*:/m.test(text)) {
      return 'kubernetes';
    }
    return 'other';
  }

  void base;
  return 'other';
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      baseContent: null,
      kind: 'other',
      isBinary: true,
      hasBom: false,
      size: stat.size,
      skippedLarge: true,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
  const content = isBinary ? '' : buffer.toString('utf8');
  return {
    path: toPosixPath(relPath),
    content,
    baseContent: null,
    kind: isBinary ? 'other' : detectFileKind(relPath, content),
    isBinary,
    hasBom,
    size: buffer.length,
    skippedLarge: false,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(rootDir, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new Error(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const ignorePaths = config.ignorePaths || [];
  const files = [];
  walkDirectory(resolvedRoot, resolvedRoot, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolvedRoot,
    files,
    apiDiffPairs: [],
    changedFiles: null,
  };
}

export function validateGitRef(ref, label) {
  const value = String(ref || '').trim();
  if (!value) {
    throw new GitDiffError(`Missing required git ref '${label}'.`);
  }
  if (value.startsWith('-') || /[\s\0]/.test(value)) {
    throw new GitDiffError(`Invalid git ref '${label}': '${value}'.`);
  }
  return value;
}

function runGit(rootDir, args) {
  try {
    return execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'buffer',
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    const stderr = err.stderr ? err.stderr.toString('utf8').trim() : err.message;
    throw new GitDiffError(`git ${args.slice(0, 2).join(' ')} failed: ${stderr}`);
  }
}

function resolveGitCommit(rootDir, ref) {
  try {
    return runGit(rootDir, ['rev-parse', '--verify', `${ref}^{commit}`])
      .toString('utf8')
      .trim();
  } catch {
    return null;
  }
}

function readGitObjectContent(rootDir, ref, relPath) {
  try {
    const buffer = runGit(rootDir, ['show', `${ref}:${toPosixPath(relPath)}`]);
    if (buffer.length > MAX_FILE_BYTES || isBinaryBuffer(buffer)) {
      return null;
    }
    return buffer.toString('utf8');
  } catch {
    return null;
  }
}

function parseNameStatusZ(buffer) {
  const parts = buffer.toString('utf8').split('\0').filter((s) => s.length > 0);
  const entries = [];
  for (let i = 0; i < parts.length; i += 1) {
    const status = parts[i];
    const code = status[0];
    if (code === 'R' || code === 'C') {
      const oldPath = parts[i + 1];
      const newPath = parts[i + 2];
      if (newPath) {
        entries.push({
          status: code,
          oldPath: oldPath ? toPosixPath(oldPath) : null,
          path: toPosixPath(newPath),
        });
      }
      i += 2;
    } else {
      const filePath = parts[i + 1];
      if (filePath) {
        entries.push({
          status: code,
          oldPath: code === 'M' || code === 'D' ? toPosixPath(filePath) : null,
          path: toPosixPath(filePath),
        });
      }
      i += 1;
    }
  }
  return entries;
}

export function scanGitDiff(rootDir, { baseRef, headRef = 'HEAD' } = {}, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new GitDiffError(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const safeBase = validateGitRef(baseRef, 'base-ref');
  const safeHead = validateGitRef(headRef || 'HEAD', 'head-ref');
  const ignorePaths = config.ignorePaths || [];

  const ranges = [`${safeBase}...${safeHead}`, `${safeBase}..${safeHead}`];
  let nameStatusBuf = null;
  let lastError = null;

  for (const range of ranges) {
    try {
      nameStatusBuf = runGit(resolvedRoot, [
        'diff',
        '--name-status',
        '--diff-filter=ACDMRT',
        '-z',
        range,
      ]);
      lastError = null;
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (lastError) {
    throw lastError;
  }

  const rawEntries = parseNameStatusZ(nameStatusBuf)
    .filter((entry) => !isIgnoredPath(entry.path, ignorePaths));

  const headCommit = resolveGitCommit(resolvedRoot, 'HEAD');
  const targetCommit = resolveGitCommit(resolvedRoot, safeHead);
  const preferGitShow = Boolean(headCommit && targetCommit && headCommit !== targetCommit);

  const files = [];
  const apiDiffPairs = [];
  const changedFiles = [];

  for (const entry of rawEntries) {
    changedFiles.push(entry.path);

    if (entry.status === 'D') {
      // Deleted API spec file is also surfaced as a removed spec pair if needed
      const baseContent = readGitObjectContent(resolvedRoot, safeBase, entry.path);
      if (baseContent !== null) {
        const baseKind = detectFileKind(entry.path, baseContent);
        if (baseKind === 'openapi' || baseKind === 'proto') {
          apiDiffPairs.push({
            path: entry.path,
            kind: baseKind,
            baseContent,
            headContent: '',
            deleted: true,
          });
        }
      }
      continue;
    }

    let headContent = null;
    if (preferGitShow) {
      headContent = readGitObjectContent(resolvedRoot, safeHead, entry.path);
    } else {
      const diskEntry = readFileEntry(path.join(resolvedRoot, entry.path), entry.path);
      if (diskEntry && !diskEntry.isBinary) {
        headContent = diskEntry.content;
      } else {
        headContent = readGitObjectContent(resolvedRoot, safeHead, entry.path);
      }
    }

    if (headContent === null) continue;
    const kind = detectFileKind(entry.path, headContent);
    const baseContent = entry.oldPath
      ? readGitObjectContent(resolvedRoot, safeBase, entry.oldPath)
      : null;

    files.push({
      path: entry.path,
      content: headContent,
      baseContent,
      kind,
      isBinary: false,
      hasBom: false,
      size: Buffer.byteLength(headContent, 'utf8'),
      skippedLarge: false,
    });

    if (baseContent !== null && (kind === 'openapi' || kind === 'proto')) {
      apiDiffPairs.push({
        path: entry.path,
        kind,
        baseContent,
        headContent,
        deleted: false,
      });
    }
  }

  return {
    mode: 'diff',
    rootDir: resolvedRoot,
    baseRef: safeBase,
    headRef: safeHead,
    files,
    apiDiffPairs,
    changedFiles,
  };
}
