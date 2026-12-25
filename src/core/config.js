import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG_FILENAME = '.datadock-policy.json';

export const DEFAULT_IGNORE_PATHS = [
  '.git',
  'node_modules',
  'vendor',
  'target',
  'dist',
  'build',
  '__pycache__',
  '.venv',
  'venv',
  '.terraform',
];

const VALID_FAIL_ON = new Set(['error', 'warning', 'none']);
const VALID_SEVERITIES = new Set(['error', 'warning', 'off']);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    failOn: 'error',
    strict: false,
    disableRules: [],
    ruleSeverities: {},
    apiSpecPaths: [],
    iacPaths: [],
    allowPublicPorts: [80, 443],
    ignoreTestFixtures: true,
  };
}

function normalizeStringList(value, fieldName) {
  if (value === undefined || value === null || value === '') return undefined;
  if (Array.isArray(value)) {
    return value
      .map((item) => String(item).trim())
      .filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  throw new ConfigError(`Invalid '${fieldName}' value: expected array or comma-separated string.`);
}

export function resolveConfig({
  rootDir = process.cwd(),
  configPath = '',
  overrides = {},
} = {}) {
  const config = createDefaultConfig();

  let fileToRead = '';
  if (configPath) {
    fileToRead = path.isAbsolute(configPath)
      ? configPath
      : path.resolve(rootDir, configPath);
    if (!fs.existsSync(fileToRead)) {
      throw new ConfigError(`Config file not found: '${fileToRead}'.`);
    }
  } else {
    const candidate = path.join(rootDir, DEFAULT_CONFIG_FILENAME);
    if (fs.existsSync(candidate)) {
      fileToRead = candidate;
    }
  }

  let fileConfig = {};
  if (fileToRead) {
    let raw;
    try {
      raw = fs.readFileSync(fileToRead, 'utf8');
    } catch (err) {
      throw new ConfigError(`Failed to read config file '${fileToRead}': ${err.message}`);
    }
    try {
      fileConfig = JSON.parse(raw);
    } catch (err) {
      throw new ConfigError(`Invalid JSON in config file '${fileToRead}': ${err.message}`);
    }
    if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) {
      throw new ConfigError(`Config file '${fileToRead}' must contain a JSON object.`);
    }
  }

  const mergeLayer = (layer) => {
    if (!layer || typeof layer !== 'object') return;

    const ignorePaths = normalizeStringList(layer.ignorePaths, 'ignorePaths');
    if (ignorePaths !== undefined) {
      config.ignorePaths = [...new Set([...DEFAULT_IGNORE_PATHS, ...ignorePaths])];
    }

    const disableRules = normalizeStringList(layer.disableRules, 'disableRules');
    if (disableRules !== undefined) {
      config.disableRules = [
        ...new Set([...config.disableRules, ...disableRules.map((s) => s.toUpperCase())]),
      ];
    }

    const apiSpecPaths = normalizeStringList(layer.apiSpecPaths, 'apiSpecPaths');
    if (apiSpecPaths !== undefined) config.apiSpecPaths = apiSpecPaths;

    const iacPaths = normalizeStringList(layer.iacPaths, 'iacPaths');
    if (iacPaths !== undefined) config.iacPaths = iacPaths;

    if (Array.isArray(layer.allowPublicPorts)) {
      config.allowPublicPorts = layer.allowPublicPorts
        .map((p) => Number(p))
        .filter((p) => Number.isInteger(p) && p >= 0 && p <= 65535);
    }

    if (layer.ignoreTestFixtures !== undefined) {
      config.ignoreTestFixtures = Boolean(layer.ignoreTestFixtures);
    }

    if (layer.strict !== undefined) {
      config.strict = Boolean(layer.strict);
    }

    if (layer.failOn !== undefined && layer.failOn !== '') {
      const failOn = String(layer.failOn).trim().toLowerCase();
      if (!VALID_FAIL_ON.has(failOn)) {
        throw new ConfigError(
          `Invalid 'failOn' value: '${layer.failOn}'. Expected 'error', 'warning', or 'none'.`,
        );
      }
      config.failOn = failOn;
    }

    if (layer.ruleSeverities && typeof layer.ruleSeverities === 'object' && !Array.isArray(layer.ruleSeverities)) {
      for (const [key, val] of Object.entries(layer.ruleSeverities)) {
        const sev = String(val).trim().toLowerCase();
        if (!VALID_SEVERITIES.has(sev)) {
          throw new ConfigError(
            `Invalid severity '${val}' for rule '${key}'. Expected 'error', 'warning', or 'off'.`,
          );
        }
        config.ruleSeverities[key.toUpperCase()] = sev;
      }
    }
  };

  mergeLayer(fileConfig);
  mergeLayer(overrides);

  return config;
}

export function shouldFailGate({ errors, warnings, failOn = 'error', strict = false }) {
  const mode = String(failOn || 'error').toLowerCase();
  if (mode === 'none') return false;
  if (strict || mode === 'warning') {
    return errors > 0 || warnings > 0;
  }
  return errors > 0;
}
