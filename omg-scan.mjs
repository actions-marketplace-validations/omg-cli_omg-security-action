#!/usr/bin/env node
// Unified deterministic supply-chain scanner and local firewall wrapper for OMG Security.
// Zero external dependencies; Node.js >= 24 ESM. Fail-closed: incomplete analysis never exits 0.

import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_API_URL = 'https://security.getomg.dev';
const VALID_PRESETS = new Set(['strict_malware', 'balanced', 'enterprise', 'monitor_only']);
const MAX_POLICY_CONFIG_BYTES = 256 * 1024;
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_WORKFLOW_BYTES = 128 * 1024;
const MAX_DOCKERFILE_BYTES = 64 * 1024;
const MAX_PACKAGES = 500;
const MAX_REVIEW_BATCH = 20;
const MAX_WORKFLOWS = 32;
const MAX_DOCKERFILES = 8;
const MAX_AGENT_CONFIGS = 16;
const MAX_AGENT_CONFIG_BYTES = 64 * 1024;
const MAX_LOCKFILES = 8;
const MAX_LOCKFILE_AUDIT_BYTES = 128 * 1024;
const MAX_REMEDIATION_MANIFESTS = 8;
const MAX_REMEDIATION_MANIFEST_BYTES = 512 * 1024;
const MAX_SCAN_DEPTH = 4;
const MAX_WORKSPACES = 128;
const MAX_WORKSPACE_CONFIG_BYTES = 256 * 1024;
const WORKSPACE_CAP_WARN_THRESHOLD = 400;

export const ERROR_CODES = Object.freeze({
  NET: 'OMG-SCAN-NET',
  AUTH: 'OMG-SCAN-AUTH',
  RATE: 'OMG-SCAN-RATE',
  LIMIT: 'OMG-SCAN-LIMIT',
  CONFIG: 'OMG-SCAN-CONFIG',
  MALWARE: 'OMG-SCAN-MALWARE',
});

const REMEDIATION_MANIFEST_FILENAMES = new Set([
  'package.json',
  'requirements.txt',
  'go.mod',
  'Cargo.toml',
  'Gemfile',
  'composer.json',
  'pom.xml',
]);
const MAX_BOUNDARY_PROBE_DEPTH = 12;
const MAX_BOUNDARY_PROBE_ENTRIES = 2000;

const LOCKFILE_AUDIT_FILENAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'Cargo.lock',
  'go.mod',
]);

const AGENT_CONFIG_FILENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'claude_desktop_config.json',
  '.cursorrules',
  '.windsurfrules',
  'CLAUDE.md',
  'AGENTS.md',
  'copilot-instructions.md',
]);

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'dist',
  'build',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  '.nuxt',
  'vendor',
]);

function readTextCappedWithReason(filePath, maxBytes) {
  let stats;
  try {
    stats = statSync(filePath);
  } catch {
    return { ok: false, reason: 'unreadable' };
  }
  if (!stats.isFile()) return { ok: false, reason: 'not_a_file' };
  if (stats.size > maxBytes) {
    return { ok: false, reason: 'size_limit_exceeded', bytes: stats.size, limit_bytes: maxBytes };
  }
  try {
    return { ok: true, content: readFileSync(filePath, 'utf8'), bytes: stats.size };
  } catch {
    return { ok: false, reason: 'unreadable' };
  }
}

function cleanSemverPin(raw) {
  if (!raw) return undefined;
  const trimmed = String(raw).trim();
  if (!trimmed || trimmed === '*' || trimmed === 'latest') return undefined;
  if (/^(?:workspace:|file:|git\+|https?:|link:|portal:|patch:)/iu.test(trimmed)) return undefined;
  const stripped = trimmed.replace(/^[~^=v]+/u, '').trim();
  if (!/^[0-9][A-Za-z0-9._+-]{0,127}$/u.test(stripped)) return undefined;
  return stripped;
}

export function parsePackageLockJson(content) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const out = [];
  if (parsed && parsed.packages && Object.getPrototypeOf(parsed.packages) === Object.prototype) {
    for (const [key, entry] of Object.entries(parsed.packages)) {
      if (!key || !entry || Object.getPrototypeOf(entry) !== Object.prototype) continue;
      const version = cleanSemverPin(entry.version);
      let name = entry.name ? String(entry.name).trim() : '';
      if (!name) {
        const idx = key.lastIndexOf('node_modules/');
        if (idx >= 0) name = key.slice(idx + 'node_modules/'.length).trim();
      }
      if (name && version) {
        out.push({ ecosystem: 'npm', name, version });
      }
    }
  }
  if (out.length === 0 && parsed && parsed.dependencies && Object.getPrototypeOf(parsed.dependencies) === Object.prototype) {
    const visit = deps => {
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry || Object.getPrototypeOf(entry) !== Object.prototype) continue;
        const version = cleanSemverPin(entry.version);
        if (name && version) out.push({ ecosystem: 'npm', name, version });
        if (entry.dependencies && Object.getPrototypeOf(entry.dependencies) === Object.prototype) {
          visit(entry.dependencies);
        }
      }
    };
    visit(parsed.dependencies);
  }
  return out;
}

export function parsePackageJson(content) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const out = [];
  const seen = new Set();
  const pushPkg = (name, version) => {
    const key = `${name.toLowerCase()}@${version ?? ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(version ? { ecosystem: 'npm', name, version } : { ecosystem: 'npm', name });
  };
  const addSpec = (rawName, rawSpec) => {
    const aliasName = rawName.trim();
    if (!aliasName) return;
    // Resolve npm: protocol aliases (`"safe-alias": "npm:real-pkg@1.0.0"`) to the real package coordinate.
    const specStr = rawSpec === String(rawSpec) ? rawSpec.trim() : '';
    const aliasMatch = /^npm:((?:@[^/@\s]+\/)?[^@\s]+)(?:@(.+))?$/iu.exec(specStr);
    if (aliasMatch?.[1]) {
      const targetName = aliasMatch[1].trim();
      const targetVer = cleanSemverPin(aliasMatch[2]);
      pushPkg(targetName, targetVer);
      return;
    }
    // For nested resolution selectors like "**/lodash" or "foo>bar", extract the leaf package name.
    const leafName = aliasName.includes('/') && !aliasName.startsWith('@')
      ? aliasName.slice(aliasName.lastIndexOf('/') + 1).trim()
      : aliasName.includes('>')
        ? aliasName.slice(aliasName.lastIndexOf('>') + 1).trim()
        : aliasName;
    if (!leafName || leafName.startsWith('$') || leafName === '.') return;
    const version = cleanSemverPin(rawSpec);
    pushPkg(leafName, version);
  };

  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const group = parsed?.[field];
    if (!group || Object.getPrototypeOf(group) !== Object.prototype) continue;
    for (const [rawName, rawSpec] of Object.entries(group)) {
      addSpec(rawName, rawSpec);
    }
  }

  // Also walk npm `overrides`, Yarn `resolutions`, and `pnpm.overrides` so hidden `npm:` alias swaps are scanned.
  const walkOverrideMap = (node, depth = 0) => {
    if (!node || depth > 8 || Object.getPrototypeOf(node) !== Object.prototype) return;
    for (const [rawName, rawVal] of Object.entries(node)) {
      if (rawVal === String(rawVal)) {
        addSpec(rawName, rawVal);
      } else if (rawVal && Object.getPrototypeOf(rawVal) === Object.prototype) {
        walkOverrideMap(rawVal, depth + 1);
      }
    }
  };
  walkOverrideMap(parsed?.overrides);
  walkOverrideMap(parsed?.resolutions);
  walkOverrideMap(parsed?.pnpm?.overrides);
  return out;
}

export function parseRequirementsTxt(content) {
  const out = [];
  for (const rawLine of content.split(/\r?\n/u)) {
    const line = rawLine.replace(/#.*$/u, '').trim();
    if (!line || line.startsWith('-')) continue;
    // PEP 508 direct URL reference: `pkg @ https://...` or `pkg[extra] @ git+https://...`
    const pep508 = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*@\s*((?:https?|git\+[a-z]+):\/\/\S+)/iu.exec(line);
    if (pep508?.[1] && pep508[2]) {
      out.push({ ecosystem: 'pypi', name: pep508[1], direct_url: pep508[2] });
      continue;
    }
    // Bare direct archive / VCS URL line (`https://.../pkg-1.0.0.tar.gz` or `git+https://...`)
    if (/^(?:https?|git\+[a-z]+):\/\//iu.test(line)) {
      const eggMatch = /#egg=([A-Za-z0-9][A-Za-z0-9._-]*)/iu.exec(line);
      const fileMatch = /\/([A-Za-z0-9][A-Za-z0-9._-]*?)(?:-[0-9][^/]*)?\.(?:whl|tar\.gz|tgz|zip)(?:[?#]|$)/iu.exec(line);
      const derivedName = eggMatch?.[1] ?? fileMatch?.[1] ?? 'direct-url-package';
      out.push({ ecosystem: 'pypi', name: derivedName, direct_url: line.split(/\s+/u, 1)[0] });
      continue;
    }
    const pinned = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*===?\s*([A-Za-z0-9._+-]+)/u.exec(line);
    if (pinned?.[1] && pinned[2]) {
      out.push({ ecosystem: 'pypi', name: pinned[1], version: pinned[2] });
      continue;
    }
    const bare = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?(?:\s*(?:>=|<=|~=|!=|>|<)\s*([A-Za-z0-9._+-]+))?/u.exec(line);
    if (bare?.[1]) {
      out.push(bare[2] ? { ecosystem: 'pypi', name: bare[1], version: bare[2] } : { ecosystem: 'pypi', name: bare[1] });
    }
  }
  return out;
}

export function parseCargoLock(content) {
  const out = [];
  const blocks = content.split(/^\[\[package\]\]\s*$/mu).slice(1);
  for (const block of blocks) {
    const nameMatch = /^name\s*=\s*"([^"]+)"/mu.exec(block);
    const versionMatch = /^version\s*=\s*"([^"]+)"/mu.exec(block);
    if (nameMatch?.[1] && versionMatch?.[1]) {
      out.push({ ecosystem: 'cargo', name: nameMatch[1], version: versionMatch[1] });
    }
  }
  return out;
}

export function parseGoMod(content) {
  const out = [];
  let inRequire = false;
  for (const rawLine of content.split(/\r?\n/u)) {
    const line = rawLine.replace(/\/\/.*$/u, '').trim();
    if (!line) continue;
    if (/^require\s*\($/u.test(line)) {
      inRequire = true;
      continue;
    }
    if (inRequire && line === ')') {
      inRequire = false;
      continue;
    }
    const reqLine = inRequire ? line : (/^require\s+(.+)$/u.exec(line)?.[1] ?? '');
    if (!reqLine) continue;
    const parts = reqLine.split(/\s+/u);
    if (parts[0] && parts[1] && /^v?\d/u.test(parts[1])) {
      out.push({ ecosystem: 'go', name: parts[0], version: parts[1] });
    }
  }
  return out;
}

export function parsePackagesLockJson(content) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const out = [];
  if (!parsed?.dependencies || Object.getPrototypeOf(parsed.dependencies) !== Object.prototype) return out;
  for (const framework of Object.values(parsed.dependencies)) {
    if (!framework || Object.getPrototypeOf(framework) !== Object.prototype) continue;
    for (const [name, meta] of Object.entries(framework)) {
      if (!meta || Object.getPrototypeOf(meta) !== Object.prototype) continue;
      const version = meta.resolved ? String(meta.resolved).trim() : '';
      if (name && version) out.push({ ecosystem: 'nuget', name, version });
    }
  }
  return out;
}

export function parseGemfileLock(content) {
  const out = [];
  let inSpecs = false;
  for (const rawLine of content.split(/\r?\n/u)) {
    if (/^\s{2}specs:\s*$/u.test(rawLine)) {
      inSpecs = true;
      continue;
    }
    if (inSpecs && (/^\S/u.test(rawLine) || rawLine.trim() === '')) {
      inSpecs = false;
      continue;
    }
    if (!inSpecs) continue;
    const match = /^\s{4}([A-Za-z0-9._-]+)\s+\(([^)\s]+)\)/u.exec(rawLine);
    if (match?.[1] && match[2]) {
      out.push({ ecosystem: 'rubygems', name: match[1], version: match[2] });
    }
  }
  return out;
}

export function parsePomXml(content) {
  const out = [];
  const props = new Map();
  const propsBlock = /<properties>([\s\S]*?)<\/properties>/iu.exec(content)?.[1] ?? '';
  for (const match of propsBlock.matchAll(/<([A-Za-z0-9._-]+)>([^<]+)<\/\1>/gu)) {
    if (match[1] && match[2]) props.set(match[1].trim(), match[2].trim());
  }
  const resolveProp = raw => {
    const trimmed = raw.trim();
    const ref = /^\$\{([^}]+)\}$/u.exec(trimmed);
    return ref?.[1] ? (props.get(ref[1]) ?? undefined) : trimmed;
  };
  for (const dep of content.matchAll(/<dependency\b[^>]*>([\s\S]*?)<\/dependency>/giu)) {
    const block = dep[1] ?? '';
    const groupId = /<groupId>([^<]+)<\/groupId>/iu.exec(block)?.[1]?.trim();
    const artifactId = /<artifactId>([^<]+)<\/artifactId>/iu.exec(block)?.[1]?.trim();
    const rawVersion = /<version>([^<]+)<\/version>/iu.exec(block)?.[1];
    if (!groupId || !artifactId) continue;
    const version = rawVersion ? resolveProp(rawVersion) : undefined;
    const name = `${groupId}:${artifactId}`;
    out.push(version && !version.includes('${') ? { ecosystem: 'maven', name, version } : { ecosystem: 'maven', name });
  }
  return out;
}

export function parseGradleLockfile(content) {
  const out = [];
  for (const rawLine of content.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const match = /^([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([^=\s]+)=/u.exec(line);
    if (match?.[1] && match[2]) {
      out.push({ ecosystem: 'maven', name: match[1], version: match[2] });
    }
  }
  return out;
}

function isManifestFilename(name) {
  return name === 'package-lock.json'
    || name === 'package.json'
    || name === 'Cargo.lock'
    || name === 'go.mod'
    || name === 'packages.lock.json'
    || name === 'Gemfile.lock'
    || name === 'pom.xml'
    || name === 'gradle.lockfile'
    || /^requirements(?:[-_.a-z0-9]*)?\.txt$/iu.test(name);
}

function isDockerfileFilename(name) {
  return name === 'Dockerfile' || name.startsWith('Dockerfile.') || name.endsWith('.Dockerfile');
}

function isManifestMap(value) {
  return Boolean(value) && Object.getPrototypeOf(value) === Object.prototype;
}

export function parseManifestPackagesDetailed(filename, content) {
  const base = basename(filename);
  if (base === 'package-lock.json' || base === 'package.json' || base === 'packages.lock.json') {
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      return { ok: false, reason: 'invalid_manifest', packages: [] };
    }
    const mapFields = base === 'package.json'
      ? ['dependencies', 'devDependencies', 'optionalDependencies']
      : base === 'package-lock.json' ? ['packages', 'dependencies'] : ['dependencies'];
    if (!isManifestMap(parsed) || mapFields.some(field => Object.hasOwn(parsed, field) && !isManifestMap(parsed[field]))) {
      return { ok: false, reason: 'invalid_manifest', packages: [] };
    }
    if (base === 'package-lock.json') return { ok: true, packages: parsePackageLockJson(content) };
    if (base === 'package.json') return { ok: true, packages: parsePackageJson(content) };
    return { ok: true, packages: parsePackagesLockJson(content) };
  }
  if (base === 'pom.xml') {
    if (content.trim().length > 0 && !/<project\b/iu.test(content)) {
      return { ok: false, reason: 'invalid_manifest', packages: [] };
    }
    return { ok: true, packages: parsePomXml(content) };
  }
  return { ok: true, packages: parseManifestPackages(filename, content) };
}

export function parseManifestPackages(filename, content) {
  const base = basename(filename);
  if (base === 'package-lock.json') return parsePackageLockJson(content);
  if (base === 'package.json') return parsePackageJson(content);
  if (base === 'requirements.txt' || /^requirements[-_.a-z0-9]*\.txt$/iu.test(base)) return parseRequirementsTxt(content);
  if (base === 'Cargo.lock') return parseCargoLock(content);
  if (base === 'go.mod') return parseGoMod(content);
  if (base === 'packages.lock.json') return parsePackagesLockJson(content);
  if (base === 'Gemfile.lock') return parseGemfileLock(content);
  if (base === 'pom.xml') return parsePomXml(content);
  if (base === 'gradle.lockfile') return parseGradleLockfile(content);
  return [];
}

function dedupePackagesWithDrops(packages) {
  const seen = new Set();
  const out = [];
  let dropped = 0;
  for (const pkg of packages) {
    const key = `${pkg.ecosystem.toLowerCase()}|${pkg.name.toLowerCase()}|${pkg.version ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (out.length < MAX_PACKAGES) {
      out.push(pkg);
    } else {
      dropped += 1;
    }
  }
  return { packages: out, droppedPackages: dropped, totalDistinctPackages: seen.size };
}

// Inspect only local actions reachable from a workflow. No remote resolution,
// symlink following, or execution of action code during discovery.
function readLocalAction(root, dir) {
  const parts = dir ? dir.split('/') : [];
  if (dir.length > 228 || parts.length > 32 || parts.some(part =>
    !/^[\w@.-]+$/u.test(part) || part.endsWith('.') || /^\.git$/iu.test(part))) {
    return { reason: 'unsafe_local_action' };
  }
  let base = root;
  try {
    for (const part of parts) {
      base = join(base, part);
      const stat = lstatSync(base, { throwIfNoEntry: false });
      if (!stat) return { reason: 'missing_local_action' };
      if (!stat.isDirectory()) return { reason: 'unsafe_local_action' };
    }
    for (const name of ['action.yml', 'action.yaml']) {
      const path = join(base, name);
      const stat = lstatSync(path, { throwIfNoEntry: false });
      if (!stat) continue;
      if (!stat.isFile()) return { reason: 'unsafe_local_action' };
      const read = readTextCappedWithReason(path, MAX_WORKFLOW_BYTES);
      if (!read.ok) return { reason: read.reason };
      return { path: relative(root, path).replaceAll('\\', '/'), content: read.content };
    }
  } catch {
    return { reason: 'unreadable' };
  }
  return { reason: 'missing_local_action' };
}

function discoverLocalActions(root, workflows, skipped) {
  const visited = new Set();
  // Appended composites form a bounded breadth-first queue. Each directory
  // (including failed lookups) is visited once, even in cyclic action graphs.
  for (const file of workflows) {
    let blockIndent = -1;
    for (const line of file.content.split(/\r?\n/u)) {
      if (!line.trim() || line.trimStart().startsWith('#')) continue;
      if (line.search(/\S/u) > blockIndent && blockIndent >= 0) continue;
      blockIndent = -1;
      const block = /^(\s*(?:-\s+)?)[\w-]+\s*:\s*[|>][+-]?\s*(?:#.*)?$/u.exec(line);
      if (block) {
        blockIndent = block[1].length;
        continue;
      }
      const match = /^\s*(?:-\s+)?uses\s*:\s*(['"]?)[.$]\/([^'"\s]*)\1\s*(?:#.*)?$/u.exec(line);
      if (!match) continue;
      const dir = match[2].replace(/\/$/u, '');
      if (/^\.github\/workflows\/[^/]+\.ya?ml$/iu.test(dir) || visited.has(dir)) continue;
      if (visited.size >= MAX_WORKFLOWS || workflows.length >= MAX_WORKFLOWS) {
        skipped.push({ path: file.path, category: 'workflow', reason: 'count_limit_exceeded' });
        return;
      }
      visited.add(dir);
      const action = readLocalAction(root, dir);
      if (action.reason) {
        skipped.push({ path: file.path, category: 'workflow', reason: action.reason });
      } else if (/^\s*using\s*:\s*['"]?composite['"]?\s*(?:#.*)?$/imu.test(action.content)) {
        workflows.push(action);
      }
    }
  }
}

export function discoverProjectInputs(rootDir, fsOps = undefined) {
  const absRoot = resolve(rootDir);
  const packages = [];
  const manifestFiles = [];
  const workflowFiles = [];
  const dockerfiles = [];
  const agentConfigs = [];
  const lockfiles = [];
  const skipped = [];

  const workflowDirectoryExists = path => {
    const stat = lstatSync(path, { throwIfNoEntry: false });
    if (!stat) return false;
    if (!stat.isSymbolicLink()) return true;
    skipped.push({ path: relative(absRoot, path).replaceAll('\\', '/'), category: 'directory', reason: 'unsafe_workflow_directory' });
    return false;
  };

  const readDir = target => {
    if (fsOps?.readdirSync) {
      const override = fsOps.readdirSync(target, { withFileTypes: true });
      if (override !== undefined) return override;
    }
    return readdirSync(target, { withFileTypes: true });
  };

  let rootMissing = false;
  try {
    const rootStats = statSync(absRoot);
    if (!rootStats.isDirectory()) {
      rootMissing = true;
      skipped.push({ path: String(rootDir), category: 'root', reason: 'root_not_directory' });
    }
  } catch {
    rootMissing = true;
    skipped.push({ path: String(rootDir), category: 'root', reason: 'root_not_found' });
  }
  if (rootMissing) {
    return {
      rootMissing: true,
      packages,
      droppedPackages: 0,
      totalDistinctPackages: 0,
      manifestFiles,
      workflowFiles,
      dockerfiles,
      agentConfigs,
      lockfiles,
      skipped,
    };
  }

  // Lockfiles take priority over loose manifests in the same directory.
  const hasLockInDir = new Set();

  let boundaryProbeEntries = 0;
  const probeBoundarySubtree = (boundaryDir, startDepth) => {
    const boundaryRel = relative(absRoot, boundaryDir).replaceAll('\\', '/') || '.';
    let truncated = false;
    const visit = (dir, curDepth) => {
      if (curDepth > MAX_BOUNDARY_PROBE_DEPTH || boundaryProbeEntries >= MAX_BOUNDARY_PROBE_ENTRIES) {
        truncated = true;
        return;
      }
      let entries;
      try {
        entries = readDir(dir);
      } catch {
        const relDir = relative(absRoot, dir).replaceAll('\\', '/') || '.';
        skipped.push({ path: relDir, category: 'directory', reason: 'unreadable' });
        return;
      }
      const names = new Set(entries.map(entry => entry.name));
      const dirHasLock = names.has('package-lock.json');
      for (const entry of entries.toSorted((a, b) => a.name.localeCompare(b.name))) {
        boundaryProbeEntries += 1;
        if (boundaryProbeEntries > MAX_BOUNDARY_PROBE_ENTRIES) {
          truncated = true;
          return;
        }
        const fullPath = join(dir, entry.name);
        const relPath = relative(absRoot, fullPath).replaceAll('\\', '/');
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          if (entry.name === '.github') {
            const wfDir = join(fullPath, 'workflows');
            if (workflowDirectoryExists(wfDir)) {
              let wfEntries;
              try {
                wfEntries = readDir(wfDir);
              } catch {
                skipped.push({ path: relative(absRoot, wfDir).replaceAll('\\', '/'), category: 'directory', reason: 'unreadable' });
                wfEntries = [];
              }
              for (const wf of wfEntries.toSorted((a, b) => a.name.localeCompare(b.name))) {
                if (!wf.isFile() || !/\.(?:yml|yaml)$/iu.test(wf.name)) continue;
                skipped.push({
                  path: relative(absRoot, join(wfDir, wf.name)).replaceAll('\\', '/'),
                  category: 'workflow',
                  reason: 'depth_limit_exceeded',
                  depth: curDepth + 2,
                  max_depth: MAX_SCAN_DEPTH,
                });
              }
            }
            const copilotPath = join(fullPath, 'copilot-instructions.md');
            if (existsSync(copilotPath)) {
              skipped.push({
                path: relative(absRoot, copilotPath).replaceAll('\\', '/'),
                category: 'agent_config',
                reason: 'depth_limit_exceeded',
                depth: curDepth + 1,
                max_depth: MAX_SCAN_DEPTH,
              });
            }
            continue;
          }
          if (entry.name === '.cursor' || entry.name === '.vscode') {
            const mcpPath = join(fullPath, 'mcp.json');
            if (existsSync(mcpPath)) {
              skipped.push({
                path: relative(absRoot, mcpPath).replaceAll('\\', '/'),
                category: 'agent_config',
                reason: 'depth_limit_exceeded',
                depth: curDepth + 1,
                max_depth: MAX_SCAN_DEPTH,
              });
            }
            continue;
          }
          visit(fullPath, curDepth + 1);
          continue;
        }
        if (!entry.isFile()) continue;
        if (isDockerfileFilename(entry.name)) {
          skipped.push({ path: relPath, category: 'dockerfile', reason: 'depth_limit_exceeded', depth: curDepth, max_depth: MAX_SCAN_DEPTH });
          continue;
        }
        if (AGENT_CONFIG_FILENAMES.has(entry.name)) {
          skipped.push({ path: relPath, category: 'agent_config', reason: 'depth_limit_exceeded', depth: curDepth, max_depth: MAX_SCAN_DEPTH });
          continue;
        }
        if (LOCKFILE_AUDIT_FILENAMES.has(entry.name)) {
          skipped.push({ path: relPath, category: 'lockfile', reason: 'depth_limit_exceeded', depth: curDepth, max_depth: MAX_SCAN_DEPTH });
        }
        if (entry.name === 'package.json' && dirHasLock) continue;
        if (isManifestFilename(entry.name)) {
          skipped.push({ path: relPath, category: 'manifest', reason: 'depth_limit_exceeded', depth: curDepth, max_depth: MAX_SCAN_DEPTH });
        }
      }
    };
    visit(boundaryDir, startDepth);
    if (truncated) {
      skipped.push({ path: boundaryRel, category: 'directory', reason: 'depth_limit_exceeded', depth: startDepth, max_depth: MAX_SCAN_DEPTH });
    }
  };

  const walk = (dir, depth) => {
    if (depth > MAX_SCAN_DEPTH) {
      probeBoundarySubtree(dir, depth);
      return;
    }
    let entries;
    try {
      entries = readDir(dir);
    } catch {
      const relDir = relative(absRoot, dir).replaceAll('\\', '/') || '.';
      skipped.push({ path: relDir, category: 'directory', reason: 'unreadable' });
      return;
    }
    const names = new Set(entries.map(entry => entry.name));
    if (names.has('package-lock.json')) hasLockInDir.add(dir);

    for (const entry of entries.toSorted((a, b) => a.name.localeCompare(b.name))) {
      const fullPath = join(dir, entry.name);
      const relPath = relative(absRoot, fullPath).replaceAll('\\', '/');
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (entry.name === '.github') {
          const wfDir = join(fullPath, 'workflows');
          if (workflowDirectoryExists(wfDir)) {
            let wfEntries;
            try {
              wfEntries = readDir(wfDir);
            } catch {
              skipped.push({ path: relative(absRoot, wfDir).replaceAll('\\', '/'), category: 'directory', reason: 'unreadable' });
              wfEntries = [];
            }
            for (const wf of wfEntries.toSorted((a, b) => a.name.localeCompare(b.name))) {
              if (!wf.isFile() || !/\.(?:yml|yaml)$/iu.test(wf.name)) continue;
              const wfPath = join(wfDir, wf.name);
              const wfRel = relative(absRoot, wfPath).replaceAll('\\', '/');
              if (workflowFiles.length >= MAX_WORKFLOWS) {
                skipped.push({ path: wfRel, category: 'workflow', reason: 'count_limit_exceeded' });
                continue;
              }
              const read = readTextCappedWithReason(wfPath, MAX_WORKFLOW_BYTES);
              if (read.ok) {
                workflowFiles.push({ path: wfRel, content: read.content });
              } else {
                skipped.push({ path: wfRel, category: 'workflow', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
              }
            }
          }
          const copilotPath = join(fullPath, 'copilot-instructions.md');
          if (existsSync(copilotPath)) {
            const cRel = relative(absRoot, copilotPath).replaceAll('\\', '/');
            if (agentConfigs.length >= MAX_AGENT_CONFIGS) {
              skipped.push({ path: cRel, category: 'agent_config', reason: 'count_limit_exceeded' });
            } else {
              const read = readTextCappedWithReason(copilotPath, MAX_AGENT_CONFIG_BYTES);
              if (read.ok) agentConfigs.push({ path: cRel, content: read.content });
              else skipped.push({ path: cRel, category: 'agent_config', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
            }
          }
          continue;
        }
        if (entry.name === '.cursor' || entry.name === '.vscode') {
          const mcpPath = join(fullPath, 'mcp.json');
          if (existsSync(mcpPath)) {
            const mRel = relative(absRoot, mcpPath).replaceAll('\\', '/');
            if (agentConfigs.length >= MAX_AGENT_CONFIGS) {
              skipped.push({ path: mRel, category: 'agent_config', reason: 'count_limit_exceeded' });
            } else {
              const read = readTextCappedWithReason(mcpPath, MAX_AGENT_CONFIG_BYTES);
              if (read.ok) agentConfigs.push({ path: mRel, content: read.content });
              else skipped.push({ path: mRel, category: 'agent_config', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
            }
          }
          continue;
        }
        walk(fullPath, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;

      if (isDockerfileFilename(entry.name)) {
        if (dockerfiles.length >= MAX_DOCKERFILES) {
          skipped.push({ path: relPath, category: 'dockerfile', reason: 'count_limit_exceeded' });
        } else {
          const read = readTextCappedWithReason(fullPath, MAX_DOCKERFILE_BYTES);
          if (read.ok) dockerfiles.push({ path: relPath, content: read.content });
          else skipped.push({ path: relPath, category: 'dockerfile', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
        }
        continue;
      }

      if (AGENT_CONFIG_FILENAMES.has(entry.name)) {
        if (agentConfigs.length >= MAX_AGENT_CONFIGS) {
          skipped.push({ path: relPath, category: 'agent_config', reason: 'count_limit_exceeded' });
        } else {
          const read = readTextCappedWithReason(fullPath, MAX_AGENT_CONFIG_BYTES);
          if (read.ok) agentConfigs.push({ path: relPath, content: read.content });
          else skipped.push({ path: relPath, category: 'agent_config', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
        }
        continue;
      }

      if (LOCKFILE_AUDIT_FILENAMES.has(entry.name)) {
        if (lockfiles.length >= MAX_LOCKFILES) {
          skipped.push({ path: relPath, category: 'lockfile', reason: 'count_limit_exceeded' });
        } else {
          const lfRead = readTextCappedWithReason(fullPath, MAX_LOCKFILE_AUDIT_BYTES);
          if (lfRead.ok) lockfiles.push({ path: relPath, content: lfRead.content });
          else skipped.push({ path: relPath, category: 'lockfile', reason: lfRead.reason, bytes: lfRead.bytes, limit_bytes: lfRead.limit_bytes });
        }
      }

      if (entry.name === 'package.json' && hasLockInDir.has(dir)) continue;

      if (isManifestFilename(entry.name)) {
        const mRead = readTextCappedWithReason(fullPath, MAX_MANIFEST_BYTES);
        if (mRead.ok) {
          const parsed = parseManifestPackagesDetailed(entry.name, mRead.content);
          if (!parsed.ok) {
            skipped.push({ path: relPath, category: 'manifest', reason: parsed.reason });
          } else if (parsed.packages.length > 0) {
            manifestFiles.push(relPath);
            packages.push(...parsed.packages);
          }
        } else {
          skipped.push({ path: relPath, category: 'manifest', reason: mRead.reason, bytes: mRead.bytes, limit_bytes: mRead.limit_bytes });
        }
      }
    }
  };

  walk(absRoot, 0);
  discoverLocalActions(absRoot, workflowFiles, skipped);
  const deduped = dedupePackagesWithDrops(packages);
  if (deduped.droppedPackages > 0) {
    skipped.push({
      path: '.',
      category: 'packages',
      reason: 'package_limit_exceeded',
      dropped: deduped.droppedPackages,
      limit: MAX_PACKAGES,
      total_distinct: deduped.totalDistinctPackages,
    });
  }
  return {
    rootMissing: false,
    packages: deduped.packages,
    droppedPackages: deduped.droppedPackages,
    totalDistinctPackages: deduped.totalDistinctPackages,
    manifestFiles,
    workflowFiles,
    dockerfiles,
    agentConfigs,
    lockfiles,
    skipped,
  };
}

export function formatGitHubAnnotations(result) {
  const lines = [];
  for (const item of result.violations ?? []) {
    const target = item.package_name
      ? `${item.ecosystem ?? 'pkg'}/${item.package_name}${item.version ? '@' + item.version : ''}`
      : (item.path ?? item.rule ?? 'supply-chain');
    const codeTag = isMalwareFinding(item) ? `${ERROR_CODES.MALWARE} | ` : '';
    const msg = `${target}: ${item.reason ?? item.title ?? 'Policy violation'}`;
    const fileProp = item.path ? ` file=${item.path},` : '';
    const lineProp = item.line ? `line=${item.line},` : '';
    lines.push(`::error ${fileProp}${lineProp}title=OMG Security (${codeTag}${item.rule ?? 'block'})::${msg.replaceAll('\n', ' ')}`);
  }
  for (const item of result.warnings ?? []) {
    const target = item.package_name
      ? `${item.ecosystem ?? 'pkg'}/${item.package_name}${item.version ? '@' + item.version : ''}`
      : (item.path ?? item.rule ?? 'supply-chain');
    const codeTag = item.rule === 'policy.malware_ignore_refused' ? `${ERROR_CODES.MALWARE} | ` : '';
    const msg = `${target}: ${item.reason ?? item.title ?? 'Policy warning'}`;
    const fileProp = item.path ? ` file=${item.path},` : '';
    const lineProp = item.line ? `line=${item.line},` : '';
    lines.push(`::warning ${fileProp}${lineProp}title=OMG Security (${codeTag}${item.rule ?? 'warn'})::${msg.replaceAll('\n', ' ')}`);
  }
  const preset = result.preset ?? 'strict_malware';
  if (Array.isArray(result.workspaces) && result.workspaces.length > 0) {
    for (const ws of result.workspaces) {
      if ((ws.dropped_packages ?? 0) > 0) {
        lines.push(
          `::error title=OMG Security (${ERROR_CODES.LIMIT})::Workspace ${ws.path} exceeded the ${MAX_PACKAGES}-package cap (+${ws.dropped_packages} dropped). Run "node tools/omg-scan/omg-scan.mjs . --dry-run-split" or split this workspace: node tools/omg-scan/omg-scan.mjs ${ws.path} --workspaces --preset ${preset} --format=summary`,
        );
      } else if ((ws.packages_scanned ?? 0) >= WORKSPACE_CAP_WARN_THRESHOLD) {
        lines.push(
          `::warning title=OMG Security (${ERROR_CODES.LIMIT})::Workspace ${ws.path} is approaching the ${MAX_PACKAGES}-package cap (${ws.packages_scanned}/${MAX_PACKAGES} packages). Preview a CI matrix split with: node tools/omg-scan/omg-scan.mjs . --dry-run-split`,
        );
      }
    }
  } else if ((result.summary?.dropped_packages ?? 0) > 0) {
    lines.push(
      `::error title=OMG Security (${ERROR_CODES.LIMIT})::Scan exceeded the ${MAX_PACKAGES}-package cap (+${result.summary.dropped_packages} dropped). Run "node tools/omg-scan/omg-scan.mjs . --dry-run-split" to generate a CI matrix split or scan with --workspaces.`,
    );
  }
  return lines.join('\n');
}

function normalizeSingleLine(value) {
  return String(value ?? '').replace(/\s+/gu, ' ').trim();
}

function isMalwareFinding(finding) {
  const rule = String(finding?.rule ?? '').toLowerCase();
  return finding?.is_malware === true
    || rule.includes('malware')
    || rule.includes('malicious')
    || [finding?.id, ...(Array.isArray(finding?.aliases) ? finding.aliases : [])].some(id => /^MAL-/iu.test(String(id ?? '')));
}

function isSecondarySignalFinding(finding) {
  if (isMalwareFinding(finding)) return false;
  if (finding?.secondary_signal === true || finding?.is_secondary === true || finding?.non_blocking === true) {
    return true;
  }
  if (finding?.signal) return true;
  const rule = String(finding?.rule ?? '').trim();
  if (/^(?:timeline:|secondary:|policy\.expired_ignore|policy\.malware_ignore_refused|agent\.|agent-config|dockerfile\.|low_popularity|unmaintained_package|recent_release)/iu.test(rule)) {
    return true;
  }
  const reason = String(finding?.reason ?? '').toLowerCase();
  return reason.includes('(secondary ') || reason.includes('secondary signal');
}

function isMalwareIgnoreEntry(entry) {
  if (!entry || Object.getPrototypeOf(entry) !== Object.prototype) return false;
  if (entry.is_malware === true || String(entry.kind ?? '').toLowerCase() === 'malware') return true;
  const rule = String(entry.rule ?? '').toLowerCase();
  if (rule.includes('malware') || rule.includes('malicious')) return true;
  const id = String(entry.advisory ?? entry.id ?? '').trim();
  return /^MAL-/iu.test(id);
}

function classifyHttpErrorCode(status) {
  if (status === 401 || status === 403) return ERROR_CODES.AUTH;
  if (status === 429) return ERROR_CODES.RATE;
  return ERROR_CODES.NET;
}

function formatApiNetworkError(context, err, apiUrl = DEFAULT_API_URL) {
  const detail = err instanceof Error ? err.message : String(err);
  return `[${ERROR_CODES.NET}] ${context} network error: cannot reach ${apiUrl} (${detail}). Check network/proxy connectivity, verify --api-url, or run "omg-scan --api-status".`;
}

function formatApiHttpError(context, status, detail = '', retryAfter = '') {
  const cleanDetail = normalizeSingleLine(detail);
  const detailSuffix = cleanDetail ? ` (${cleanDetail})` : '';
  const code = classifyHttpErrorCode(status);
  if (status === 401 || status === 403) {
    return `[${code}] ${context} returned HTTP ${status}${detailSuffix}: authentication failed. Set OMG_API_KEY or pass --api-key with a valid key (or omit it for the public 60 req/min tier).`;
  }
  if (status === 429) {
    const retryNote = retryAfter ? ` Retry after ${retryAfter}s or` : ' Wait briefly and retry, or';
    return `[${code}] ${context} returned HTTP 429${detailSuffix}: rate limit exceeded.${retryNote} set OMG_API_KEY for higher limits.`;
  }
  return `[${code}] ${context} returned HTTP ${status}${detailSuffix}. Retry shortly or run "omg-scan --api-status".`;
}

function extractRateLimitInfo(headers) {
  if (!headers?.get) return null;
  const rawLimit = headers.get('x-ratelimit-limit');
  const rawRemaining = headers.get('x-ratelimit-remaining');
  const rawReset = headers.get('x-ratelimit-reset');
  if (rawLimit === null && rawRemaining === null && rawReset === null) return null;
  const limitNum = rawLimit !== null ? Number(rawLimit) : Number.NaN;
  const remainingNum = rawRemaining !== null ? Number(rawRemaining) : Number.NaN;
  return {
    limit: Number.isFinite(limitNum) ? limitNum : null,
    remaining: Number.isFinite(remainingNum) ? remainingNum : null,
    reset: rawReset !== null ? String(rawReset).trim() : null,
  };
}

function normalizeEcosystemName(raw) {
  const eco = String(raw ?? '').trim().toLowerCase();
  if (eco === 'pip') return 'pypi';
  if (eco === 'crates.io') return 'cargo';
  if (eco === 'golang') return 'go';
  if (eco === 'gem') return 'rubygems';
  return eco;
}

function isValidIsoDate(raw) {
  if (raw !== String(raw)) return false;
  const trimmed = raw.trim();
  if (!/^\d{4}-\d{2}-\d{2}$/u.test(trimmed)) return false;
  const ms = Date.parse(`${trimmed}T00:00:00Z`);
  if (!Number.isFinite(ms)) return false;
  return new Date(ms).toISOString().slice(0, 10) === trimmed;
}

function utcTodayIsoDate(overrideIso = undefined) {
  if (overrideIso && isValidIsoDate(overrideIso)) return overrideIso.trim();
  return new Date().toISOString().slice(0, 10);
}

export function parseIgnorePackageSpec(raw) {
  if (raw !== String(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const sepIdx = trimmed.indexOf(':');
  if (sepIdx <= 0 || sepIdx === trimmed.length - 1) return null;
  const ecosystem = normalizeEcosystemName(trimmed.slice(0, sepIdx));
  const rest = trimmed.slice(sepIdx + 1).trim();
  if (!ecosystem || !rest) return null;
  const atIdx = rest.lastIndexOf('@');
  if (atIdx > 0) {
    const name = rest.slice(0, atIdx).trim();
    const version = rest.slice(atIdx + 1).trim();
    if (!name || !version) return null;
    return { ecosystem, name, version };
  }
  return { ecosystem, name: rest, version: null };
}

export function loadPolicyConfig(dir = '.', configPath = '') {
  const explicit = Boolean(configPath && String(configPath).trim());
  const absRoot = resolve(dir || '.');
  const targetPath = explicit ? resolve(String(configPath).trim()) : join(absRoot, '.omg-security.json');
  const displayPath = explicit ? String(configPath).trim() : '.omg-security.json';

  if (!existsSync(targetPath)) {
    if (explicit) {
      return { ok: false, found: false, path: targetPath, relPath: displayPath, error: `Policy config file not found: ${displayPath}`, config: null };
    }
    return { ok: true, found: false, path: null, relPath: null, error: null, config: null };
  }

  const read = readTextCappedWithReason(targetPath, MAX_POLICY_CONFIG_BYTES);
  if (!read.ok) {
    const detail = read.reason === 'size_limit_exceeded'
      ? `exceeds ${MAX_POLICY_CONFIG_BYTES}-byte limit`
      : read.reason;
    return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Unable to read policy config ${displayPath} (${detail})`, config: null };
  }

  let parsed;
  try {
    parsed = JSON.parse(read.content);
  } catch {
    return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Invalid JSON in policy config ${displayPath}`, config: null };
  }
  if (!parsed || Object.getPrototypeOf(parsed) !== Object.prototype) {
    return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Policy config ${displayPath} must be a JSON object`, config: null };
  }

  let preset = null;
  if (Object.hasOwn(parsed, 'preset') && parsed.preset !== undefined && parsed.preset !== null) {
    if (parsed.preset !== String(parsed.preset) || !VALID_PRESETS.has(parsed.preset)) {
      return {
        ok: false,
        found: true,
        path: targetPath,
        relPath: displayPath,
        error: `Invalid preset in ${displayPath}: expected one of strict_malware, balanced, enterprise, monitor_only`,
        config: null,
      };
    }
    preset = parsed.preset;
  }

  const ignore = [];
  if (Object.hasOwn(parsed, 'ignore') && parsed.ignore !== undefined) {
    if (!Array.isArray(parsed.ignore)) {
      return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Invalid "ignore" field in ${displayPath}: expected an array`, config: null };
    }
    for (let idx = 0; idx < parsed.ignore.length; idx += 1) {
      const entry = parsed.ignore[idx];
      if (!entry || Object.getPrototypeOf(entry) !== Object.prototype) {
        return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Invalid ignore[${idx}] in ${displayPath}: expected an object`, config: null };
      }
      const spec = parseIgnorePackageSpec(entry.package);
      if (!spec) {
        return {
          ok: false,
          found: true,
          path: targetPath,
          relPath: displayPath,
          error: `Invalid ignore[${idx}].package in ${displayPath}: expected "ecosystem:pkg" or "ecosystem:pkg@version"`,
          config: null,
        };
      }
      if (entry.reason !== String(entry.reason) || !entry.reason.trim()) {
        return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Missing or invalid ignore[${idx}].reason in ${displayPath}`, config: null };
      }
      if (!isValidIsoDate(entry.expires)) {
        return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Missing or invalid ignore[${idx}].expires in ${displayPath}: expected YYYY-MM-DD`, config: null };
      }
      if (Object.hasOwn(entry, 'allow_malware_override') && entry.allow_malware_override !== true && entry.allow_malware_override !== false) {
        return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Invalid ignore[${idx}].allow_malware_override in ${displayPath}: expected boolean`, config: null };
      }
      if (Object.hasOwn(entry, 'owner') && entry.owner !== undefined && entry.owner !== null && entry.owner !== String(entry.owner)) {
        return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Invalid ignore[${idx}].owner in ${displayPath}: expected string`, config: null };
      }
      if (Object.hasOwn(entry, 'ticket') && entry.ticket !== undefined && entry.ticket !== null && entry.ticket !== String(entry.ticket)) {
        return { ok: false, found: true, path: targetPath, relPath: displayPath, error: `Invalid ignore[${idx}].ticket in ${displayPath}: expected string`, config: null };
      }
      const owner = entry.owner === String(entry.owner) && entry.owner.trim() ? entry.owner.trim() : null;
      const ticket = entry.ticket === String(entry.ticket) && entry.ticket.trim() ? entry.ticket.trim() : null;
      const normalizedEntry = {
        package: entry.package.trim(),
        spec,
        reason: entry.reason.trim(),
        expires: entry.expires.trim(),
        allow_malware_override: entry.allow_malware_override === true,
      };
      if (owner) normalizedEntry.owner = owner;
      if (ticket) normalizedEntry.ticket = ticket;
      ignore.push(normalizedEntry);
    }
  }

  return {
    ok: true,
    found: true,
    path: targetPath,
    relPath: displayPath,
    error: null,
    config: { preset, ignore },
  };
}

function findingMatchesIgnoreSpec(finding, spec) {
  if (!finding?.package_name) return false;
  const findingEco = normalizeEcosystemName(finding.ecosystem ?? '');
  if (!findingEco || findingEco !== spec.ecosystem) return false;
  if (String(finding.package_name).trim().toLowerCase() !== spec.name.toLowerCase()) return false;
  if (spec.version === null) return true;
  const findingVer = String(finding.version ?? finding.queried_version ?? '').trim();
  return findingVer === spec.version;
}

export function applyPolicyIgnores(violations, warnings, ignoreEntries, todayOverride = undefined) {
  const today = utcTodayIsoDate(todayOverride);
  const keptViolations = [];
  const keptWarnings = [];
  const activeIgnores = [];
  const expiredIgnores = [];
  const refusedIgnores = [];
  const matchedExpiredSet = new Set();

  const processList = (items, isBlocking) => {
    for (const item of items) {
      const matching = ignoreEntries.filter(entry => findingMatchesIgnoreSpec(item, entry.spec));
      if (matching.length === 0) {
        if (isBlocking) keptViolations.push(item);
        else keptWarnings.push(item);
        continue;
      }

      const activeMatches = matching
        .filter(entry => entry.expires > today)
        .toSorted((a, b) => Number(b.spec.version !== null) - Number(a.spec.version !== null));
      const expiredMatches = matching.filter(entry => entry.expires <= today);

      for (const exp of expiredMatches) {
        matchedExpiredSet.add(exp);
        const expiredRecord = {
          package: exp.package,
          reason: exp.reason,
          expires: exp.expires,
          rule: item.rule ?? 'policy',
        };
        if (exp.owner) expiredRecord.owner = exp.owner;
        if (exp.ticket) expiredRecord.ticket = exp.ticket;
        expiredIgnores.push(expiredRecord);
        keptWarnings.push({
          ecosystem: item.ecosystem,
          package_name: item.package_name,
          version: item.version ?? item.queried_version,
          rule: 'policy.expired_ignore',
          reason: `Expired policy ignore for ${exp.package} (expired ${exp.expires}, reason: "${exp.reason}") is not honored; finding remains active.`,
        });
      }

      if (activeMatches.length === 0) {
        // Fail-closed: expired ignores are never honored.
        if (isBlocking) keptViolations.push(item);
        else keptWarnings.push(item);
        continue;
      }

      const malware = isMalwareFinding(item);
      const chosen = malware
        ? activeMatches.find(entry => entry.allow_malware_override === true)
        : activeMatches[0];

      if (malware && !chosen) {
        // Fail-closed: confirmed malware cannot be ignored without explicit allow_malware_override: true.
        const firstActive = activeMatches[0];
        const refusedRecord = {
          package: firstActive.package,
          reason: firstActive.reason,
          expires: firstActive.expires,
          rule: item.rule ?? 'policy',
        };
        if (firstActive.owner) refusedRecord.owner = firstActive.owner;
        if (firstActive.ticket) refusedRecord.ticket = firstActive.ticket;
        refusedIgnores.push(refusedRecord);
        keptWarnings.push({
          ecosystem: item.ecosystem,
          package_name: item.package_name,
          version: item.version ?? item.queried_version,
          rule: 'policy.malware_ignore_refused',
          reason: `[${ERROR_CODES.MALWARE}] Refused to ignore confirmed malware ${firstActive.package}: set allow_malware_override: true explicitly to override.`,
        });
        if (isBlocking) keptViolations.push(item);
        else keptWarnings.push(item);
        continue;
      }

      const activeRecord = {
        package: chosen.package,
        reason: chosen.reason,
        expires: chosen.expires,
        allow_malware_override: chosen.allow_malware_override,
        specificity: chosen.spec.version !== null ? 'exact_version' : 'package_wide',
        suppressed_rule: item.rule ?? 'policy',
        suppressed_level: isBlocking ? 'block' : 'warn',
      };
      if (chosen.owner) activeRecord.owner = chosen.owner;
      if (chosen.ticket) activeRecord.ticket = chosen.ticket;
      activeIgnores.push(activeRecord);
    }
  };

  processList(violations ?? [], true);
  processList(warnings ?? [], false);

  for (const entry of ignoreEntries) {
    if (entry.expires <= today && !matchedExpiredSet.has(entry)) {
      expiredIgnores.push({
        package: entry.package,
        reason: entry.reason,
        expires: entry.expires,
        rule: null,
      });
      keptWarnings.push({
        ecosystem: entry.spec.ecosystem,
        package_name: entry.spec.name,
        version: entry.spec.version ?? undefined,
        rule: 'policy.expired_ignore',
        reason: `Expired policy ignore for ${entry.package} (expired ${entry.expires}, reason: "${entry.reason}") should be removed or renewed.`,
      });
    }
  }

  return {
    violations: keptViolations,
    warnings: keptWarnings,
    activeIgnores,
    expiredIgnores,
    refusedIgnores,
  };
}

function ignoreAppliesTo(status, allowMalwareOverride) {
  if (status === 'active') {
    return allowMalwareOverride ? 'pr_gate_with_explicit_malware_override' : 'pr_gate_only';
  }
  return 'none';
}

export function inspectPolicyConfig(dir = '.', configPath = '', todayOverride = undefined, findings = []) {
  const today = utcTodayIsoDate(todayOverride);
  const explicit = Boolean(configPath && String(configPath).trim());
  const absRoot = resolve(dir || '.');
  const targetPath = explicit ? resolve(String(configPath).trim()) : join(absRoot, '.omg-security.json');
  const displayPath = explicit ? String(configPath).trim() : '.omg-security.json';

  if (!existsSync(targetPath)) {
    if (explicit) {
      return {
        ok: false,
        valid: false,
        found: false,
        exitCode: 2,
        error_code: ERROR_CODES.CONFIG,
        today,
        path: targetPath,
        relPath: displayPath,
        preset: null,
        error: `[${ERROR_CODES.CONFIG}] Policy config file not found: ${displayPath}`,
        entries: [],
        counts: { total: 0, active: 0, expired: 0, malformed: 0, refused: 0 },
      };
    }
    return {
      ok: true,
      valid: true,
      found: false,
      exitCode: 0,
      error_code: null,
      today,
      path: null,
      relPath: null,
      preset: null,
      error: null,
      entries: [],
      counts: { total: 0, active: 0, expired: 0, malformed: 0, refused: 0 },
    };
  }

  const read = readTextCappedWithReason(targetPath, MAX_POLICY_CONFIG_BYTES);
  if (!read.ok) {
    const detail = read.reason === 'size_limit_exceeded'
      ? `exceeds ${MAX_POLICY_CONFIG_BYTES}-byte limit`
      : read.reason;
    const code = read.reason === 'size_limit_exceeded' ? ERROR_CODES.LIMIT : ERROR_CODES.CONFIG;
    return {
      ok: false,
      valid: false,
      found: true,
      exitCode: 2,
      error_code: code,
      today,
      path: targetPath,
      relPath: displayPath,
      preset: null,
      error: `[${code}] Unable to read policy config ${displayPath} (${detail})`,
      entries: [],
      counts: { total: 0, active: 0, expired: 0, malformed: 0, refused: 0 },
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(read.content);
  } catch {
    return {
      ok: false,
      valid: false,
      found: true,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      today,
      path: targetPath,
      relPath: displayPath,
      preset: null,
      error: `[${ERROR_CODES.CONFIG}] Invalid JSON in policy config ${displayPath}`,
      entries: [],
      counts: { total: 0, active: 0, expired: 0, malformed: 0, refused: 0 },
    };
  }
  if (!parsed || Object.getPrototypeOf(parsed) !== Object.prototype) {
    return {
      ok: false,
      valid: false,
      found: true,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      today,
      path: targetPath,
      relPath: displayPath,
      preset: null,
      error: `[${ERROR_CODES.CONFIG}] Policy config ${displayPath} must be a JSON object`,
      entries: [],
      counts: { total: 0, active: 0, expired: 0, malformed: 0, refused: 0 },
    };
  }

  const configErrors = [];
  let preset = null;
  if (Object.hasOwn(parsed, 'preset') && parsed.preset !== undefined && parsed.preset !== null) {
    if (parsed.preset !== String(parsed.preset) || !VALID_PRESETS.has(parsed.preset)) {
      configErrors.push(`Invalid preset "${String(parsed.preset)}": expected strict_malware, balanced, enterprise, or monitor_only`);
    } else {
      preset = parsed.preset;
    }
  }

  const entries = [];
  const counts = { total: 0, active: 0, expired: 0, malformed: 0, refused: 0 };

  if (Object.hasOwn(parsed, 'ignore') && parsed.ignore !== undefined) {
    if (!Array.isArray(parsed.ignore)) {
      configErrors.push('Invalid "ignore" field: expected an array');
    } else {
      for (let idx = 0; idx < parsed.ignore.length; idx += 1) {
        counts.total += 1;
        const raw = parsed.ignore[idx];
        if (!raw || Object.getPrototypeOf(raw) !== Object.prototype) {
          counts.malformed += 1;
          entries.push({
            index: idx,
            status: 'malformed',
            package: null,
            reason: null,
            expires: null,
            owner: null,
            ticket: null,
            allow_malware_override: false,
            applies_to: 'none',
            explanation: `ignore[${idx}] must be a JSON object (fail-closed).`,
          });
          continue;
        }
        const pkgStr = raw.package === String(raw.package) ? raw.package.trim() : null;
        const spec = parseIgnorePackageSpec(raw.package);
        const reasonStr = raw.reason === String(raw.reason) ? raw.reason.trim() : null;
        const expiresStr = raw.expires === String(raw.expires) ? raw.expires.trim() : null;
        const hasValidOverride = !Object.hasOwn(raw, 'allow_malware_override')
          || raw.allow_malware_override === true
          || raw.allow_malware_override === false;
        const allowMalwareOverride = raw.allow_malware_override === true;
        const hasValidOwner = !Object.hasOwn(raw, 'owner')
          || raw.owner === undefined
          || raw.owner === null
          || raw.owner === String(raw.owner);
        const hasValidTicket = !Object.hasOwn(raw, 'ticket')
          || raw.ticket === undefined
          || raw.ticket === null
          || raw.ticket === String(raw.ticket);
        const ownerStr = raw.owner === String(raw.owner) && raw.owner.trim() ? raw.owner.trim() : null;
        const ticketStr = raw.ticket === String(raw.ticket) && raw.ticket.trim() ? raw.ticket.trim() : null;

        const fieldErrors = [];
        if (!spec) fieldErrors.push('invalid package (expected "ecosystem:pkg" or "ecosystem:pkg@version")');
        if (!reasonStr) fieldErrors.push('missing or empty reason');
        if (!isValidIsoDate(raw.expires)) fieldErrors.push(`malformed expires date "${String(raw.expires ?? '')}" (expected valid YYYY-MM-DD)`);
        if (!hasValidOverride) fieldErrors.push('allow_malware_override must be boolean');
        if (!hasValidOwner) fieldErrors.push('owner must be string');
        if (!hasValidTicket) fieldErrors.push('ticket must be string');

        if (fieldErrors.length > 0) {
          counts.malformed += 1;
          entries.push({
            index: idx,
            status: 'malformed',
            package: pkgStr,
            reason: reasonStr,
            expires: expiresStr,
            owner: ownerStr,
            ticket: ticketStr,
            allow_malware_override: allowMalwareOverride,
            applies_to: 'none',
            explanation: `Rejected fail-closed: ${fieldErrors.join('; ')}.`,
          });
          continue;
        }

        if (expiresStr <= today) {
          counts.expired += 1;
          entries.push({
            index: idx,
            status: 'expired',
            package: pkgStr,
            reason: reasonStr,
            expires: expiresStr,
            owner: ownerStr,
            ticket: ticketStr,
            allow_malware_override: allowMalwareOverride,
            applies_to: 'none',
            explanation: `Expired on ${expiresStr} (today is ${today}); not honored (fail-closed). Remove or renew.`,
          });
          continue;
        }

        const matchedMalware = Array.isArray(findings)
          && findings.some(f => isMalwareFinding(f) && findingMatchesIgnoreSpec(f, spec));
        if ((isMalwareIgnoreEntry(raw) || matchedMalware) && !allowMalwareOverride) {
          counts.refused += 1;
          entries.push({
            index: idx,
            status: 'refused',
            package: pkgStr,
            reason: reasonStr,
            expires: expiresStr,
            owner: ownerStr,
            ticket: ticketStr,
            allow_malware_override: false,
            applies_to: 'none',
            explanation: 'Refused fail-closed: confirmed malware ignores require explicit "allow_malware_override": true.',
          });
          continue;
        }

        counts.active += 1;
        entries.push({
          index: idx,
          status: 'active',
          package: pkgStr,
          reason: reasonStr,
          expires: expiresStr,
          owner: ownerStr,
          ticket: ticketStr,
          allow_malware_override: allowMalwareOverride,
          applies_to: ignoreAppliesTo('active', allowMalwareOverride),
          explanation: allowMalwareOverride
            ? `Active until ${expiresStr} with explicit malware override (audited).`
            : `Active until ${expiresStr} (non-malware only; confirmed malware is refused fail-closed).`,
        });
      }
    }
  }

  const hasIssues = configErrors.length > 0 || counts.malformed > 0 || counts.expired > 0 || counts.refused > 0;
  let errorCode = null;
  if (hasIssues) {
    errorCode = counts.refused > 0 && configErrors.length === 0 && counts.malformed === 0 && counts.expired === 0
      ? ERROR_CODES.MALWARE
      : ERROR_CODES.CONFIG;
  }
  return {
    ok: configErrors.length === 0 && counts.malformed === 0,
    valid: !hasIssues,
    found: true,
    exitCode: hasIssues ? 1 : 0,
    error_code: errorCode,
    today,
    path: targetPath,
    relPath: displayPath,
    preset,
    error: configErrors.length > 0 ? `[${ERROR_CODES.CONFIG}] ${configErrors.join('; ')}` : null,
    entries,
    counts,
  };
}

export function formatPolicyConfigReport(report, mode = 'list') {
  const title = mode === 'validate' ? 'OMG Policy Config Validation' : 'OMG Policy Ignores';
  if (!report.found && report.ok) {
    return `${title}: no .omg-security.json found (0 ignores configured).`;
  }
  if (!report.found && !report.ok) {
    return `${title}: INVALID\n  ERROR: ${report.error}`;
  }
  const statusLabel = report.valid ? 'VALID' : 'INVALID';
  const c = report.counts;
  const lines = [
    `${title}: ${statusLabel} (${report.relPath}, preset=${report.preset ?? 'default'}, today=${report.today})`,
    `  Summary: total=${c.total}, active=${c.active}, expired=${c.expired}, malformed=${c.malformed}, refused=${c.refused}`,
  ];
  if (report.error) {
    lines.push(`  ERROR: ${report.error}`);
  }
  if (report.entries.length === 0 && !report.error) {
    lines.push('  No ignore entries configured.');
  }
  for (const entry of report.entries) {
    const tag = `[${entry.status}]`;
    const pkg = entry.package ?? `ignore[${entry.index}]`;
    const exp = entry.expires ? ` (expires ${entry.expires})` : '';
    const override = entry.allow_malware_override ? ' [malware override]' : '';
    lines.push(`  ${tag.padEnd(11)} ${pkg}${exp}${override}`);
    if (entry.reason) {
      lines.push(`              Reason: ${entry.reason}`);
    }
    lines.push(`              Status: ${entry.explanation}`);
  }
  return lines.join('\n');
}

function parseExplainTarget(raw) {
  if (raw !== String(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const colonIdx = trimmed.indexOf(':');
  const slashIdx = trimmed.indexOf('/');
  if (colonIdx > 0 && (slashIdx === -1 || colonIdx < slashIdx)) {
    const spec = parseIgnorePackageSpec(trimmed);
    if (!spec) return null;
    return { ...spec, raw: trimmed };
  }
  const atIdx = trimmed.lastIndexOf('@');
  if (atIdx > 0) {
    const name = trimmed.slice(0, atIdx).trim();
    const version = trimmed.slice(atIdx + 1).trim();
    if (!name || !version) return null;
    return { ecosystem: null, name, version, raw: trimmed };
  }
  return { ecosystem: null, name: trimmed, version: null, raw: trimmed };
}

function entryMatchesExplainTarget(entry, target) {
  const spec = parseIgnorePackageSpec(entry.package);
  if (spec) {
    if (target.ecosystem !== null && spec.ecosystem !== target.ecosystem) return null;
    if (spec.name.toLowerCase() !== target.name.toLowerCase()) return null;
    if (target.version !== null && spec.version !== null && spec.version !== target.version) return null;
    return {
      specificity: spec.version !== null ? 'exact_version' : 'package_wide',
      spec,
    };
  }
  if (entry.package && entry.package === String(entry.package)) {
    const loweredPkg = entry.package.trim().toLowerCase();
    const loweredName = target.name.toLowerCase();
    const loweredRaw = target.raw.toLowerCase();
    if (loweredPkg === loweredRaw || loweredPkg === loweredName || loweredPkg.endsWith(`:${loweredName}`)) {
      return { specificity: 'malformed', spec: null };
    }
  }
  return null;
}

const EXPLAIN_STATUS_RANK = {
  active: 0,
  refused_malware_override: 1,
  expired: 2,
  malformed: 3,
};

const FIREWALL_FAIL_CLOSED_NOTE = 'Install-time package firewall remains fail-closed on confirmed malware regardless of .omg-security.json ignores.';

function buildExactPolicyEntry(entry) {
  if (!entry) return null;
  const out = {
    index: entry.index,
    package: entry.package,
    reason: entry.reason,
    expires: entry.expires,
    allow_malware_override: entry.allow_malware_override,
  };
  if (entry.owner) out.owner = entry.owner;
  if (entry.ticket) out.ticket = entry.ticket;
  return out;
}

export function explainPolicyIgnore(targetPackage, dir = '.', configPath = '', todayOverride = undefined, findings = []) {
  const today = utcTodayIsoDate(todayOverride);
  const parsedTarget = parseExplainTarget(targetPackage);
  if (!parsedTarget) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      today,
      target: String(targetPackage ?? ''),
      status: 'malformed',
      config_path: null,
      preset: null,
      expires: null,
      owner: null,
      ticket: null,
      applies_to: 'none',
      firewall_note: FIREWALL_FAIL_CLOSED_NOTE,
      policy_entry: null,
      winning_entry: null,
      matching_entries: [],
      precedence_notes: [],
      explanation: `[${ERROR_CODES.CONFIG}] Invalid --explain-ignore target "${String(targetPackage ?? '')}": expected "npm:pkg@ver", "npm:pkg", or "pkg".`,
      error: `[${ERROR_CODES.CONFIG}] Invalid --explain-ignore target "${String(targetPackage ?? '')}".`,
    };
  }

  const report = inspectPolicyConfig(dir, configPath, today, findings);
  if (!report.ok && report.entries.length === 0) {
    const errText = report.error?.includes('OMG-SCAN-') ? report.error : `[${ERROR_CODES.CONFIG}] ${report.error}`;
    return {
      ok: false,
      exitCode: 2,
      error_code: report.error_code ?? ERROR_CODES.CONFIG,
      today,
      target: parsedTarget.raw,
      status: 'malformed',
      config_path: report.relPath,
      preset: report.preset,
      expires: null,
      owner: null,
      ticket: null,
      applies_to: 'none',
      firewall_note: FIREWALL_FAIL_CLOSED_NOTE,
      policy_entry: null,
      winning_entry: null,
      matching_entries: [],
      precedence_notes: [],
      explanation: errText,
      error: errText,
    };
  }

  if (!report.found) {
    return {
      ok: true,
      exitCode: 0,
      error_code: null,
      today,
      target: parsedTarget.raw,
      status: 'not_ignored',
      config_path: null,
      preset: null,
      expires: null,
      owner: null,
      ticket: null,
      applies_to: 'none',
      firewall_note: FIREWALL_FAIL_CLOSED_NOTE,
      policy_entry: null,
      winning_entry: null,
      matching_entries: [],
      precedence_notes: [],
      explanation: `No .omg-security.json config found; ${parsedTarget.raw} is not ignored.`,
      error: null,
    };
  }

  const matched = [];
  for (const entry of report.entries) {
    const matchInfo = entryMatchesExplainTarget(entry, parsedTarget);
    if (!matchInfo) continue;
    const effectiveStatus = entry.status === 'refused' ? 'refused_malware_override' : entry.status;
    matched.push({
      index: entry.index,
      package: entry.package,
      status: effectiveStatus,
      specificity: matchInfo.specificity,
      reason: entry.reason,
      expires: entry.expires,
      owner: entry.owner ?? null,
      ticket: entry.ticket ?? null,
      allow_malware_override: entry.allow_malware_override,
      applies_to: ignoreAppliesTo(effectiveStatus, entry.allow_malware_override),
      explanation: entry.explanation,
    });
  }

  if (matched.length === 0) {
    return {
      ok: true,
      exitCode: 0,
      error_code: null,
      today,
      target: parsedTarget.raw,
      status: 'not_ignored',
      config_path: report.relPath,
      preset: report.preset,
      expires: null,
      owner: null,
      ticket: null,
      applies_to: 'none',
      firewall_note: FIREWALL_FAIL_CLOSED_NOTE,
      policy_entry: null,
      winning_entry: null,
      matching_entries: [],
      precedence_notes: [],
      explanation: `No ignore entry in ${report.relPath} matches ${parsedTarget.raw}.`,
      error: null,
    };
  }

  const ordered = matched.toSorted((a, b) => {
    const rankDiff = (EXPLAIN_STATUS_RANK[a.status] ?? 9) - (EXPLAIN_STATUS_RANK[b.status] ?? 9);
    if (rankDiff !== 0) return rankDiff;
    const specA = a.specificity === 'exact_version' ? 0 : 1;
    const specB = b.specificity === 'exact_version' ? 0 : 1;
    if (specA !== specB) return specA - specB;
    return a.index - b.index;
  });

  const winner = ordered[0];
  const appliesTo = ignoreAppliesTo(winner.status, winner.allow_malware_override);
  const precedenceNotes = [];
  if (ordered.length > 1) {
    precedenceNotes.push(
      `Matched ${ordered.length} overlapping entries in ${report.relPath}; precedence prefers active > refused_malware_override > expired > malformed, then exact_version > package_wide, then first declared.`,
    );
    const activeEntries = ordered.filter(e => e.status === 'active');
    if (activeEntries.length > 1 && activeEntries[0].specificity === 'exact_version' && activeEntries.some(e => e.specificity === 'package_wide')) {
      precedenceNotes.push(
        `Version-pinned entry ${activeEntries[0].package} (ignore[${activeEntries[0].index}]) takes precedence over package-wide entry.`,
      );
    }
    const expiredCount = ordered.filter(e => e.status === 'expired').length;
    if (winner.status === 'active' && expiredCount > 0) {
      precedenceNotes.push(
        `${expiredCount} overlapping expired entry(s) remain ignored fail-closed and will still emit expiry warnings until removed.`,
      );
    }
  }

  let exitCode = 0;
  let errorCode = null;
  let summaryText = winner.explanation;
  if (winner.status === 'active') {
    exitCode = 0;
    summaryText = `${parsedTarget.raw} is actively ignored by ${winner.package} (ignore[${winner.index}], ${winner.specificity}) until ${winner.expires}.`;
  } else if (winner.status === 'refused_malware_override') {
    exitCode = 1;
    errorCode = ERROR_CODES.MALWARE;
    summaryText = `[${ERROR_CODES.MALWARE}] ${parsedTarget.raw} matched ${winner.package} (ignore[${winner.index}]), but confirmed malware ignores are refused without explicit "allow_malware_override": true.`;
  } else if (winner.status === 'expired') {
    exitCode = 1;
    errorCode = ERROR_CODES.CONFIG;
    summaryText = `[${ERROR_CODES.CONFIG}] ${parsedTarget.raw} matched ${winner.package} (ignore[${winner.index}]), which expired on ${winner.expires} (today ${today}) and is not honored (fail-closed).`;
  } else {
    exitCode = 2;
    errorCode = ERROR_CODES.CONFIG;
    summaryText = `[${ERROR_CODES.CONFIG}] ${parsedTarget.raw} matched malformed entry ignore[${winner.index}]: ${winner.explanation}`;
  }

  return {
    ok: winner.status !== 'malformed',
    exitCode,
    error_code: errorCode,
    today,
    target: parsedTarget.raw,
    status: winner.status,
    config_path: report.relPath,
    preset: report.preset,
    expires: winner.expires ?? null,
    owner: winner.owner ?? null,
    ticket: winner.ticket ?? null,
    applies_to: appliesTo,
    firewall_note: FIREWALL_FAIL_CLOSED_NOTE,
    policy_entry: buildExactPolicyEntry(winner),
    winning_entry: winner,
    matching_entries: ordered,
    precedence_notes: precedenceNotes,
    explanation: summaryText,
    error: exitCode === 2 ? summaryText : null,
  };
}

export function formatExplainIgnore(explanation) {
  const lines = [
    `OMG Ignore Explanation: ${explanation.target} -> ${explanation.status}`,
  ];
  if (explanation.config_path) {
    lines.push(`  Config:     ${explanation.config_path} (preset=${explanation.preset ?? 'default'}, today=${explanation.today})`);
  }
  lines.push(`  Result:     ${explanation.explanation}`);
  lines.push(`  Applies to: ${explanation.applies_to ?? 'none'} (${explanation.firewall_note ?? FIREWALL_FAIL_CLOSED_NOTE})`);
  if (explanation.winning_entry) {
    const w = explanation.winning_entry;
    const override = w.allow_malware_override ? ' [malware override]' : '';
    lines.push(`  Winner:     ignore[${w.index}] ${w.package ?? '(malformed)'} (${w.specificity}${override})`);
    if (w.reason) lines.push(`  Reason:     ${w.reason}`);
    if (w.expires) lines.push(`  Expires:    ${w.expires}`);
    if (w.owner) lines.push(`  Owner:      ${w.owner}`);
    if (w.ticket) lines.push(`  Ticket:     ${w.ticket}`);
    if (explanation.policy_entry) {
      lines.push(`  Entry:      ${JSON.stringify(explanation.policy_entry)}`);
    }
  }
  if (explanation.precedence_notes.length > 0) {
    lines.push('  Precedence:');
    for (const note of explanation.precedence_notes) {
      lines.push(`    - ${note}`);
    }
  }
  if (explanation.matching_entries.length > 1) {
    lines.push(`  Matching entries (${explanation.matching_entries.length}, highest precedence first):`);
    for (const entry of explanation.matching_entries) {
      const exp = entry.expires ? ` expires=${entry.expires}` : '';
      lines.push(`    - [${entry.status}] ignore[${entry.index}] ${entry.package ?? '(malformed)'} (${entry.specificity}${exp})`);
    }
  }
  return lines.join('\n');
}

export function exportIgnoreAudit(dir = '.', configPath = '', todayOverride = undefined, timestampOverride = undefined) {
  const report = inspectPolicyConfig(dir, configPath, todayOverride);
  const generatedAt = timestampOverride || new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
  const active = [];
  const expired = [];
  const refused = [];
  const malformed = [];

  for (const entry of report.entries) {
    const auditItem = {
      index: entry.index,
      package: entry.package,
      status: entry.status,
      reason: entry.reason,
      expires: entry.expires,
      owner: entry.owner ?? null,
      ticket: entry.ticket ?? null,
      allow_malware_override: entry.allow_malware_override,
      applies_to: entry.applies_to ?? ignoreAppliesTo(entry.status, entry.allow_malware_override),
      explanation: entry.explanation,
    };
    if (entry.status === 'active') active.push(auditItem);
    else if (entry.status === 'expired') expired.push(auditItem);
    else if (entry.status === 'refused') refused.push(auditItem);
    else malformed.push(auditItem);
  }

  const unreadableFailure = !report.ok && report.entries.length === 0;
  return {
    schema_version: '1.0.0',
    generated_at: generatedAt,
    ok: !unreadableFailure,
    valid: report.valid,
    exitCode: unreadableFailure ? 2 : 0,
    error_code: unreadableFailure ? (report.error_code ?? ERROR_CODES.CONFIG) : null,
    policy_path: report.relPath ?? '.omg-security.json',
    policy_found: report.found,
    preset: report.preset,
    evaluated_on: report.today,
    firewall_note: FIREWALL_FAIL_CLOSED_NOTE,
    error: report.error,
    summary: { ...report.counts },
    active,
    expired,
    refused,
    malformed,
  };
}

export function formatIgnoreAuditSummary(audit) {
  const lines = [
    `OMG Ignore Audit Log (schema=${audit.schema_version}, generated_at=${audit.generated_at})`,
    `  Policy:   ${audit.policy_path} (found=${audit.policy_found}, preset=${audit.preset ?? 'default'}, evaluated_on=${audit.evaluated_on})`,
    `  Counts:   total=${audit.summary.total}, active=${audit.summary.active}, expired=${audit.summary.expired}, refused=${audit.summary.refused}, malformed=${audit.summary.malformed}`,
    `  Firewall: ${audit.firewall_note}`,
  ];
  if (audit.error) {
    lines.push(`  Error:    ${audit.error}`);
  }
  const sections = [
    ['Active ignores', audit.active],
    ['Expired ignores (not honored)', audit.expired],
    ['Refused malware ignores (fail-closed)', audit.refused],
    ['Malformed ignores (rejected fail-closed)', audit.malformed],
  ];
  for (const [label, items] of sections) {
    if (items.length === 0) continue;
    lines.push('', `${label} (${items.length}):`);
    for (const item of items) {
      const meta = [];
      if (item.expires) meta.push(`expires=${item.expires}`);
      if (item.owner) meta.push(`owner=${item.owner}`);
      if (item.ticket) meta.push(`ticket=${item.ticket}`);
      meta.push(`applies_to=${item.applies_to}`);
      lines.push(`  [${item.status}] ${item.package ?? `ignore[${item.index}]`} (${meta.join(', ')})`);
      if (item.reason) lines.push(`            Reason: ${item.reason}`);
    }
  }
  return lines.join('\n');
}

function inspectLocalRepoHeadroom(dir, fsOps = undefined) {
  if (!dir) return { package_count: null, limit_headroom: null };
  const discovered = discoverProjectInputs(dir, fsOps);
  if (discovered.rootMissing || (discovered.manifestFiles.length === 0 && discovered.totalDistinctPackages === 0)) {
    return { package_count: null, limit_headroom: null };
  }
  const pkgCount = discovered.totalDistinctPackages;
  return {
    package_count: pkgCount,
    limit_headroom: MAX_PACKAGES - pkgCount,
  };
}

export async function checkApiStatus(options = {}) {
  const apiUrl = (options.apiUrl || DEFAULT_API_URL).replace(/\/+$/u, '');
  const fetcher = options.fetcher ?? fetch;
  const headers = { Accept: 'application/json' };
  if (options.apiKey) headers['X-OMG-API-Key'] = options.apiKey;
  if (options.bearerToken) headers.Authorization = `Bearer ${options.bearerToken}`;
  const defaultLimits = { max_packages_per_request: MAX_PACKAGES };
  const localInfo = inspectLocalRepoHeadroom(options.dir, options.fsOps);

  let response;
  try {
    response = await fetcher(`${apiUrl}/api/v1/status`, { method: 'GET', headers });
  } catch (err) {
    return {
      healthy: false,
      exitCode: 2,
      error_code: ERROR_CODES.NET,
      api_url: apiUrl,
      status: 'unreachable',
      version: null,
      schema_version: null,
      bootstrap_complete: null,
      last_index_at: null,
      baseline: null,
      feeds: null,
      index_freshness: null,
      limits: defaultLimits,
      rate_limit: null,
      package_count: localInfo.package_count,
      limit_headroom: localInfo.limit_headroom,
      error: formatApiNetworkError('API status check', err, apiUrl),
    };
  }

  const rateLimit = extractRateLimitInfo(response.headers);

  if (!response.ok) {
    const retryAfter = response.headers?.get?.('retry-after') ?? '';
    return {
      healthy: false,
      exitCode: 2,
      error_code: classifyHttpErrorCode(response.status),
      api_url: apiUrl,
      http_status: response.status,
      status: 'unreachable',
      version: null,
      schema_version: null,
      bootstrap_complete: null,
      last_index_at: null,
      baseline: null,
      feeds: null,
      index_freshness: null,
      limits: defaultLimits,
      rate_limit: rateLimit,
      package_count: localInfo.package_count,
      limit_headroom: localInfo.limit_headroom,
      error: formatApiHttpError('API status check', response.status, '', retryAfter),
    };
  }

  let body;
  try {
    body = await response.json();
  } catch {
    return {
      healthy: false,
      exitCode: 2,
      error_code: ERROR_CODES.NET,
      api_url: apiUrl,
      http_status: response.status,
      status: 'unreachable',
      version: null,
      schema_version: null,
      bootstrap_complete: null,
      last_index_at: null,
      baseline: null,
      feeds: null,
      index_freshness: null,
      limits: defaultLimits,
      rate_limit: rateLimit,
      package_count: localInfo.package_count,
      limit_headroom: localInfo.limit_headroom,
      error: `[${ERROR_CODES.NET}] API status check returned invalid JSON from ${apiUrl}/api/v1/status. Verify --api-url.`,
    };
  }

  if (!body || Object.getPrototypeOf(body) !== Object.prototype) {
    return {
      healthy: false,
      exitCode: 2,
      error_code: ERROR_CODES.NET,
      api_url: apiUrl,
      http_status: response.status,
      status: 'unreachable',
      version: null,
      schema_version: null,
      bootstrap_complete: null,
      last_index_at: null,
      baseline: null,
      feeds: null,
      index_freshness: null,
      limits: defaultLimits,
      rate_limit: rateLimit,
      package_count: localInfo.package_count,
      limit_headroom: localInfo.limit_headroom,
      error: `[${ERROR_CODES.NET}] API status check returned an unexpected payload from ${apiUrl}/api/v1/status.`,
    };
  }

  const feedsList = Array.isArray(body.feeds) ? body.feeds : [];
  const feedSummary = feedsList.length > 0
    ? {
        total: feedsList.length,
        fresh: feedsList.filter(f => f?.fresh === true).length,
        complete: feedsList.filter(f => f?.complete === true).length,
        errors: feedsList.filter(f => f?.error != null).length,
      }
    : null;
  const explicitlyUnhealthy = body.ok === false || body.status === 'down' || body.status === 'unhealthy';
  const schemaVersion = body.schema_version ?? null;
  const version = body.version ?? body.api_version ?? (schemaVersion !== null ? `v${schemaVersion}` : null);
  const baselineObj = body.baseline && Object.getPrototypeOf(body.baseline) === Object.prototype ? body.baseline : null;
  const lastIndexAt = body.last_index_at ?? baselineObj?.last_index_at ?? body.index?.last_index_at ?? null;
  const indexFreshness = {
    caught_up: baselineObj?.caught_up ?? null,
    imported: baselineObj?.imported ?? null,
    archive_verified: baselineObj?.archive_verified ?? null,
    feeds_fresh: feedSummary ? feedSummary.fresh : null,
    feeds_total: feedSummary ? feedSummary.total : null,
    feeds_complete: feedSummary ? feedSummary.complete : null,
    feeds_errors: feedSummary ? feedSummary.errors : null,
  };

  return {
    healthy: !explicitlyUnhealthy,
    exitCode: explicitlyUnhealthy ? 2 : 0,
    error_code: explicitlyUnhealthy ? ERROR_CODES.NET : null,
    api_url: apiUrl,
    http_status: response.status,
    status: explicitlyUnhealthy ? String(body.status ?? 'unhealthy') : String(body.status ?? 'healthy'),
    version,
    schema_version: schemaVersion,
    bootstrap_complete: body.bootstrap_complete ?? null,
    last_index_at: lastIndexAt,
    baseline: body.baseline ?? null,
    feeds: feedSummary,
    index_freshness: indexFreshness,
    limits: defaultLimits,
    rate_limit: rateLimit,
    package_count: localInfo.package_count,
    limit_headroom: localInfo.limit_headroom,
    error: explicitlyUnhealthy ? `[${ERROR_CODES.NET}] API reported unhealthy status (${String(body.status ?? 'unhealthy')}).` : null,
  };
}

export function formatApiStatus(statusResult) {
  const badge = statusResult.healthy ? 'HEALTHY' : 'UNREACHABLE';
  const lines = [`OMG Security API Status: ${badge} (${statusResult.api_url})`];
  if (statusResult.error) {
    lines.push(`  Error:      ${statusResult.error}`);
    if (statusResult.rate_limit) {
      const rl = statusResult.rate_limit;
      const parts = [];
      if (rl.remaining !== null && rl.limit !== null) parts.push(`${rl.remaining}/${rl.limit} remaining`);
      else if (rl.remaining !== null) parts.push(`${rl.remaining} remaining`);
      else if (rl.limit !== null) parts.push(`limit=${rl.limit}`);
      if (rl.reset) parts.push(`reset=${rl.reset}`);
      if (parts.length > 0) lines.push(`  Rate limit: ${parts.join(', ')}`);
    }
    if (statusResult.package_count !== null && statusResult.package_count !== undefined) {
      const limit = statusResult.limits?.max_packages_per_request ?? MAX_PACKAGES;
      const headroom = statusResult.limit_headroom ?? (limit - statusResult.package_count);
      const headroomNote = headroom < 0
        ? `exceeded by ${Math.abs(headroom)} (run --dry-run-split)`
        : `${headroom} remaining`;
      lines.push(`  Local repo: ${statusResult.package_count}/${limit} packages (headroom: ${headroomNote})`);
    }
    return lines.join('\n');
  }
  if (statusResult.version) {
    lines.push(`  Version:    ${statusResult.version}`);
  }
  if (statusResult.last_index_at) {
    lines.push(`  Last index: ${statusResult.last_index_at}`);
  }
  if (statusResult.baseline && Object.getPrototypeOf(statusResult.baseline) === Object.prototype) {
    const b = statusResult.baseline;
    const parts = [];
    if (b.imported !== undefined) parts.push(`imported=${b.imported}`);
    if (b.caught_up !== undefined) parts.push(`caught_up=${b.caught_up}`);
    if (b.archive_verified !== undefined) parts.push(`archive_verified=${b.archive_verified}`);
    if (parts.length > 0) lines.push(`  Baseline:   ${parts.join(', ')}`);
  }
  if (statusResult.bootstrap_complete !== null && statusResult.bootstrap_complete !== undefined) {
    lines.push(`  Bootstrap:  ${statusResult.bootstrap_complete ? 'complete' : 'in_progress'}`);
  }
  if (statusResult.feeds) {
    const f = statusResult.feeds;
    lines.push(`  Feeds:      ${f.fresh}/${f.total} fresh, ${f.complete}/${f.total} complete, ${f.errors} errors`);
  }
  if (statusResult.limits?.max_packages_per_request) {
    lines.push(`  Limits:     max_packages_per_request=${statusResult.limits.max_packages_per_request}`);
  }
  if (statusResult.rate_limit) {
    const rl = statusResult.rate_limit;
    const parts = [];
    if (rl.remaining !== null && rl.limit !== null) parts.push(`${rl.remaining}/${rl.limit} remaining`);
    else if (rl.remaining !== null) parts.push(`${rl.remaining} remaining`);
    else if (rl.limit !== null) parts.push(`limit=${rl.limit}`);
    if (rl.reset) parts.push(`reset=${rl.reset}`);
    if (parts.length > 0) lines.push(`  Rate limit: ${parts.join(', ')}`);
  }
  if (statusResult.package_count !== null && statusResult.package_count !== undefined) {
    const limit = statusResult.limits?.max_packages_per_request ?? MAX_PACKAGES;
    const headroom = statusResult.limit_headroom ?? (limit - statusResult.package_count);
    const headroomNote = headroom < 0
      ? `exceeded by ${Math.abs(headroom)} (run --dry-run-split)`
      : `${headroom} remaining`;
    lines.push(`  Local repo: ${statusResult.package_count}/${limit} packages (headroom: ${headroomNote})`);
  }
  return lines.join('\n');
}

export function recommendedActionForFinding(finding) {
  const direct = normalizeSingleLine(finding?.recommended_action ?? finding?.fix_guidance?.command ?? '');
  if (direct) return direct;
  const eco = String(finding?.ecosystem ?? '').toLowerCase();
  const pkg = String(finding?.package_name ?? '').trim();
  const rule = String(finding?.rule ?? '').toLowerCase();
  const fixedFromList = Array.isArray(finding?.fixed_versions) ? finding.fixed_versions.find(v => String(v ?? '').trim()) : '';
  const fixed = String(finding?.fixed_version ?? finding?.fix_guidance?.fixed_version ?? fixedFromList ?? '').trim();
  const isMalware = finding?.is_malware === true
    || rule.includes('malware')
    || rule.includes('malicious')
    || rule.includes('typosquat')
    || [finding?.id, ...(Array.isArray(finding?.aliases) ? finding.aliases : [])].some(id => /^MAL-/iu.test(String(id ?? '')));
  if (pkg && isMalware) {
    if (eco === 'npm') return `npm uninstall ${pkg}`;
    if (eco === 'pypi' || eco === 'pip') return `pip uninstall -y ${pkg}`;
    if (eco === 'cargo' || eco === 'crates.io') return `cargo remove ${pkg}`;
    if (eco === 'go' || eco === 'golang') return `go mod edit -droprequire=${pkg} && go mod tidy`;
    if (eco === 'rubygems' || eco === 'gem') return `bundle remove ${pkg}`;
    if (eco === 'nuget') return `dotnet remove package ${pkg}`;
    return `Remove malicious package ${pkg} and rotate any exposed credentials`;
  }
  if (pkg && fixed) {
    if (eco === 'npm') return `npm install ${pkg}@${fixed}`;
    if (eco === 'pypi' || eco === 'pip') return `pip install "${pkg}>=${fixed}"`;
    if (eco === 'cargo' || eco === 'crates.io') return `cargo update -p ${pkg} --precise ${fixed}`;
    if (eco === 'go' || eco === 'golang') return `go get ${pkg}@${fixed.startsWith('v') ? fixed : 'v' + fixed}`;
    if (eco === 'rubygems' || eco === 'gem') return `bundle update ${pkg}`;
    if (eco === 'nuget') return `dotnet add package ${pkg} --version ${fixed}`;
    return `Upgrade ${pkg} to ${fixed}`;
  }
  if (pkg) {
    return `No fixed version yet for ${pkg}: remove if unused or add a timed policy waiver`;
  }
  if (finding?.path) {
    return `Review and remediate ${normalizeSingleLine(finding.path)} before merging`;
  }
  return 'Review and remediate the flagged file before merging';
}

function reachabilityLabelForFinding(finding) {
  const status = String(finding?.reachability?.status ?? finding?.reachability_status ?? '').toLowerCase();
  if (status === 'reachable') return 'reachable';
  if (status === 'no_path_found' || status === 'unreachable' || status === 'imported_unused') return 'not reachable';
  const rule = String(finding?.rule ?? '').toLowerCase();
  if (rule.includes('malware') || rule.includes('install') || rule.includes('lifecycle')) return 'install/runtime';
  return 'not analyzed';
}

export function formatWorkspaceCapGuidance(result) {
  const workspaces = Array.isArray(result?.workspaces) ? result.workspaces : [];
  const exceeded = workspaces.filter(ws => (ws.dropped_packages ?? 0) > 0);
  const approaching = workspaces.filter(ws => (ws.dropped_packages ?? 0) === 0 && (ws.packages_scanned ?? 0) >= WORKSPACE_CAP_WARN_THRESHOLD);
  if (exceeded.length === 0 && approaching.length === 0) return '';
  const preset = result?.preset ?? 'strict_malware';
  const lines = [`Workspace capacity guidance (${MAX_PACKAGES}-package cap per scan):`];
  for (const ws of exceeded) {
    lines.push(
      `  [${ERROR_CODES.LIMIT}] ${ws.path} exceeded ${MAX_PACKAGES} packages (+${ws.dropped_packages} dropped). Split sub-packages or scan independently:`,
      `    node tools/omg-scan/omg-scan.mjs ${ws.path} --workspaces --preset ${preset} --format=summary`,
    );
  }
  for (const ws of approaching) {
    lines.push(
      `  [WARN ${ERROR_CODES.LIMIT}] ${ws.path} is approaching the ${MAX_PACKAGES}-package cap (${ws.packages_scanned}/${MAX_PACKAGES} pkgs). Consider a CI matrix job:`,
      `    directory: ${ws.path}  # or: node tools/omg-scan/omg-scan.mjs ${ws.path} --preset ${preset} --format=summary`,
    );
  }
  const matrixTargets = workspaces.map(ws => ws.path);
  if (matrixTargets.length > 0) {
    lines.push(`  CI matrix split: workspace: [${matrixTargets.join(', ')}]`);
  }
  lines.push(`  Generate full matrix locally (no API calls): node tools/omg-scan/omg-scan.mjs . --dry-run-split --preset ${preset}`);
  return lines.join('\n');
}

export function formatSummary(result, options = {}) {
  const decision = result.decision === 'block'
    ? 'BLOCKED'
    : result.decision === 'warn'
      ? 'WARNINGS'
      : result.decision === 'pass'
        ? 'PASSED'
        : 'INCOMPLETE';
  const violations = result.violations ?? [];
  const warnings = result.warnings ?? [];
  const timelineAlerts = result.timeline_alerts ?? [];
  const lines = [
    `OMG Security Gate: ${decision} (preset=${result.preset ?? 'balanced'}, packages=${result.summary?.packages_scanned ?? 0}, blocking=${violations.length}, non-blocking=${warnings.length + timelineAlerts.length})`,
  ];
  if (result.error) {
    lines.push(`ERROR: ${result.error}`);
  }
  if (Array.isArray(result.workspaces) && result.workspaces.length > 0) {
    lines.push('', `Workspaces (${result.workspaces.length}):`);
    for (const ws of result.workspaces) {
      lines.push(`  ${ws.progress_line ?? `${ws.path}: ${String(ws.decision ?? 'incomplete').toUpperCase()}`}`);
    }
    const capGuidance = formatWorkspaceCapGuidance(result);
    if (capGuidance) {
      lines.push('', capGuidance);
    }
  }
  if (violations.length === 0 && !result.error) {
    lines.push('No blocking malware or critical policy violations found.');
  }
  if (violations.length > 0) {
    lines.push('', 'Blocking findings (action required):');
    for (const v of violations.slice(0, 25)) {
      const target = v.package_name
        ? `${v.ecosystem ?? 'pkg'}/${v.package_name}${v.version ? '@' + v.version : ''}`
        : (v.path ?? 'workspace');
      const reach = reachabilityLabelForFinding(v);
      const why = String(v.reason ?? v.rule ?? 'Policy violation').trim();
      const action = recommendedActionForFinding(v);
      lines.push(`  [BLOCK] ${target} (${v.rule ?? 'policy'} | reachability: ${reach})`);
      lines.push(`          Why:    ${why}`);
      lines.push(`          Action: ${action}`);
    }
  }
  if (warnings.length > 0 || timelineAlerts.length > 0) {
    lines.push('', `Non-blocking / secondary signals (${warnings.length + timelineAlerts.length}, informational only):`);
    for (const w of warnings.slice(0, 10)) {
      const target = w.package_name
        ? `${w.ecosystem ?? 'pkg'}/${w.package_name}${w.version ? '@' + w.version : ''}`
        : (w.path ?? 'workspace');
      lines.push(`  [info]  ${target} (${w.rule ?? 'warning'}): ${String(w.reason ?? '').trim()}`);
    }
    for (const a of timelineAlerts.slice(0, 5)) {
      const target = `${a.ecosystem ?? 'pkg'}/${a.package_name}${a.version ? '@' + a.version : ''}`;
      lines.push(`  [info]  ${target} (${a.signal}): ${String(a.summary ?? '').trim()}`);
    }
  }
  const activeIgnores = result.policy_config?.active_ignores ?? [];
  const expiredIgnores = result.policy_config?.expired_ignores ?? [];
  const refusedIgnores = result.policy_config?.refused_ignores ?? [];
  if (result.policy_config) {
    lines.push(
      '',
      `Policy config (${result.policy_config.path ?? '.omg-security.json'}): active_ignores=${activeIgnores.length}, expired_ignores=${expiredIgnores.length}, refused_ignores=${refusedIgnores.length}`,
    );
  }
  if (activeIgnores.length > 0) {
    lines.push('', `Active policy ignores (${activeIgnores.length}, audited):`);
    for (const ign of activeIgnores) {
      const overrideNote = ign.allow_malware_override ? ' [malware override]' : '';
      lines.push(`  [ignore] ${ign.package} (expires ${ign.expires}${overrideNote}): ${ign.reason}`);
    }
  }
  if (expiredIgnores.length > 0) {
    lines.push('', `Expired policy ignores (${expiredIgnores.length}, NOT honored):`);
    for (const exp of expiredIgnores) {
      lines.push(`  [expired] ${exp.package} (expired ${exp.expires}): ${exp.reason}`);
    }
  }
  if (refusedIgnores.length > 0) {
    lines.push('', `Refused malware ignores (${refusedIgnores.length}, fail-closed):`);
    for (const ref of refusedIgnores) {
      lines.push(`  [refused] ${ref.package} (expires ${ref.expires}): confirmed malware requires allow_malware_override: true`);
    }
  }
  if (options.remediateDryRun) {
    lines.push('', formatRemediationDryRun(result));
  }
  return lines.join('\n');
}

export function formatRemediationDryRun(result) {
  const violations = result.violations ?? [];
  if (violations.length === 0) {
    return 'Remediation dry-run: no blocking findings require changes.';
  }
  const cmds = [];
  const seen = new Set();
  for (const v of violations) {
    const cmd = recommendedActionForFinding(v);
    if (!seen.has(cmd)) {
      seen.add(cmd);
      cmds.push(cmd);
    }
  }
  return [
    'Remediation dry-run (no files modified; run manually or opt in with --remediate-open-pr to call POST /api/v1/remediation/create-pr):',
    ...cmds.map((c, idx) => `  ${idx + 1}. ${c}`),
  ].join('\n');
}

export function formatPrComment(result) {
  const decision = String(result.decision ?? 'unknown').toUpperCase();
  const badge = result.decision === 'block'
    ? 'BLOCKED'
    : result.decision === 'warn'
      ? 'WARNINGS'
      : result.decision === 'pass'
        ? 'PASSED'
        : 'INCOMPLETE';
  const lines = [
    '<!-- omg-security-scan -->',
    `## OMG Security Supply-Chain Gate: ${badge}`,
    '',
    `- **Decision:** \`${decision}\``,
    `- **Policy preset:** \`${result.preset ?? 'balanced'}\``,
    `- **Packages scanned:** ${result.summary?.packages_scanned ?? 0}`,
    `- **Blocking findings:** ${(result.violations ?? []).length}`,
    `- **Non-blocking / secondary:** ${(result.warnings ?? []).length + (result.timeline_alerts ?? []).length}`,
  ];
  const prActiveIgnores = result.policy_config?.active_ignores ?? [];
  const prExpiredIgnores = result.policy_config?.expired_ignores ?? [];
  const prRefusedIgnores = result.policy_config?.refused_ignores ?? [];
  if (result.policy_config) {
    lines.push(
      `- **Policy ignores:** ${prActiveIgnores.length} active, ${prExpiredIgnores.length} expired, ${prRefusedIgnores.length} refused`,
    );
  }
  if (result.error) {
    lines.push('', `> **Scan incomplete / error:** ${result.error}`);
  }
  if (result.top_recommended_action) {
    lines.push('', `> **Recommended next step:** \`${result.top_recommended_action}\``);
  }
  if (Array.isArray(result.workspaces) && result.workspaces.length > 0) {
    lines.push('', '### Workspaces', '', '| Workspace | Status | Packages | Blocking | Warnings |', '| --- | --- | --- | --- | --- |');
    for (const ws of result.workspaces.slice(0, 50)) {
      lines.push(`| \`${ws.path}\` | \`${String(ws.decision ?? 'incomplete').toUpperCase()}\` | ${ws.packages_scanned ?? 0} | ${ws.violations ?? 0} | ${ws.warnings ?? 0} |`);
    }
  }
  if ((result.skipped ?? []).length > 0) {
    lines.push('', '### Omitted / Skipped Inputs', '', '| Path | Category | Reason |', '| --- | --- | --- |');
    for (const s of result.skipped.slice(0, 20)) {
      lines.push(`| \`${s.path}\` | \`${s.category}\` | ${s.reason} |`);
    }
  }
  if ((result.violations ?? []).length > 0) {
    lines.push('', '### Blocking Findings', '', '| Target | Reachability | Why | Recommended Action |', '| --- | --- | --- | --- |');
    for (const v of result.violations.slice(0, 25)) {
      const target = v.package_name
        ? `\`${v.ecosystem ?? 'pkg'}/${v.package_name}${v.version ? '@' + v.version : ''}\``
        : `\`${v.path ?? 'workflow'}\``;
      const reach = reachabilityLabelForFinding(v);
      const why = String(v.reason ?? v.rule ?? '').replaceAll('|', '\\|');
      const action = `\`${recommendedActionForFinding(v).replaceAll('|', '\\|')}\``;
      lines.push(`| ${target} | ${reach} | ${why} | ${action} |`);
    }
  }
  if ((result.warnings ?? []).length > 0) {
    lines.push('', `<details><summary>Non-blocking warnings (${result.warnings.length})</summary>`, '', '| Target | Rule | Reason |', '| --- | --- | --- |');
    for (const w of result.warnings.slice(0, 25)) {
      const target = w.package_name
        ? `\`${w.ecosystem ?? 'pkg'}/${w.package_name}${w.version ? '@' + w.version : ''}\``
        : `\`${w.path ?? 'workflow'}\``;
      lines.push(`| ${target} | \`${w.rule ?? 'policy'}\` | ${String(w.reason ?? '').replaceAll('|', '\\|')} |`);
    }
    lines.push('', '</details>');
  }
  if ((result.timeline_alerts ?? []).length > 0) {
    lines.push('', `<details><summary>Secondary release timeline signals (${result.timeline_alerts.length}, non-blocking)</summary>`, '', '| Package | Signal | Details |', '| --- | --- | --- |');
    for (const alert of result.timeline_alerts.slice(0, 15)) {
      const target = `\`${alert.ecosystem ?? 'pkg'}/${alert.package_name}${alert.version ? '@' + alert.version : ''}\``;
      lines.push(`| ${target} | \`${alert.signal}\` | ${String(alert.summary ?? '').replaceAll('|', '\\|')} |`);
    }
    lines.push('', '</details>');
  }
  if (prActiveIgnores.length > 0 || prExpiredIgnores.length > 0 || prRefusedIgnores.length > 0) {
    lines.push('', '### Policy Ignores', '', '| Status | Package | Expires | Reason |', '| --- | --- | --- | --- |');
    for (const ign of prActiveIgnores) {
      const status = ign.allow_malware_override ? 'active (malware override)' : 'active';
      lines.push(`| \`${status}\` | \`${ign.package}\` | \`${ign.expires}\` | ${String(ign.reason ?? '').replaceAll('|', '\\|')} |`);
    }
    for (const exp of prExpiredIgnores) {
      lines.push(`| \`expired (NOT honored)\` | \`${exp.package}\` | \`${exp.expires}\` | ${String(exp.reason ?? '').replaceAll('|', '\\|')} |`);
    }
    for (const ref of prRefusedIgnores) {
      lines.push(`| \`refused (malware)\` | \`${ref.package}\` | \`${ref.expires}\` | Confirmed malware requires \`allow_malware_override: true\` |`);
    }
  }
  lines.push('', '_Deterministic analysis by [OMG Security](https://security.getomg.dev). Secondary signals never block builds on their own._');
  return lines.join('\n');
}

export function toPackagePurl(ecosystem, name, version) {
  const eco = String(ecosystem || 'generic').trim().toLowerCase();
  const cleanName = String(name || '').trim();
  const suffix = version ? `@${encodeURIComponent(String(version).trim())}` : '';
  if (eco === 'npm') {
    if (cleanName.startsWith('@') && cleanName.includes('/')) {
      const [scope, pkg] = cleanName.split('/', 2);
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}${suffix}`;
    }
    return `pkg:npm/${encodeURIComponent(cleanName)}${suffix}`;
  }
  if (eco === 'pypi') return `pkg:pypi/${encodeURIComponent(cleanName.toLowerCase())}${suffix}`;
  if (eco === 'cargo' || eco === 'crates.io') return `pkg:cargo/${encodeURIComponent(cleanName)}${suffix}`;
  if (eco === 'go' || eco === 'golang') return `pkg:golang/${cleanName.split('/').map(encodeURIComponent).join('/')}${suffix}`;
  if (eco === 'rubygems' || eco === 'gem') return `pkg:gem/${encodeURIComponent(cleanName)}${suffix}`;
  if (eco === 'nuget') return `pkg:nuget/${encodeURIComponent(cleanName)}${suffix}`;
  if (eco === 'maven') {
    if (cleanName.includes(':')) {
      const idx = cleanName.indexOf(':');
      return `pkg:maven/${encodeURIComponent(cleanName.slice(0, idx))}/${encodeURIComponent(cleanName.slice(idx + 1))}${suffix}`;
    }
    return `pkg:maven/${encodeURIComponent(cleanName)}${suffix}`;
  }
  return `pkg:generic/${encodeURIComponent(eco)}/${encodeURIComponent(cleanName)}${suffix}`;
}

function buildCycloneDxDocument(result, specVersion) {
  const packages = result.packages ?? [];
  const findings = [
    ...(result.violations ?? []).map(finding => ({ finding, blocking: true })),
    ...(result.warnings ?? []).map(finding => ({ finding, blocking: false })),
  ];
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
  const digest = createHash('sha256').update(JSON.stringify([specVersion, packages, findings.map(f => f.finding)])).digest('hex');

  const components = [];
  const seen = new Set();
  for (const pkg of packages) {
    const purl = toPackagePurl(pkg.ecosystem, pkg.name, pkg.version);
    if (seen.has(purl)) continue;
    seen.add(purl);
    const compObj = {
      type: 'library',
      'bom-ref': purl,
      name: pkg.name,
      purl,
    };
    if (pkg.version) compObj.version = pkg.version;
    components.push(compObj);
  }
  const vulnerabilities = [];
  for (const { finding, blocking } of findings) {
    if (!finding.package_name) continue;
    const ver = finding.queried_version ?? finding.version ?? undefined;
    const purl = toPackagePurl(finding.ecosystem ?? 'npm', finding.package_name, ver);
    const severity = isMalwareFinding(finding) ? 'critical' : blocking ? 'high' : 'medium';
    vulnerabilities.push({
      id: String(finding.id ?? finding.rule ?? 'OMG-FINDING'),
      source: { name: 'OMG Security', url: 'https://security.getomg.dev' },
      ratings: [{ severity, method: 'other' }],
      description: String(finding.reason ?? 'Supply-chain finding'),
      recommendation: recommendedActionForFinding(finding),
      affects: [{ ref: purl }],
    });
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion,
    serialNumber: `urn:uuid:${digest.slice(0, 8)}-${digest.slice(8, 12)}-8${digest.slice(13, 16)}-a${digest.slice(17, 20)}-${digest.slice(20, 32)}`,
    version: 1,
    metadata: {
      timestamp,
      tools: { components: [{ type: 'application', name: 'omg-scan', version: '1.0.0' }] },
    },
    components,
    vulnerabilities,
  };
}

export function formatCycloneDxFromScan(result, specVersion = '1.5') {
  return buildCycloneDxDocument(result, specVersion);
}

export function formatSbomFromScan(result, format = 'cyclonedx') {
  const packages = result.packages ?? [];
  const findings = [...(result.violations ?? []), ...(result.warnings ?? [])];
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
  const digest = createHash('sha256').update(JSON.stringify([packages, findings])).digest('hex');

  if (format === 'spdx-2.3' || format === 'spdx23') {
    const spdxPackages = [];
    const relationships = [];
    const seen = new Set();
    for (const pkg of packages) {
      const purl = toPackagePurl(pkg.ecosystem, pkg.name, pkg.version);
      if (seen.has(purl)) continue;
      seen.add(purl);
      const spdxId = `SPDXRef-Package-${spdxPackages.length + 1}`;
      const pkgObj = {
        SPDXID: spdxId,
        name: pkg.name,
        downloadLocation: 'NOASSERTION',
        filesAnalyzed: false,
        copyrightText: 'NOASSERTION',
        externalRefs: [
          { referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: purl },
        ],
      };
      if (pkg.version) pkgObj.versionInfo = pkg.version;
      spdxPackages.push(pkgObj);
      relationships.push({
        spdxElementId: 'SPDXRef-DOCUMENT',
        relationshipType: 'DESCRIBES',
        relatedSpdxElement: spdxId,
      });
    }
    return {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: 'OMG Security Scan SPDX 2.3',
      documentNamespace: `https://security.getomg.dev/spdx-2.3/${digest}`,
      creationInfo: { created: timestamp, creators: ['Tool: omg-scan-1.0.0'] },
      packages: spdxPackages,
      relationships,
    };
  }

  if (format === 'cyclonedx-1.5' || format === 'cyclonedx15') {
    return buildCycloneDxDocument(result, '1.5');
  }
  return buildCycloneDxDocument(result, '1.6');
}

export function formatOpenVexFromPolicy(result) {
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
  const allFindings = [...(result.violations ?? []), ...(result.warnings ?? [])];
  const statements = [];
  for (const item of allFindings) {
    if (!item.package_name) continue;
    const ver = item.queried_version ?? item.version ?? undefined;
    const purl = toPackagePurl(item.ecosystem ?? 'npm', item.package_name, ver);
    const isMalware = item.is_malware === true || /malware/iu.test(String(item.rule ?? '')) ||
      [item.id, ...(Array.isArray(item.aliases) ? item.aliases : [])].some(id => /^MAL-/iu.test(String(id)));
    if (!isMalware && ver && Array.isArray(item.fixed_versions) && item.fixed_versions.includes(ver)) {
      statements.push({
        vulnerability: { name: String(item.id ?? item.rule ?? 'OMG-FINDING'), description: String(item.reason ?? '') },
        products: [{ '@id': purl, identifiers: { purl } }],
        status: 'fixed',
        status_notes: 'The audited version exactly matches a published fixed version.',
        timestamp,
      });
      continue;
    }
    const isUnreachable = !isMalware && (item.reachability_status === 'no_path_found' || item.reachability === 'unreachable');
    const statement = isUnreachable
      ? {
          vulnerability: { name: String(item.id ?? item.rule ?? 'OMG-FINDING'), description: String(item.reason ?? '') },
          products: [{ '@id': purl, identifiers: { purl } }],
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
          impact_statement: 'Deterministic reachability analysis found no execution path to the vulnerable code.',
          timestamp,
        }
      : {
          vulnerability: { name: String(item.id ?? item.rule ?? 'OMG-FINDING'), description: String(item.reason ?? '') },
          products: [{ '@id': purl, identifiers: { purl } }],
          status: 'affected',
          action_statement: String(item.recommended_action ?? item.fix_guidance?.command ?? 'Review and remediate finding.'),
          timestamp,
        };
    statements.push(statement);
  }
  const digest = createHash('sha256').update(JSON.stringify(statements)).digest('hex');
  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': `https://security.getomg.dev/vex/${digest}`,
    author: 'OMG Security CLI (omg-scan)',
    role: 'aggregator',
    timestamp,
    version: 1,
    statements,
  };
}

const SARIF_RULE_CATALOG = {
  confirmed_malware: {
    short: 'Confirmed malicious package detected in dependency graph.',
    full: 'A package version matches confirmed supply-chain malware intelligence and must be removed immediately.',
  },
  'signal:known_malware': {
    short: 'Confirmed malicious package detected in dependency graph.',
    full: 'A package version matches confirmed supply-chain malware intelligence and must be removed immediately.',
  },
  fail_on_malware: {
    short: 'Confirmed malicious package blocked by policy.',
    full: 'Policy blocks confirmed malicious packages across direct and transitive dependencies.',
  },
  critical_cve: {
    short: 'Critical vulnerability policy violation.',
    full: 'A dependency version is affected by a critical vulnerability that violates the configured policy.',
  },
  critical_reachable_cve: {
    short: 'Reachable critical vulnerability policy violation.',
    full: 'A dependency version has a reachable critical vulnerability that violates the configured policy.',
  },
  'lockfile.package_name_url_mismatch': {
    short: 'Lockfile integrity tampering detected.',
    full: 'A lockfile entry resolves to a tarball URL whose package name does not match the declared dependency.',
  },
  'policy.expired_ignore': {
    short: 'Expired policy ignore entry is not honored.',
    full: 'A timed ignore entry in .omg-security.json has reached or passed its expiry date and is ignored fail-closed.',
  },
  'policy.malware_ignore_refused': {
    short: 'Malware ignore refused without explicit override.',
    full: 'Confirmed malware findings cannot be suppressed unless allow_malware_override: true is explicitly set.',
  },
  unmaintained_package: {
    short: 'Informational package maintenance secondary signal (non-blocking).',
    full: 'Package maintenance health signal reported for awareness only; never blocks builds on its own.',
  },
  low_popularity: {
    short: 'Informational package popularity secondary signal (non-blocking).',
    full: 'Low-popularity package signal reported for awareness only; never blocks builds on its own.',
  },
};

function describeSarifRule(ruleId, fallbackWhy, defaultLevel) {
  const known = SARIF_RULE_CATALOG[ruleId];
  if (known) {
    return {
      id: ruleId,
      name: ruleId,
      shortDescription: { text: known.short },
      fullDescription: { text: known.full },
      helpUri: 'https://security.getomg.dev/docs/ci-cd/',
      defaultConfiguration: { level: defaultLevel },
    };
  }
  if (ruleId.startsWith('timeline:')) {
    return {
      id: ruleId,
      name: ruleId,
      shortDescription: { text: 'Informational release-timeline secondary signal (non-blocking).' },
      fullDescription: { text: 'Release-timeline signal reported for awareness only; never blocks builds or emits SARIF error level.' },
      helpUri: 'https://security.getomg.dev/docs/ci-cd/',
      defaultConfiguration: { level: 'note' },
    };
  }
  if (ruleId.startsWith('agent.') || ruleId === 'agent-config') {
    return {
      id: ruleId,
      name: ruleId,
      shortDescription: { text: 'Informational AI agent configuration secondary signal (non-blocking).' },
      fullDescription: { text: 'AI agent configuration signal reported for awareness only; never emits SARIF error level.' },
      helpUri: 'https://security.getomg.dev/docs/ci-cd/',
      defaultConfiguration: { level: 'warning' },
    };
  }
  return {
    id: ruleId,
    name: ruleId,
    shortDescription: { text: fallbackWhy.slice(0, 200) },
    fullDescription: { text: fallbackWhy },
    helpUri: 'https://security.getomg.dev/docs/ci-cd/',
    defaultConfiguration: { level: defaultLevel },
  };
}

export function formatSarifFromPolicy(result) {
  const rulesMap = new Map();
  const sarifResults = [];
  const entries = [
    ...(result.violations ?? []).map(finding => {
      const secondary = isSecondarySignalFinding(finding);
      const level = secondary ? (finding?.signal ? 'note' : 'warning') : 'error';
      return { finding, level, isNote: level === 'note' };
    }),
    ...(result.warnings ?? []).map(finding => ({
      finding,
      level: finding?.signal ? 'note' : 'warning',
      isNote: Boolean(finding?.signal),
    })),
    ...(result.timeline_alerts ?? []).map(finding => ({ finding, level: 'note', isNote: true })),
  ];
  for (const { finding, level, isNote } of entries) {
    const ruleId = String(finding.rule ?? (finding.signal ? `timeline:${finding.signal}` : 'omg-supply-chain'));
    const why = normalizeSingleLine(finding.reason ?? finding.summary ?? finding.title ?? 'Supply-chain policy finding');
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, describeSarifRule(ruleId, why, level));
    }
    const ver = finding.version ?? finding.queried_version;
    const target = finding.package_name
      ? `${finding.ecosystem ?? 'pkg'}/${finding.package_name}${ver ? '@' + ver : ''}`
      : (finding.path ?? 'repository');
    const action = isNote
      ? 'Informational secondary signal only; no action required.'
      : recommendedActionForFinding(finding);
    const reachability = reachabilityLabelForFinding(finding);
    const messageText = isNote
      ? `${target}: ${why}. ${action}`
      : `${target}: ${why}. Action: ${action}`;
    sarifResults.push({
      ruleId,
      level,
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.path ?? 'package.json' },
            region: { startLine: Math.max(1, Number(finding.line ?? 1)) },
          },
        },
      ],
      properties: {
        reachability,
        blocking: level === 'error',
        secondary_signal: isSecondarySignalFinding(finding) || level !== 'error',
        recommended_action: action,
      },
    });
  }
  const policyIgnores = result.policy_config
    ? {
        config_path: result.policy_config.path ?? '.omg-security.json',
        active_count: (result.policy_config.active_ignores ?? []).length,
        expired_count: (result.policy_config.expired_ignores ?? []).length,
        refused_count: (result.policy_config.refused_ignores ?? []).length,
        active: result.policy_config.active_ignores ?? [],
        expired: result.policy_config.expired_ignores ?? [],
        refused: result.policy_config.refused_ignores ?? [],
      }
    : null;
  const runProperties = {
    preset: result.preset ?? 'balanced',
    decision: result.decision ?? 'incomplete',
  };
  if (policyIgnores) {
    runProperties.policy_ignores = policyIgnores;
  }
  const run = {
    tool: {
      driver: {
        name: 'OMG Security',
        informationUri: 'https://security.getomg.dev',
        semanticVersion: '1.0.0',
        rules: [...rulesMap.values()],
      },
    },
    invocations: [
      {
        executionSuccessful: result.decision !== 'incomplete',
        properties: runProperties,
      },
    ],
    properties: runProperties,
    results: sarifResults,
  };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [run],
  };
}

function batchPackagesForReviewBudget(packages) {
  const batches = [];
  let current = [];
  let eligibleKeys = new Set();
  for (const pkg of packages) {
    const eco = String(pkg.ecosystem ?? '').trim().toLowerCase();
    const isReviewEligible = Boolean(pkg.version) && (eco === 'npm' || eco === 'pypi' || eco === 'pip');
    const key = isReviewEligible ? `${eco === 'pip' ? 'pypi' : eco}\0${String(pkg.name ?? '').toLowerCase()}\0${pkg.version}` : null;
    const wouldAddEligible = key !== null && !eligibleKeys.has(key);
    if (
      current.length > 0
      && (current.length >= MAX_PACKAGES || (wouldAddEligible && eligibleKeys.size >= MAX_REVIEW_BATCH))
    ) {
      batches.push(current);
      current = [];
      eligibleKeys = new Set();
    }
    current.push(pkg);
    if (key !== null) eligibleKeys.add(key);
  }
  if (current.length > 0) batches.push(current);
  return batches;
}

const DECISION_SEVERITY = { pass: 0, warn: 1, block: 2 };

function stripYamlInlineComment(raw) {
  let quote = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote && raw[i - 1] !== '\\') quote = '';
      continue;
    }
    if (ch === '\'' || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/u.test(raw[i - 1]))) {
      return raw.slice(0, i).trim();
    }
  }
  return raw.trim();
}

function unquoteYamlScalar(raw) {
  const trimmed = stripYamlInlineComment(raw);
  if (trimmed.length >= 2 && ((trimmed.startsWith('\'') && trimmed.endsWith('\'')) || (trimmed.startsWith('"') && trimmed.endsWith('"')))) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function parsePnpmWorkspaceYaml(content) {
  const lines = String(content ?? '').split(/\r?\n/u);
  let foundPackagesKey = false;
  let inPackages = false;
  let packagesIndent = -1;
  const patterns = [];

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = rawLine.search(/\S/u);

    if (!inPackages) {
      const keyMatch = /^(\s*)packages\s*:(.*)$/u.exec(rawLine);
      if (!keyMatch) continue;
      foundPackagesKey = true;
      packagesIndent = keyMatch[1].length;
      const rest = stripYamlInlineComment(keyMatch[2] ?? '');
      if (rest) {
        if (rest.startsWith('[') && rest.endsWith(']')) {
          const inner = rest.slice(1, -1).trim();
          if (inner) {
            for (const part of inner.split(',')) {
              const cleaned = unquoteYamlScalar(part);
              if (cleaned) patterns.push(cleaned);
            }
          }
          break;
        }
        return { ok: false, reason: 'invalid_workspace_config', patterns: [] };
      }
      inPackages = true;
      continue;
    }

    if (indent <= packagesIndent && !trimmed.startsWith('-')) {
      break;
    }
    const itemMatch = /^\s*-\s+(.+)$/u.exec(rawLine);
    if (!itemMatch) {
      return { ok: false, reason: 'invalid_workspace_config', patterns: [] };
    }
    const value = unquoteYamlScalar(itemMatch[1]);
    if (value) patterns.push(value);
  }

  if (!foundPackagesKey) {
    return { ok: false, reason: 'invalid_workspace_config', patterns: [] };
  }
  return { ok: true, patterns };
}

function normalizeWorkspacePattern(raw) {
  let value = String(raw ?? '').trim();
  if (!value) return null;
  let negated = false;
  if (value.startsWith('!')) {
    negated = true;
    value = value.slice(1).trim();
  }
  value = value.replaceAll('\\', '/').replace(/^\.\//u, '').replace(/\/+$/u, '');
  if (!value) return null;
  if (value.startsWith('/') || /^[A-Za-z]:/u.test(value) || value.includes('\0')) {
    return { unsafe: true, raw };
  }
  const segments = value.split('/').filter(Boolean);
  if (segments.length === 0 || segments.some(seg => seg === '..' || seg === '.')) {
    return { unsafe: true, raw };
  }
  return { unsafe: false, negated, raw, normalized: segments.join('/'), segments };
}

function globSegmentToRegex(segment) {
  const escaped = segment.replace(/[.+?^${}()|[\]\\]/gu, '\\$&').replaceAll('*', '[^/]*');
  return new RegExp(`^${escaped}$`, 'u');
}

function matchesWorkspaceSegments(pathParts, patternSegments, pi = 0, si = 0) {
  if (si === patternSegments.length) return pi === pathParts.length;
  const seg = patternSegments[si];
  if (seg === '**') {
    if (matchesWorkspaceSegments(pathParts, patternSegments, pi, si + 1)) return true;
    if (pi < pathParts.length) {
      return matchesWorkspaceSegments(pathParts, patternSegments, pi + 1, si);
    }
    return false;
  }
  if (pi >= pathParts.length) return false;
  if (!globSegmentToRegex(seg).test(pathParts[pi])) return false;
  return matchesWorkspaceSegments(pathParts, patternSegments, pi + 1, si + 1);
}

export function discoverWorkspaces(rootDir, fsOps = undefined) {
  const absRoot = resolve(rootDir);
  const skipped = [];

  const readDir = target => {
    if (fsOps?.readdirSync) {
      const override = fsOps.readdirSync(target, { withFileTypes: true });
      if (override !== undefined) return override;
    }
    return readdirSync(target, { withFileTypes: true });
  };

  try {
    const rootStats = statSync(absRoot);
    if (!rootStats.isDirectory()) {
      skipped.push({ path: String(rootDir), category: 'root', reason: 'root_not_directory' });
      return { ok: false, reason: 'root_not_directory', source: null, patterns: [], workspaces: [], skipped };
    }
  } catch {
    skipped.push({ path: String(rootDir), category: 'root', reason: 'root_not_found' });
    return { ok: false, reason: 'root_not_found', source: null, patterns: [], workspaces: [], skipped };
  }

  let source = null;
  let rawPatterns = [];

  const pnpmPath = join(absRoot, 'pnpm-workspace.yaml');
  if (existsSync(pnpmPath)) {
    source = 'pnpm-workspace.yaml';
    const read = readTextCappedWithReason(pnpmPath, MAX_WORKSPACE_CONFIG_BYTES);
    if (!read.ok) {
      skipped.push({ path: 'pnpm-workspace.yaml', category: 'workspace', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
      return { ok: false, reason: read.reason, source, patterns: [], workspaces: [], skipped };
    }
    const parsed = parsePnpmWorkspaceYaml(read.content);
    if (!parsed.ok) {
      skipped.push({ path: 'pnpm-workspace.yaml', category: 'workspace', reason: parsed.reason });
      return { ok: false, reason: parsed.reason, source, patterns: [], workspaces: [], skipped };
    }
    rawPatterns = parsed.patterns;
  } else {
    const pkgPath = join(absRoot, 'package.json');
    if (existsSync(pkgPath)) {
      const read = readTextCappedWithReason(pkgPath, MAX_WORKSPACE_CONFIG_BYTES);
      if (!read.ok) {
        skipped.push({ path: 'package.json', category: 'workspace', reason: read.reason, bytes: read.bytes, limit_bytes: read.limit_bytes });
        return { ok: false, reason: read.reason, source: 'package.json', patterns: [], workspaces: [], skipped };
      }
      let parsed;
      try {
        parsed = JSON.parse(read.content);
      } catch {
        skipped.push({ path: 'package.json', category: 'workspace', reason: 'invalid_workspace_config' });
        return { ok: false, reason: 'invalid_workspace_config', source: 'package.json', patterns: [], workspaces: [], skipped };
      }
      if (!parsed || Object.getPrototypeOf(parsed) !== Object.prototype) {
        skipped.push({ path: 'package.json', category: 'workspace', reason: 'invalid_workspace_config' });
        return { ok: false, reason: 'invalid_workspace_config', source: 'package.json', patterns: [], workspaces: [], skipped };
      }
      if (Object.hasOwn(parsed, 'workspaces')) {
        source = 'package.json';
        const wsField = parsed.workspaces;
        const candidate = Array.isArray(wsField)
          ? wsField
          : (wsField && Object.getPrototypeOf(wsField) === Object.prototype && Array.isArray(wsField.packages))
            ? wsField.packages
            : null;
        if (!candidate || candidate.some(item => item !== String(item))) {
          skipped.push({ path: 'package.json', category: 'workspace', reason: 'invalid_workspace_config' });
          return { ok: false, reason: 'invalid_workspace_config', source, patterns: [], workspaces: [], skipped };
        }
        rawPatterns = candidate.map(s => s.trim()).filter(Boolean);
      }
    }
  }

  if (!source || rawPatterns.length === 0) {
    return {
      ok: false,
      reason: 'no_workspaces_configured',
      source,
      patterns: [],
      workspaces: [],
      skipped,
    };
  }

  const positivePatterns = [];
  const negativePatterns = [];
  for (const raw of rawPatterns) {
    const norm = normalizeWorkspacePattern(raw);
    if (!norm) continue;
    if (norm.unsafe) {
      skipped.push({ path: String(raw), category: 'workspace', reason: 'unsafe_workspace_pattern' });
      continue;
    }
    if (norm.negated) negativePatterns.push(norm);
    else positivePatterns.push(norm);
  }

  const matchedRelSet = new Set();
  const expand = (curDir, segments, segIndex, depth) => {
    if (segIndex === segments.length) {
      const stat = lstatSync(curDir, { throwIfNoEntry: false });
      if (!stat) return;
      const rel = relative(absRoot, curDir).replaceAll('\\', '/');
      if (stat.isSymbolicLink()) {
        skipped.push({ path: rel || '.', category: 'workspace', reason: 'unsafe_workspace_symlink' });
        return;
      }
      if (!stat.isDirectory() || !rel || rel.startsWith('..')) return;
      matchedRelSet.add(rel);
      return;
    }
    if (depth > MAX_SCAN_DEPTH) return;
    const seg = segments[segIndex];
    if (seg === '**') {
      expand(curDir, segments, segIndex + 1, depth);
      if (depth >= MAX_SCAN_DEPTH) return;
      let entries;
      try {
        entries = readDir(curDir);
      } catch {
        const relDir = relative(absRoot, curDir).replaceAll('\\', '/') || '.';
        skipped.push({ path: relDir, category: 'directory', reason: 'unreadable' });
        return;
      }
      for (const entry of entries.toSorted((a, b) => a.name.localeCompare(b.name))) {
        if (SKIP_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
        const nextDir = join(curDir, entry.name);
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          expand(nextDir, segments, segIndex, depth + 1);
        }
      }
      return;
    }
    if (!seg.includes('*')) {
      if (SKIP_DIRS.has(seg)) return;
      const nextDir = join(curDir, seg);
      const stat = lstatSync(nextDir, { throwIfNoEntry: false });
      if (!stat) return;
      if (stat.isSymbolicLink()) {
        skipped.push({ path: relative(absRoot, nextDir).replaceAll('\\', '/'), category: 'workspace', reason: 'unsafe_workspace_symlink' });
        return;
      }
      if (stat.isDirectory()) {
        expand(nextDir, segments, segIndex + 1, depth + 1);
      }
      return;
    }
    const regex = globSegmentToRegex(seg);
    let entries;
    try {
      entries = readDir(curDir);
    } catch {
      const relDir = relative(absRoot, curDir).replaceAll('\\', '/') || '.';
      skipped.push({ path: relDir, category: 'directory', reason: 'unreadable' });
      return;
    }
    for (const entry of entries.toSorted((a, b) => a.name.localeCompare(b.name))) {
      if (SKIP_DIRS.has(entry.name)) continue;
      if (entry.name.startsWith('.') && !seg.startsWith('.')) continue;
      if (!regex.test(entry.name)) continue;
      const nextDir = join(curDir, entry.name);
      if (entry.isSymbolicLink()) {
        skipped.push({ path: relative(absRoot, nextDir).replaceAll('\\', '/'), category: 'workspace', reason: 'unsafe_workspace_symlink' });
        continue;
      }
      if (entry.isDirectory()) {
        expand(nextDir, segments, segIndex + 1, depth + 1);
      }
    }
  };

  for (const pat of positivePatterns) {
    expand(absRoot, pat.segments, 0, 0);
  }

  let workspacePaths = [...matchedRelSet]
    .filter(rel => {
      const parts = rel.split('/');
      return !negativePatterns.some(neg => matchesWorkspaceSegments(parts, neg.segments));
    })
    .toSorted((a, b) => a.localeCompare(b));

  if (workspacePaths.length > MAX_WORKSPACES) {
    skipped.push({
      path: '.',
      category: 'workspace',
      reason: 'workspace_limit_exceeded',
      limit: MAX_WORKSPACES,
      total: workspacePaths.length,
    });
    workspacePaths = workspacePaths.slice(0, MAX_WORKSPACES);
  }

  const workspaces = workspacePaths.map(rel => ({
    path: rel,
    absPath: join(absRoot, rel),
  }));

  if (workspaces.length === 0) {
    return {
      ok: false,
      reason: 'no_workspaces_found',
      source,
      patterns: rawPatterns,
      workspaces: [],
      skipped,
    };
  }

  return {
    ok: true,
    reason: null,
    source,
    patterns: rawPatterns,
    workspaces,
    skipped,
  };
}

function buildDryRunSplitTarget(relPath, inputs, preset) {
  const packageCount = inputs.totalDistinctPackages ?? (inputs.packages?.length ?? 0);
  const dropped = inputs.droppedPackages ?? 0;
  const headroom = MAX_PACKAGES - packageCount;
  const status = dropped > 0
    ? 'exceeded'
    : packageCount >= WORKSPACE_CAP_WARN_THRESHOLD
      ? 'approaching'
      : 'ok';
  const command = dropped > 0
    ? `node tools/omg-scan/omg-scan.mjs ${relPath} --workspaces --preset ${preset} --format=summary`
    : `node tools/omg-scan/omg-scan.mjs ${relPath} --preset ${preset} --format=summary`;
  return {
    path: relPath,
    package_count: packageCount,
    packages_within_cap: inputs.packages?.length ?? 0,
    limit: MAX_PACKAGES,
    limit_headroom: headroom,
    dropped_packages: dropped,
    status,
    manifests: (inputs.manifestFiles ?? []).length,
    command,
  };
}

function renderGitHubMatrixYaml(paths, preset) {
  const matrixItems = paths.map(p => `          - ${p}`).join('\n');
  return [
    'jobs:',
    '  supply-chain-gate:',
    '    runs-on: ubuntu-latest',
    '    strategy:',
    '      fail-fast: false',
    '      matrix:',
    '        workspace:',
    matrixItems,
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: omg-cli/omg-cve/.github/actions/omg-security-gate@v1',
    '        with:',
    '          directory: ${{ matrix.workspace }}',
    `          preset: ${preset}`,
    "          post-pr-comment: 'false'",
  ].join('\n');
}

export function dryRunSplit(options = {}) {
  const rootDir = options.workspaceRoot || options.dir || '.';
  const preset = VALID_PRESETS.has(options.preset) ? options.preset : 'strict_malware';
  const discovered = discoverWorkspaces(rootDir, options.fsOps);

  if (!discovered.ok && discovered.reason !== 'no_workspaces_configured') {
    const reasonMap = {
      root_not_found: `Target directory not found: ${rootDir}`,
      root_not_directory: `Target path is not a directory: ${rootDir}`,
      no_workspaces_found: `Workspace patterns in ${discovered.source ?? 'config'} matched 0 directories under ${rootDir}`,
      invalid_workspace_config: `Invalid workspace configuration in ${discovered.source ?? 'workspace config'}`,
    };
    const msg = `[${ERROR_CODES.CONFIG}] ${reasonMap[discovered.reason] ?? `Dry-run split failed (${discovered.reason})`}`;
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      root: rootDir,
      mode: 'error',
      workspace_source: discovered.source,
      preset,
      limit: MAX_PACKAGES,
      warn_threshold: WORKSPACE_CAP_WARN_THRESHOLD,
      error: msg,
      summary: {
        targets_total: 0,
        total_packages: 0,
        ok_count: 0,
        approaching_count: 0,
        exceeded_count: 0,
        min_headroom: MAX_PACKAGES,
      },
      targets: [],
      matrix: { workspace: [] },
      split_commands: [],
      github_actions_matrix_yaml: '',
    };
  }

  const mode = discovered.ok ? 'workspaces' : 'single';
  const targets = [];
  if (discovered.ok) {
    for (const ws of discovered.workspaces) {
      const inputs = discoverProjectInputs(ws.absPath, options.fsOps);
      targets.push(buildDryRunSplitTarget(ws.path, inputs, preset));
    }
  } else {
    const inputs = discoverProjectInputs(rootDir, options.fsOps);
    targets.push(buildDryRunSplitTarget('.', inputs, preset));
  }

  let totalPackages = 0;
  let okCount = 0;
  let approachingCount = 0;
  let exceededCount = 0;
  let minHeadroom = MAX_PACKAGES;
  for (const t of targets) {
    totalPackages += t.package_count;
    if (t.status === 'exceeded') exceededCount += 1;
    else if (t.status === 'approaching') approachingCount += 1;
    else okCount += 1;
    if (t.limit_headroom < minHeadroom) minHeadroom = t.limit_headroom;
  }

  const workspaceList = targets.map(t => t.path);
  const splitCommands = targets.map(t => t.command);
  const matrixYaml = renderGitHubMatrixYaml(workspaceList, preset);

  return {
    ok: true,
    exitCode: 0,
    error_code: exceededCount > 0 ? ERROR_CODES.LIMIT : null,
    root: rootDir,
    mode,
    workspace_source: discovered.ok ? discovered.source : null,
    preset,
    limit: MAX_PACKAGES,
    warn_threshold: WORKSPACE_CAP_WARN_THRESHOLD,
    error: null,
    summary: {
      targets_total: targets.length,
      total_packages: totalPackages,
      ok_count: okCount,
      approaching_count: approachingCount,
      exceeded_count: exceededCount,
      min_headroom: minHeadroom,
    },
    targets,
    matrix: { workspace: workspaceList },
    split_commands: splitCommands,
    github_actions_matrix_yaml: matrixYaml,
  };
}

export function formatDryRunSplit(plan) {
  if (!plan.ok) {
    return `OMG Dry-Run Split: ERROR\n  ${plan.error}`;
  }
  const s = plan.summary;
  const sourceNote = plan.workspace_source ? `, source=${plan.workspace_source}` : '';
  const lines = [
    `OMG Dry-Run Split Plan (mode=${plan.mode}${sourceNote}, limit=${plan.limit} pkgs/request, no API calls)`,
    `  Targets: ${s.targets_total} (ok=${s.ok_count}, approaching=${s.approaching_count}, exceeded=${s.exceeded_count}, total_packages=${s.total_packages}, min_headroom=${s.min_headroom})`,
    '',
    'Workspace package counts & headroom:',
  ];
  for (const t of plan.targets) {
    const tag = t.status === 'exceeded'
      ? `[EXCEEDED ${ERROR_CODES.LIMIT}]`
      : t.status === 'approaching'
        ? `[APPROACHING ${ERROR_CODES.LIMIT}]`
        : '[OK]';
    const dropNote = t.dropped_packages > 0 ? `, +${t.dropped_packages} over cap` : '';
    lines.push(`  ${tag.padEnd(28)} ${t.path}: ${t.package_count}/${t.limit} pkgs (headroom=${t.limit_headroom}${dropNote})`);
  }
  lines.push('', 'Exact split commands:');
  for (const cmd of plan.split_commands) {
    lines.push(`  ${cmd}`);
  }
  lines.push('', 'GitHub Actions strategy.matrix (copy into .github/workflows/omg-security.yml):', plan.github_actions_matrix_yaml);
  return lines.join('\n');
}

export function formatWorkspaceProgressLine(index, total, wsPath, wsResult) {
  const prefix = `[workspace ${index}/${total}] ${wsPath}:`;
  const pkgs = wsResult?.summary?.packages_scanned ?? 0;
  if (wsResult?.decision === 'pass') {
    if (pkgs >= WORKSPACE_CAP_WARN_THRESHOLD) {
      return `${prefix} PASS (${pkgs}/${MAX_PACKAGES} pkgs, approaching ${MAX_PACKAGES}-package cap)`;
    }
    return `${prefix} PASS (${pkgs} pkgs)`;
  }
  if (wsResult?.decision === 'warn') {
    const warnCount = (wsResult.warnings ?? []).length;
    return `${prefix} WARN (${warnCount} ${warnCount === 1 ? 'warning' : 'warnings'}, ${pkgs} pkgs)`;
  }
  if (wsResult?.decision === 'block') {
    const violations = wsResult.violations ?? [];
    const malwareCount = violations.filter(isMalwareFinding).length;
    if (malwareCount > 0 && malwareCount === violations.length) {
      return `${prefix} BLOCK (${malwareCount} malware)`;
    }
    if (malwareCount > 0) {
      return `${prefix} BLOCK (${violations.length} blocking, ${malwareCount} malware)`;
    }
    return `${prefix} BLOCK (${violations.length} blocking)`;
  }
  const dropped = wsResult?.summary?.dropped_packages ?? 0;
  if (dropped > 0) {
    return `${prefix} INCOMPLETE (exceeded ${MAX_PACKAGES}-package cap: +${dropped} dropped)`;
  }
  const detail = normalizeSingleLine(wsResult?.error ?? 'scan incomplete').slice(0, 120);
  return `${prefix} INCOMPLETE (${detail})`;
}

function prefixWorkspaceFinding(wsPath, item) {
  const out = { ...item, workspace: wsPath };
  if (out.path && !String(out.path).startsWith(`${wsPath}/`) && out.path !== wsPath) {
    out.path = out.path === '.' ? wsPath : `${wsPath}/${out.path}`;
  }
  return out;
}

export async function scanWorkspaces(options = {}) {
  const preset = VALID_PRESETS.has(options.preset) ? options.preset : 'balanced';
  const rootDir = options.workspaceRoot || options.dir || '.';
  const discovered = discoverWorkspaces(rootDir, options.fsOps);

  if (!discovered.ok) {
    const reasonMap = {
      root_not_found: `Workspace root not found: ${rootDir}`,
      root_not_directory: `Workspace root is not a directory: ${rootDir}`,
      no_workspaces_configured: `No workspaces found in pnpm-workspace.yaml or package.json under ${rootDir}`,
      no_workspaces_found: `Workspace patterns in ${discovered.source ?? 'config'} matched 0 directories under ${rootDir}`,
      invalid_workspace_config: `Invalid workspace configuration in ${discovered.source ?? 'workspace config'}`,
    };
    return {
      exitCode: 2,
      decision: 'incomplete',
      error_code: ERROR_CODES.CONFIG,
      preset,
      workspace_source: discovered.source,
      error: `[${ERROR_CODES.CONFIG}] ${reasonMap[discovered.reason] ?? `Workspace discovery failed (${discovered.reason})`}`,
      summary: {
        packages_scanned: 0,
        dropped_packages: 0,
        manifests: 0,
        workflows: 0,
        dockerfiles: 0,
        agent_configs: 0,
        lockfiles: 0,
        skipped: discovered.skipped.length,
        workspaces_total: 0,
        workspaces_passed: 0,
        workspaces_warned: 0,
        workspaces_blocked: 0,
        workspaces_incomplete: 0,
      },
      workspaces: [],
      packages: [],
      skipped: discovered.skipped,
      violations: [],
      warnings: [],
    };
  }

  const allPackages = [];
  const allViolations = [];
  const allWarnings = [];
  const allSkipped = [...discovered.skipped];
  const workspaceSummaries = [];
  const incompleteErrors = [];

  for (const s of discovered.skipped) {
    incompleteErrors.push(`workspace discovery omitted ${s.path} (${s.reason})`);
  }

  let totalPackagesScanned = 0;
  let totalDroppedPackages = 0;
  let totalManifests = 0;
  let totalWorkflows = 0;
  let totalDockerfiles = 0;
  let totalAgentConfigs = 0;
  let totalLockfiles = 0;
  let passedCount = 0;
  let warnedCount = 0;
  let blockedCount = 0;
  let incompleteCount = 0;
  let topRecommendedAction = null;

  const total = discovered.workspaces.length;
  for (let idx = 0; idx < total; idx += 1) {
    const ws = discovered.workspaces[idx];
    const wsResult = await scanProject({
      ...options,
      workspaces: false,
      workspaceRoot: '',
      dir: ws.absPath,
      inputs: undefined,
    });

    const progressLine = formatWorkspaceProgressLine(idx + 1, total, ws.path, wsResult);
    options.onWorkspaceProgress?.(progressLine, { index: idx + 1, total, workspace: ws.path, result: wsResult });

    totalPackagesScanned += wsResult.summary?.packages_scanned ?? 0;
    totalDroppedPackages += wsResult.summary?.dropped_packages ?? 0;
    totalManifests += wsResult.summary?.manifests ?? 0;
    totalWorkflows += wsResult.summary?.workflows ?? 0;
    totalDockerfiles += wsResult.summary?.dockerfiles ?? 0;
    totalAgentConfigs += wsResult.summary?.agent_configs ?? 0;
    totalLockfiles += wsResult.summary?.lockfiles ?? 0;

    if (wsResult.decision === 'block') blockedCount += 1;
    else if (wsResult.decision === 'incomplete') incompleteCount += 1;
    else if (wsResult.decision === 'warn') warnedCount += 1;
    else passedCount += 1;

    if (!topRecommendedAction && wsResult.top_recommended_action) {
      topRecommendedAction = `${ws.path}: ${wsResult.top_recommended_action}`;
    }

    for (const pkg of wsResult.packages ?? []) allPackages.push(pkg);
    for (const v of wsResult.violations ?? []) allViolations.push(prefixWorkspaceFinding(ws.path, v));
    for (const w of wsResult.warnings ?? []) allWarnings.push(prefixWorkspaceFinding(ws.path, w));
    for (const s of wsResult.skipped ?? []) allSkipped.push(prefixWorkspaceFinding(ws.path, s));
    if (wsResult.error) {
      incompleteErrors.push(`${ws.path}: ${wsResult.error}`);
    }

    const wsPackagesScanned = wsResult.summary?.packages_scanned ?? 0;
    const wsDroppedPackages = wsResult.summary?.dropped_packages ?? 0;
    workspaceSummaries.push({
      path: ws.path,
      decision: wsResult.decision,
      exitCode: wsResult.exitCode,
      error_code: wsResult.error_code ?? null,
      packages_scanned: wsPackagesScanned,
      dropped_packages: wsDroppedPackages,
      exceeded_package_cap: wsDroppedPackages > 0,
      approaching_package_cap: wsDroppedPackages === 0 && wsPackagesScanned >= WORKSPACE_CAP_WARN_THRESHOLD,
      violations: (wsResult.violations ?? []).length,
      warnings: (wsResult.warnings ?? []).length,
      skipped: (wsResult.skipped ?? []).length,
      error: wsResult.error ?? null,
      progress_line: progressLine,
    });
  }

  let finalDecision = 'pass';
  if (blockedCount > 0) {
    finalDecision = 'block';
  } else if (incompleteCount > 0 || incompleteErrors.length > 0) {
    finalDecision = 'incomplete';
  } else if (warnedCount > 0) {
    finalDecision = 'warn';
  }

  let wsErrorCode = null;
  if (allViolations.some(isMalwareFinding)) {
    wsErrorCode = ERROR_CODES.MALWARE;
  } else if (totalDroppedPackages > 0 || allSkipped.some(s => s.reason === 'workspace_limit_exceeded' || s.reason === 'package_limit_exceeded')) {
    wsErrorCode = ERROR_CODES.LIMIT;
  } else {
    wsErrorCode = workspaceSummaries.find(ws => ws.error_code)?.error_code ?? (incompleteErrors.length > 0 ? ERROR_CODES.CONFIG : null);
  }

  const exitCode = finalDecision === 'block'
    ? 1
    : finalDecision === 'incomplete'
      ? 2
      : (options.failOnWarn && finalDecision === 'warn')
        ? 1
        : 0;

  const out = {
    exitCode,
    decision: finalDecision,
    error_code: wsErrorCode,
    preset,
    workspace_source: discovered.source,
    top_recommended_action: topRecommendedAction,
    summary: {
      packages_scanned: totalPackagesScanned,
      dropped_packages: totalDroppedPackages,
      manifests: totalManifests,
      workflows: totalWorkflows,
      dockerfiles: totalDockerfiles,
      agent_configs: totalAgentConfigs,
      lockfiles: totalLockfiles,
      skipped: allSkipped.length,
      workspaces_total: total,
      workspaces_passed: passedCount,
      workspaces_warned: warnedCount,
      workspaces_blocked: blockedCount,
      workspaces_incomplete: incompleteCount,
    },
    workspaces: workspaceSummaries,
    packages: allPackages,
    skipped: allSkipped,
    violations: allViolations,
    warnings: allWarnings,
  };
  if (incompleteErrors.length > 0) {
    out.error = incompleteErrors.join('; ');
  }
  return out;
}

export async function scanProject(options) {
  if (options?.workspaces) {
    return scanWorkspaces(options);
  }
  const apiUrl = (options.apiUrl || DEFAULT_API_URL).replace(/\/+$/u, '');
  const shouldLoadConfig = Boolean(options.configPath) || !options.inputs || Boolean(options.dir);
  const loadedConfig = shouldLoadConfig
    ? loadPolicyConfig(options.dir ?? '.', options.configPath ?? '')
    : { ok: true, found: false, path: null, relPath: null, error: null, config: null };
  if (!loadedConfig.ok) {
    const fallbackPreset = VALID_PRESETS.has(options.preset) ? options.preset : 'balanced';
    return {
      exitCode: 2,
      decision: 'incomplete',
      error_code: ERROR_CODES.CONFIG,
      preset: fallbackPreset,
      error: `[${ERROR_CODES.CONFIG}] ${loadedConfig.error}`,
      summary: { packages_scanned: 0, manifests: 0, workflows: 0, dockerfiles: 0, skipped: 0 },
      packages: [],
      skipped: [],
      violations: [],
      warnings: [],
    };
  }
  const callerPreset = options.presetExplicit === false ? undefined : options.preset;
  const rawPreset = callerPreset ?? loadedConfig.config?.preset ?? options.preset ?? 'balanced';
  const preset = VALID_PRESETS.has(rawPreset) ? rawPreset : 'balanced';
  const fetcher = options.fetcher ?? fetch;
  let uploadedSbom = options.sbom ?? null;
  if (!uploadedSbom && options.sbomPath) {
    const sbomRead = readTextCappedWithReason(resolve(options.sbomPath), MAX_MANIFEST_BYTES);
    if (!sbomRead.ok) {
      const sbomCode = sbomRead.reason === 'size_limit_exceeded' ? ERROR_CODES.LIMIT : ERROR_CODES.CONFIG;
      const reasonMsg = sbomRead.reason === 'size_limit_exceeded'
        ? `[${sbomCode}] SBOM file exceeds ${MAX_MANIFEST_BYTES}-byte size limit (${sbomRead.bytes} bytes): ${options.sbomPath}`
        : `[${sbomCode}] Unable to read SBOM file: ${options.sbomPath}`;
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: sbomCode,
        preset,
        error: reasonMsg,
        summary: { packages_scanned: 0, manifests: 0, workflows: 0, dockerfiles: 0, skipped: 0 },
        packages: [],
        skipped: [],
        violations: [],
        warnings: [],
      };
    }
    try {
      uploadedSbom = JSON.parse(sbomRead.content);
    } catch {
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: ERROR_CODES.CONFIG,
        preset,
        error: `[${ERROR_CODES.CONFIG}] Invalid JSON in SBOM file: ${options.sbomPath}`,
        summary: { packages_scanned: 0, manifests: 0, workflows: 0, dockerfiles: 0, skipped: 0 },
        packages: [],
        skipped: [],
        violations: [],
        warnings: [],
      };
    }
  }
  const inputs = options.inputs ?? (uploadedSbom
    ? { rootMissing: false, packages: [], droppedPackages: 0, totalDistinctPackages: 0, manifestFiles: [options.sbomPath ?? 'sbom.json'], workflowFiles: [], dockerfiles: [], agentConfigs: [], lockfiles: [], skipped: [] }
    : discoverProjectInputs(options.dir ?? '.', options.fsOps));

  const skippedItems = inputs.skipped ?? [];
  if (inputs.rootMissing) {
    return {
      exitCode: 2,
      decision: 'incomplete',
      error_code: ERROR_CODES.CONFIG,
      preset,
      error: `[${ERROR_CODES.CONFIG}] Target directory not found or not a directory: ${options.dir ?? '.'}`,
      summary: { packages_scanned: 0, manifests: 0, workflows: 0, dockerfiles: 0, skipped: skippedItems.length },
      packages: [],
      skipped: skippedItems,
      violations: [],
      warnings: [],
    };
  }

  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  if (options.apiKey) headers['X-OMG-API-Key'] = options.apiKey;
  if (options.orgId) headers['X-OMG-Org-Id'] = options.orgId;
  if (options.bearerToken) headers.Authorization = `Bearer ${options.bearerToken}`;

  const violations = [];
  const warnings = [];
  let decision = 'pass';
  let topRecommendedAction = null;
  let scannedCount = 0;

  const policy = { preset };
  if (Number.isFinite(options.cooldownHours) && options.cooldownHours > 0) {
    policy.cooldown_hours = Math.trunc(options.cooldownHours);
  }
  let partialCoverageError = '';

  if (uploadedSbom) {
    const payload = { sbom: uploadedSbom, policy };
    if ((inputs.workflowFiles ?? []).length > 0) {
      payload.workflow_files = inputs.workflowFiles;
    }
    let response;
    try {
      response = await fetcher(`${apiUrl}/api/v1/policy/evaluate`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });
    } catch (err) {
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: ERROR_CODES.NET,
        preset,
        error: formatApiNetworkError('Policy evaluate', err, apiUrl),
        summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
        packages: inputs.packages,
        skipped: skippedItems,
        violations: [],
        warnings: [],
      };
    }
    if (!response.ok) {
      const retryAfter = response.headers?.get?.('retry-after') ?? '';
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: classifyHttpErrorCode(response.status),
        preset,
        error: formatApiHttpError('Policy evaluate API', response.status, '', retryAfter),
        summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
        packages: inputs.packages,
        skipped: skippedItems,
        violations: [],
        warnings: [],
      };
    }
    let body;
    try {
      body = await response.json();
    } catch {
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: ERROR_CODES.NET,
        preset,
        error: `[${ERROR_CODES.NET}] Policy evaluate API returned invalid JSON`,
        summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
        packages: inputs.packages,
        skipped: skippedItems,
        violations: [],
        warnings: [],
      };
    }
    if (!body || (body.decision !== 'pass' && body.decision !== 'warn' && body.decision !== 'block')) {
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: ERROR_CODES.NET,
        preset,
        error: `[${ERROR_CODES.NET}] Incomplete or unrecognized policy response from API`,
        summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
        packages: inputs.packages,
        skipped: skippedItems,
        violations: [],
        warnings: [],
      };
    }
    const checked = body.coverage?.checked ?? body.queried ?? body.queried_packages;
    if (Number.isSafeInteger(checked) && checked >= 0) {
      scannedCount = checked;
    }
    if (body.partial === true || (body.coverage && body.coverage.error != null)) {
      partialCoverageError = `Policy evaluate API reported partial coverage${body.coverage?.error ? ` (${body.coverage.error})` : ''}`;
    } else if (
      Number.isSafeInteger(body.coverage?.checked)
      && Number.isSafeInteger(body.queried)
      && body.coverage.checked < body.queried
    ) {
      partialCoverageError = `Policy evaluate API checked ${body.coverage.checked}/${body.queried} SBOM packages`;
    }
    if (Array.isArray(body.violations)) violations.push(...body.violations);
    if (Array.isArray(body.warnings)) warnings.push(...body.warnings);
    decision = body.decision;
    topRecommendedAction = body.top_recommended_action ?? null;
  } else if (inputs.packages.length > 0) {
    const batches = batchPackagesForReviewBudget(inputs.packages);
    for (let batchIdx = 0; batchIdx < batches.length; batchIdx += 1) {
      const batch = batches[batchIdx];
      const payload = { packages: batch, policy };
      if (batchIdx === 0 && (inputs.workflowFiles ?? []).length > 0) {
        payload.workflow_files = inputs.workflowFiles;
      }
      let response;
      try {
        response = await fetcher(`${apiUrl}/api/v1/policy/evaluate`, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
        });
      } catch (err) {
        return {
          exitCode: 2,
          decision: 'incomplete',
          error_code: ERROR_CODES.NET,
          preset,
          error: formatApiNetworkError(`Policy evaluate (batch ${batchIdx + 1}/${batches.length})`, err, apiUrl),
          summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
          packages: inputs.packages,
          skipped: skippedItems,
          violations,
          warnings,
        };
      }
      if (!response.ok) {
        const retryAfter = response.headers?.get?.('retry-after') ?? '';
        return {
          exitCode: 2,
          decision: 'incomplete',
          error_code: classifyHttpErrorCode(response.status),
          preset,
          error: formatApiHttpError(`Policy evaluate API (batch ${batchIdx + 1}/${batches.length})`, response.status, '', retryAfter),
          summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
          packages: inputs.packages,
          skipped: skippedItems,
          violations,
          warnings,
        };
      }
      let body;
      try {
        body = await response.json();
      } catch {
        return {
          exitCode: 2,
          decision: 'incomplete',
          error_code: ERROR_CODES.NET,
          preset,
          error: `[${ERROR_CODES.NET}] Policy evaluate API returned invalid JSON on batch ${batchIdx + 1}/${batches.length}`,
          summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
          packages: inputs.packages,
          skipped: skippedItems,
          violations,
          warnings,
        };
      }
      if (!body || (body.decision !== 'pass' && body.decision !== 'warn' && body.decision !== 'block')) {
        return {
          exitCode: 2,
          decision: 'incomplete',
          error_code: ERROR_CODES.NET,
          preset,
          error: `[${ERROR_CODES.NET}] Incomplete or unrecognized policy response from API on batch ${batchIdx + 1}/${batches.length}`,
          summary: { packages_scanned: scannedCount, manifests: inputs.manifestFiles.length, workflows: inputs.workflowFiles.length, dockerfiles: inputs.dockerfiles.length, skipped: skippedItems.length },
          packages: inputs.packages,
          skipped: skippedItems,
          violations,
          warnings,
        };
      }
      const batchChecked = Number.isSafeInteger(body.coverage?.checked) ? body.coverage.checked : batch.length;
      scannedCount += batchChecked;
      if (body.partial === true || (body.coverage && body.coverage.error != null)) {
        partialCoverageError = `Policy evaluate API reported partial coverage on batch ${batchIdx + 1}/${batches.length}${body.coverage?.error ? ` (${body.coverage.error})` : ''}`;
      } else if (Number.isSafeInteger(body.coverage?.checked) && body.coverage.checked < batch.length) {
        partialCoverageError = `Policy evaluate API checked ${body.coverage.checked}/${batch.length} packages on batch ${batchIdx + 1}/${batches.length}`;
      }
      if (Array.isArray(body.violations)) violations.push(...body.violations);
      if (Array.isArray(body.warnings)) warnings.push(...body.warnings);
      if (DECISION_SEVERITY[body.decision] > DECISION_SEVERITY[decision]) {
        decision = body.decision;
      }
      if (!topRecommendedAction && body.top_recommended_action) {
        topRecommendedAction = body.top_recommended_action;
      }
    }
  }

  const agentConfigs = options.agentGuard ? (inputs.agentConfigs ?? []) : [];
  const lockfiles = options.lockfileIntegrity ? (inputs.lockfiles ?? []) : [];
  const shouldCallWorkflowAudit = inputs.dockerfiles.length > 0
    || agentConfigs.length > 0
    || lockfiles.length > 0
    || (inputs.packages.length === 0 && inputs.workflowFiles.length > 0);

  if (shouldCallWorkflowAudit) {
    const wfPayload = {};
    if (inputs.packages.length === 0 && inputs.workflowFiles.length > 0) {
      wfPayload.files = inputs.workflowFiles;
    }
    if (inputs.dockerfiles.length > 0) {
      wfPayload.dockerfiles = inputs.dockerfiles;
    }
    if (agentConfigs.length > 0) {
      wfPayload.agent_configs = agentConfigs;
    }
    if (lockfiles.length > 0) {
      wfPayload.lockfiles = lockfiles;
    }
    if (Array.isArray(options.allowedLockfileHosts) && options.allowedLockfileHosts.length > 0) {
      wfPayload.policy = { allowed_lockfile_hosts: options.allowedLockfileHosts };
    }
    let wfResponse;
    try {
      wfResponse = await fetcher(`${apiUrl}/api/v1/workflows/audit`, {
        method: 'POST',
        headers,
        body: JSON.stringify(wfPayload),
      });
    } catch (err) {
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: ERROR_CODES.NET,
        preset,
        error: formatApiNetworkError('Workflow audit', err, apiUrl),
        summary: {
          packages_scanned: scannedCount,
          manifests: inputs.manifestFiles.length,
          workflows: inputs.workflowFiles.length,
          dockerfiles: inputs.dockerfiles.length,
          agent_configs: agentConfigs.length,
          lockfiles: lockfiles.length,
          skipped: skippedItems.length,
        },
        packages: inputs.packages,
        skipped: skippedItems,
        violations,
        warnings,
      };
    }
    if (!wfResponse.ok) {
      const retryAfter = wfResponse.headers?.get?.('retry-after') ?? '';
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: classifyHttpErrorCode(wfResponse.status),
        preset,
        error: formatApiHttpError('Workflow audit API', wfResponse.status, '', retryAfter),
        summary: {
          packages_scanned: scannedCount,
          manifests: inputs.manifestFiles.length,
          workflows: inputs.workflowFiles.length,
          dockerfiles: inputs.dockerfiles.length,
          agent_configs: agentConfigs.length,
          lockfiles: lockfiles.length,
          skipped: skippedItems.length,
        },
        packages: inputs.packages,
        skipped: skippedItems,
        violations,
        warnings,
      };
    }
    let wfBody;
    try {
      wfBody = await wfResponse.json();
    } catch {
      return {
        exitCode: 2,
        decision: 'incomplete',
        error_code: ERROR_CODES.NET,
        preset,
        error: `[${ERROR_CODES.NET}] Workflow audit API returned invalid JSON`,
        summary: {
          packages_scanned: scannedCount,
          manifests: inputs.manifestFiles.length,
          workflows: inputs.workflowFiles.length,
          dockerfiles: inputs.dockerfiles.length,
          agent_configs: agentConfigs.length,
          lockfiles: lockfiles.length,
          skipped: skippedItems.length,
        },
        packages: inputs.packages,
        skipped: skippedItems,
        violations,
        warnings,
      };
    }
    if (wfBody?.partial === true || (wfBody?.coverage && wfBody.coverage.error != null)) {
      partialCoverageError = partialCoverageError || `Workflow audit API reported partial coverage${wfBody.coverage?.error ? ` (${wfBody.coverage.error})` : ''}`;
    }
    for (const finding of wfBody.findings ?? []) {
      const entry = {
        rule: finding.rule_id ?? finding.rule ?? 'workflow',
        path: finding.path,
        line: finding.line,
        reason: finding.message ?? finding.title ?? 'Workflow/Dockerfile finding',
      };
      if (preset !== 'monitor_only' && (finding.severity === 'critical' || finding.severity === 'high')) {
        violations.push(entry);
        decision = 'block';
      } else {
        warnings.push(entry);
        if (decision === 'pass') decision = 'warn';
      }
    }
    for (const lf of wfBody.lockfile_integrity?.findings ?? []) {
      const entry = {
        rule: lf.rule_id ?? 'lockfile',
        path: lf.path,
        line: lf.line,
        package_name: lf.package_name,
        reason: lf.reason ?? 'Lockfile integrity tampering finding',
      };
      if (preset !== 'monitor_only' && (lf.severity === 'critical' || lf.severity === 'high')) {
        violations.push(entry);
        decision = 'block';
        topRecommendedAction ??= `${lf.path}:${lf.package_name}: ${lf.recommended_action ?? 'Regenerate lockfile cleanly.'}`;
      } else {
        warnings.push(entry);
        if (decision === 'pass') decision = 'warn';
      }
    }
    for (const df of wfBody.dockerfile_signals?.findings ?? []) {
      warnings.push({
        rule: df.rule_id ?? 'dockerfile',
        path: df.path,
        line: df.line,
        reason: `${df.reason} (secondary Dockerfile signal)`,
      });
      if (decision === 'pass') decision = 'warn';
    }
    for (const ag of wfBody.agent_config_signals?.findings ?? []) {
      warnings.push({
        rule: ag.rule_id ?? 'agent-config',
        path: ag.path,
        line: ag.line,
        reason: `${ag.reason} (secondary AI agent config signal)`,
      });
      if (decision === 'pass') decision = 'warn';
    }
  }

  let finalViolations = violations;
  let finalWarnings = warnings;
  let policyConfigSummary = null;
  if (loadedConfig.found) {
    if (loadedConfig.config.ignore.length > 0) {
      const applied = applyPolicyIgnores(violations, warnings, loadedConfig.config.ignore, options.todayIso);
      finalViolations = applied.violations;
      finalWarnings = applied.warnings;
      if (finalViolations.length > 0) {
        decision = 'block';
      } else if (finalWarnings.length > 0) {
        decision = 'warn';
      } else {
        decision = 'pass';
      }
      policyConfigSummary = {
        path: loadedConfig.relPath,
        preset: loadedConfig.config.preset ?? null,
        active_ignores: applied.activeIgnores,
        expired_ignores: applied.expiredIgnores,
        refused_ignores: applied.refusedIgnores,
      };
    } else {
      policyConfigSummary = {
        path: loadedConfig.relPath,
        preset: loadedConfig.config.preset ?? null,
        active_ignores: [],
        expired_ignores: [],
        refused_ignores: [],
      };
    }
  }

  const requestedSkipped = skippedItems.filter(item => {
    if (item.category === 'lockfile') return Boolean(options.lockfileIntegrity);
    if (item.category === 'agent_config') return Boolean(options.agentGuard);
    return true;
  });
  const incompleteReasons = [];
  if (partialCoverageError) {
    incompleteReasons.push(partialCoverageError);
  }
  if ((inputs.droppedPackages ?? 0) > 0) {
    incompleteReasons.push(`${inputs.droppedPackages} distinct package(s) exceeded the ${MAX_PACKAGES}-package scan limit. Run "node tools/omg-scan/omg-scan.mjs . --dry-run-split" or split into workspaces with --workspaces`);
  }
  for (const s of requestedSkipped) {
    if (s.category === 'packages') continue;
    incompleteReasons.push(`omitted ${s.category} ${s.path} (${s.reason})`);
  }

  let finalDecision = decision;
  let finalError;
  let finalErrorCode = null;
  if (finalViolations.some(isMalwareFinding)) {
    finalErrorCode = ERROR_CODES.MALWARE;
  }
  if (incompleteReasons.length > 0) {
    const isLimitIncomplete = (inputs.droppedPackages ?? 0) > 0
      || requestedSkipped.some(s => s.reason === 'package_limit_exceeded' || s.reason === 'size_limit_exceeded' || s.reason === 'count_limit_exceeded' || s.reason === 'depth_limit_exceeded');
    const isPartialNet = Boolean(partialCoverageError);
    const incompleteCode = isLimitIncomplete
      ? ERROR_CODES.LIMIT
      : isPartialNet
        ? ERROR_CODES.NET
        : ERROR_CODES.CONFIG;
    finalError = `[${incompleteCode}] Incomplete scan coverage: ${incompleteReasons.join('; ')}`;
    if (!finalErrorCode) {
      finalErrorCode = incompleteCode;
    }
    if (finalDecision !== 'block') {
      finalDecision = 'incomplete';
    }
  }

  const exitCode = finalDecision === 'incomplete'
    ? 2
    : finalDecision === 'block' || (options.failOnWarn && finalDecision === 'warn')
      ? 1
      : 0;
  const out = {
    exitCode,
    decision: finalDecision,
    error_code: finalErrorCode,
    preset,
    top_recommended_action: topRecommendedAction,
    summary: {
      packages_scanned: scannedCount,
      dropped_packages: inputs.droppedPackages ?? 0,
      manifests: inputs.manifestFiles.length,
      workflows: inputs.workflowFiles.length,
      dockerfiles: inputs.dockerfiles.length,
      agent_configs: agentConfigs.length,
      lockfiles: lockfiles.length,
      skipped: requestedSkipped.length,
    },
    packages: inputs.packages,
    skipped: requestedSkipped,
    violations: finalViolations,
    warnings: finalWarnings,
  };
  if (policyConfigSummary) out.policy_config = policyConfigSummary;
  if (finalError) out.error = finalError;
  return out;
}

function parseOwnerRepo(raw) {
  const trimmed = String(raw ?? '').trim();
  const parts = trimmed.split('/');
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/u.test(owner)) return null;
  if (!/^[A-Za-z0-9._-]{1,100}$/u.test(repo) || repo === '.' || repo === '..') return null;
  return { owner, repo };
}

function isValidBaseBranch(raw) {
  const branch = String(raw ?? '').trim();
  if (!branch) return true;
  if (!/^[A-Za-z0-9._/-]{1,128}$/u.test(branch)) return false;
  if (branch.includes('..') || branch.endsWith('.')) return false;
  return branch.split('/').every(part => part && !part.startsWith('.') && !part.endsWith('.lock'));
}

export function collectRemediationManifests(rootDir) {
  const absRoot = resolve(rootDir);
  const manifests = [];
  const skipped = [];
  const walk = (dir, depth) => {
    if (depth > MAX_SCAN_DEPTH || manifests.length >= MAX_REMEDIATION_MANIFESTS) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries.toSorted((a, b) => a.name.localeCompare(b.name))) {
      if (manifests.length >= MAX_REMEDIATION_MANIFESTS) break;
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || entry.name === '.github' || entry.name === '.cursor' || entry.name === '.vscode') continue;
        walk(fullPath, depth + 1);
        continue;
      }
      if (!entry.isFile() || !REMEDIATION_MANIFEST_FILENAMES.has(entry.name)) continue;
      const relPath = relative(absRoot, fullPath).replaceAll('\\', '/');
      const read = readTextCappedWithReason(fullPath, MAX_REMEDIATION_MANIFEST_BYTES);
      if (read.ok) {
        manifests.push({ manifest_path: relPath, manifest: read.content });
      } else {
        skipped.push({ path: relPath, reason: read.reason });
      }
    }
  };
  walk(absRoot, 0);
  return { manifests, skipped };
}

export async function openRemediationPr(scanResult, options = {}) {
  if (!options.remediateOpenPr) {
    return { ok: false, skipped: true, reason: 'explicit_opt_in_required' };
  }
  if (options.remediateDryRun) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      error: `[${ERROR_CODES.CONFIG}] Cannot combine --remediate-open-pr with --remediate-dry-run; remove --remediate-dry-run to open a PR.`,
    };
  }
  const githubToken = String(options.githubToken ?? '').trim();
  if (!githubToken) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.AUTH,
      error: `[${ERROR_CODES.AUTH}] Missing GitHub token for --remediate-open-pr: pass --github-token or set GITHUB_TOKEN.`,
    };
  }
  const target = parseOwnerRepo(options.repo);
  if (!target) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      error: `[${ERROR_CODES.CONFIG}] Missing or invalid --repo for --remediate-open-pr: expected "owner/repo".`,
    };
  }
  const baseBranch = String(options.baseBranch ?? '').trim();
  if (baseBranch && !isValidBaseBranch(baseBranch)) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      error: `[${ERROR_CODES.CONFIG}] Invalid --base-branch value: "${baseBranch}".`,
    };
  }
  if (scanResult?.decision === 'incomplete') {
    return {
      ok: false,
      exitCode: 2,
      error_code: scanResult.error_code ?? ERROR_CODES.CONFIG,
      error: `[${ERROR_CODES.CONFIG}] Refusing to open a remediation PR for an incomplete scan.`,
    };
  }
  if ((scanResult?.violations ?? []).length === 0) {
    return {
      ok: true,
      status: 'noop',
      message: 'No blocking findings require a remediation PR.',
    };
  }
  const manifests = Array.isArray(options.manifests)
    ? options.manifests
    : collectRemediationManifests(options.dir ?? '.').manifests;
  if (manifests.length === 0) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.CONFIG,
      error: `[${ERROR_CODES.CONFIG}] No supported manifest found for --remediate-open-pr (supported: package.json, requirements.txt, go.mod, Cargo.toml, Gemfile, composer.json, pom.xml).`,
    };
  }
  if (manifests.length > MAX_REMEDIATION_MANIFESTS) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.LIMIT,
      error: `[${ERROR_CODES.LIMIT}] Too many manifests for --remediate-open-pr (${manifests.length} > ${MAX_REMEDIATION_MANIFESTS}).`,
    };
  }

  const apiUrl = (options.apiUrl || DEFAULT_API_URL).replace(/\/+$/u, '');
  const fetcher = options.fetcher ?? fetch;
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-GitHub-Token': githubToken,
  };
  if (options.apiKey) headers['X-OMG-API-Key'] = options.apiKey;
  if (options.orgId) headers['X-OMG-Org-Id'] = options.orgId;
  if (options.bearerToken) headers.Authorization = `Bearer ${options.bearerToken}`;

  const payload = {
    owner: target.owner,
    repo: target.repo,
    manifests,
    dry_run: false,
  };
  if (baseBranch) payload.base_branch = baseBranch;

  let response;
  try {
    response = await fetcher(`${apiUrl}/api/v1/remediation/create-pr`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  } catch (err) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.NET,
      error: `[${ERROR_CODES.NET}] Remediation PR network error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (!response.ok) {
    const code = classifyHttpErrorCode(response.status);
    const detail = body?.error ? ` (${body.error})` : '';
    return {
      ok: false,
      exitCode: 2,
      error_code: code,
      status: response.status,
      error: `[${code}] Remediation PR API returned HTTP ${response.status}${detail}`,
    };
  }
  if (!body || (body.status !== 'created' && body.status !== 'dry_run')) {
    return {
      ok: false,
      exitCode: 2,
      error_code: ERROR_CODES.NET,
      error: `[${ERROR_CODES.NET}] Unrecognized remediation PR response from API`,
    };
  }
  return {
    ok: true,
    status: body.status,
    reused: Boolean(body.reused),
    pr_number: body.pr_number ?? null,
    pr_url: body.pr_url ?? null,
    branch_name: body.branch_name ?? null,
    actions_applied: body.actions_applied ?? 0,
    result: body,
  };
}

export function runFirewallCommand(ecosystem, args) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const fwDir = resolve(scriptDir, '../package-firewall');
  const eco = String(ecosystem || '').toLowerCase();
  if (eco === 'npm') {
    const res = spawnSync(process.execPath, [join(fwDir, 'package-firewall.mjs'), ...args], { stdio: 'inherit' });
    return res.status ?? 2;
  }
  if (eco === 'pip' || eco === 'pypi') {
    const py = process.platform === 'win32' ? 'python' : 'python3';
    const res = spawnSync(py, [join(fwDir, 'pip_firewall.py'), ...args], { stdio: 'inherit' });
    return res.status ?? 2;
  }
  if (eco === 'cargo' || eco === 'rust') {
    const py = process.platform === 'win32' ? 'python' : 'python3';
    const res = spawnSync(py, [join(fwDir, 'cargo_firewall.py'), ...args], { stdio: 'inherit' });
    return res.status ?? 2;
  }
  process.stderr.write(`[${ERROR_CODES.CONFIG}] Unsupported local firewall ecosystem: ${ecosystem} (supported: npm, pip, cargo)\n`);
  return 2;
}

export function parseCliArgs(argv) {
  const opts = {
    command: 'scan',
    dir: '.',
    preset: 'balanced',
    presetExplicit: false,
    configPath: '',
    cooldownHours: 0,
    apiUrl: process.env.OMG_API_URL || DEFAULT_API_URL,
    apiKey: process.env.OMG_API_KEY || '',
    orgId: process.env.OMG_ORG_ID || '',
    bearerToken: process.env.OMG_ORG_TOKEN || '',
    sbomPath: '',
    exportSbomOut: '',
    sbomFormat: 'cyclonedx',
    exportVexOut: '',
    sarifOut: '',
    prCommentOut: '',
    jsonOut: '',
    format: 'json',
    formatExplicit: false,
    listIgnores: false,
    validateConfig: false,
    explainIgnore: '',
    exportIgnoreAudit: false,
    dryRunSplit: false,
    apiStatus: false,
    remediateDryRun: false,
    remediateOpenPr: false,
    githubToken: process.env.GITHUB_TOKEN || '',
    repo: '',
    baseBranch: '',
    annotations: false,
    failOnWarn: false,
    workspaces: false,
    workspaceRoot: '',
    agentGuard: false,
    lockfileIntegrity: false,
    allowedLockfileHosts: [],
    firewallEcosystem: '',
    firewallArgs: [],
  };
  let i = 0;
  if (argv[0] === 'firewall') {
    opts.command = 'firewall';
    opts.firewallEcosystem = argv[1] ?? '';
    opts.firewallArgs = argv.slice(2);
    return opts;
  }
  if (argv[0] === 'scan') i = 1;
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === '--preset' && argv[i + 1]) { opts.preset = argv[i + 1]; opts.presetExplicit = true; i += 2; continue; }
    if (arg.startsWith('--preset=')) { opts.preset = arg.slice('--preset='.length); opts.presetExplicit = true; i += 1; continue; }
    if (arg === '--config' && argv[i + 1]) { opts.configPath = argv[i + 1]; i += 2; continue; }
    if (arg.startsWith('--config=')) { opts.configPath = arg.slice('--config='.length); i += 1; continue; }
    if (arg === '--cooldown-hours' && argv[i + 1]) { opts.cooldownHours = Number(argv[i + 1]); i += 2; continue; }
    if (arg === '--api-url' && argv[i + 1]) { opts.apiUrl = argv[i + 1]; i += 2; continue; }
    if (arg === '--api-key' && argv[i + 1]) { opts.apiKey = argv[i + 1]; i += 2; continue; }
    if (arg === '--org-id' && argv[i + 1]) { opts.orgId = argv[i + 1]; i += 2; continue; }
    if (arg === '--sbom' && argv[i + 1]) { opts.sbomPath = argv[i + 1]; i += 2; continue; }
    if (arg === '--export-sbom' && argv[i + 1]) { opts.exportSbomOut = argv[i + 1]; i += 2; continue; }
    if (arg === '--sbom-format' && argv[i + 1]) { opts.sbomFormat = argv[i + 1]; i += 2; continue; }
    if (arg === '--export-vex' && argv[i + 1]) { opts.exportVexOut = argv[i + 1]; i += 2; continue; }
    if (arg === '--sarif' && argv[i + 1]) { opts.sarifOut = argv[i + 1]; i += 2; continue; }
    if (arg === '--pr-comment' && argv[i + 1]) { opts.prCommentOut = argv[i + 1]; i += 2; continue; }
    if (arg === '--json' && argv[i + 1]) { opts.jsonOut = argv[i + 1]; i += 2; continue; }
    if (arg === '--format' && argv[i + 1]) { opts.format = argv[i + 1]; opts.formatExplicit = true; i += 2; continue; }
    if (arg.startsWith('--format=')) { opts.format = arg.slice('--format='.length); opts.formatExplicit = true; i += 1; continue; }
    if (arg === '--list-ignores') { opts.listIgnores = true; i += 1; continue; }
    if (arg === '--validate-config') { opts.validateConfig = true; i += 1; continue; }
    if (arg === '--explain-ignore' && argv[i + 1]) { opts.explainIgnore = argv[i + 1]; i += 2; continue; }
    if (arg.startsWith('--explain-ignore=')) { opts.explainIgnore = arg.slice('--explain-ignore='.length); i += 1; continue; }
    if (arg === '--export-ignore-audit') { opts.exportIgnoreAudit = true; i += 1; continue; }
    if (arg === '--dry-run-split') { opts.dryRunSplit = true; i += 1; continue; }
    if (arg === '--api-status') { opts.apiStatus = true; i += 1; continue; }
    if (arg === '--remediate-dry-run') { opts.remediateDryRun = true; i += 1; continue; }
    if (arg === '--remediate-open-pr') { opts.remediateOpenPr = true; i += 1; continue; }
    if (arg === '--github-token' && argv[i + 1]) { opts.githubToken = argv[i + 1]; i += 2; continue; }
    if (arg.startsWith('--github-token=')) { opts.githubToken = arg.slice('--github-token='.length); i += 1; continue; }
    if (arg === '--repo' && argv[i + 1]) { opts.repo = argv[i + 1]; i += 2; continue; }
    if (arg.startsWith('--repo=')) { opts.repo = arg.slice('--repo='.length); i += 1; continue; }
    if (arg === '--base-branch' && argv[i + 1]) { opts.baseBranch = argv[i + 1]; i += 2; continue; }
    if (arg.startsWith('--base-branch=')) { opts.baseBranch = arg.slice('--base-branch='.length); i += 1; continue; }
    if (arg === '--annotations') { opts.annotations = true; i += 1; continue; }
    if (arg === '--fail-on-warn') { opts.failOnWarn = true; i += 1; continue; }
    if (arg === '--workspaces') { opts.workspaces = true; i += 1; continue; }
    if (arg === '--workspace-root' && argv[i + 1]) { opts.workspaces = true; opts.workspaceRoot = argv[i + 1]; i += 2; continue; }
    if (arg.startsWith('--workspace-root=')) { opts.workspaces = true; opts.workspaceRoot = arg.slice('--workspace-root='.length); i += 1; continue; }
    if (arg === '--agent-guard') { opts.agentGuard = true; i += 1; continue; }
    if (arg === '--lockfile-integrity') { opts.lockfileIntegrity = true; i += 1; continue; }
    if (arg === '--no-lockfile-integrity') { opts.lockfileIntegrity = false; i += 1; continue; }
    if (arg === '--allowed-lockfile-hosts' && argv[i + 1]) {
      opts.allowedLockfileHosts = argv[i + 1].split(',').map(s => s.trim()).filter(Boolean);
      i += 2;
      continue;
    }
    if (!arg.startsWith('-')) { opts.dir = arg; }
    i += 1;
  }
  return opts;
}

export async function main(argv = process.argv.slice(2)) {
  const opts = parseCliArgs(argv);
  if (opts.command === 'firewall') {
    process.exitCode = runFirewallCommand(opts.firewallEcosystem, opts.firewallArgs);
    return;
  }
  if (opts.dryRunSplit) {
    const plan = dryRunSplit({
      dir: opts.dir,
      workspaceRoot: opts.workspaceRoot,
      preset: opts.presetExplicit ? opts.preset : 'strict_malware',
    });
    if (opts.formatExplicit && opts.format === 'json') {
      process.stdout.write(JSON.stringify(plan, null, 2) + '\n');
    } else {
      process.stdout.write(formatDryRunSplit(plan) + '\n');
    }
    process.exitCode = plan.exitCode;
    return;
  }
  if (opts.exportIgnoreAudit) {
    const audit = exportIgnoreAudit(opts.dir, opts.configPath);
    if (opts.formatExplicit && opts.format === 'summary') {
      process.stdout.write(formatIgnoreAuditSummary(audit) + '\n');
    } else {
      process.stdout.write(JSON.stringify(audit, null, 2) + '\n');
    }
    process.exitCode = audit.exitCode;
    return;
  }
  if (opts.apiStatus) {
    const statusResult = await checkApiStatus(opts);
    if (opts.formatExplicit && opts.format === 'json') {
      process.stdout.write(JSON.stringify(statusResult, null, 2) + '\n');
    } else {
      process.stdout.write(formatApiStatus(statusResult) + '\n');
    }
    process.exitCode = statusResult.exitCode;
    return;
  }
  if (opts.explainIgnore) {
    const explanation = explainPolicyIgnore(opts.explainIgnore, opts.dir, opts.configPath);
    if (opts.formatExplicit && opts.format === 'json') {
      process.stdout.write(JSON.stringify(explanation, null, 2) + '\n');
    } else {
      process.stdout.write(formatExplainIgnore(explanation) + '\n');
    }
    process.exitCode = explanation.exitCode;
    return;
  }
  if (opts.listIgnores || opts.validateConfig) {
    const report = inspectPolicyConfig(opts.dir, opts.configPath);
    const mode = opts.validateConfig ? 'validate' : 'list';
    if (opts.formatExplicit && opts.format === 'json') {
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    } else {
      process.stdout.write(formatPolicyConfigReport(report, mode) + '\n');
    }
    process.exitCode = opts.validateConfig ? report.exitCode : (report.ok ? 0 : report.exitCode);
    return;
  }
  const scanOpts = opts.workspaces
    ? {
        ...opts,
        onWorkspaceProgress: line => {
          process.stderr.write(line + '\n');
        },
      }
    : opts;
  const result = await scanProject(scanOpts);
  if (opts.sarifOut) {
    writeFileSync(opts.sarifOut, JSON.stringify(formatSarifFromPolicy(result), null, 2) + '\n', 'utf8');
  }
  if (opts.exportSbomOut) {
    writeFileSync(opts.exportSbomOut, JSON.stringify(formatSbomFromScan(result, opts.sbomFormat), null, 2) + '\n', 'utf8');
  }
  if (opts.exportVexOut) {
    writeFileSync(opts.exportVexOut, JSON.stringify(formatOpenVexFromPolicy(result), null, 2) + '\n', 'utf8');
  }
  if (opts.prCommentOut) {
    writeFileSync(opts.prCommentOut, formatPrComment(result) + '\n', 'utf8');
  }
  if (opts.jsonOut) {
    writeFileSync(opts.jsonOut, JSON.stringify(result, null, 2) + '\n', 'utf8');
  }
  if (opts.annotations) {
    const ann = formatGitHubAnnotations(result);
    if (ann) process.stdout.write(ann + '\n');
  }
  let prOutcome = null;
  if (opts.remediateOpenPr) {
    prOutcome = await openRemediationPr(result, opts);
    if (!prOutcome.ok) {
      process.stderr.write(`omg-scan remediation PR failed: ${prOutcome.error}\n`);
    }
  }
  if (opts.format === 'sarif') {
    process.stdout.write(JSON.stringify(formatSarifFromPolicy(result), null, 2) + '\n');
  } else if (opts.format === 'cyclonedx') {
    process.stdout.write(JSON.stringify(formatCycloneDxFromScan(result, '1.5'), null, 2) + '\n');
  } else if (opts.format === 'summary') {
    process.stdout.write(formatSummary(result, { remediateDryRun: opts.remediateDryRun }) + '\n');
    if (prOutcome?.ok) {
      const prMsg = prOutcome.status === 'noop'
        ? prOutcome.message
        : `Remediation PR ${prOutcome.reused ? 'reused' : 'created'}: ${prOutcome.pr_url ?? prOutcome.branch_name ?? 'ok'}`;
      process.stdout.write(prMsg + '\n');
    }
  } else {
    const jsonPayload = {
      decision: result.decision,
      error_code: result.error_code ?? null,
      preset: result.preset,
      summary: result.summary,
      violations: result.violations.length,
      warnings: result.warnings.length,
      error: result.error ?? null,
    };
    if (result.policy_config) {
      jsonPayload.policy_config = result.policy_config;
    }
    if (Array.isArray(result.workspaces)) {
      jsonPayload.workspaces = result.workspaces;
    }
    if (prOutcome) {
      jsonPayload.remediation_pr = prOutcome.ok
        ? {
            status: prOutcome.status,
            pr_number: prOutcome.pr_number ?? null,
            pr_url: prOutcome.pr_url ?? null,
            branch_name: prOutcome.branch_name ?? null,
            reused: Boolean(prOutcome.reused),
          }
        : { status: 'error', error: prOutcome.error };
    }
    process.stdout.write(JSON.stringify(jsonPayload) + '\n');
    if (opts.remediateDryRun) {
      process.stdout.write(formatRemediationDryRun(result) + '\n');
    }
  }
  process.exitCode = prOutcome && !prOutcome.ok ? (prOutcome.exitCode ?? 2) : result.exitCode;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  main().catch(err => {
    const msg = err instanceof Error ? err.message : String(err);
    const prefixed = msg.includes('OMG-SCAN-') ? msg : `[${ERROR_CODES.CONFIG}] ${msg}`;
    process.stderr.write(`omg-scan failed: ${prefixed}\n`);
    process.exitCode = 2;
  });
}
