#!/usr/bin/env node
// Deterministically builds or checks manifest.json from all published data files.
// Zero runtime npm dependencies; Node built-ins only.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DATA_VERSION_RE, EXPECTED_DATA_FILES, validateRepo } from './validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

export function compareDataVersion(a, b) {
  const pa = String(a || '').split('.').map((n) => Number.parseInt(n, 10));
  const pb = String(b || '').split('.').map((n) => Number.parseInt(n, 10));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va !== vb) return va - vb;
  }
  return 0;
}

export function nextDataVersion(prevVersion, now = new Date()) {
  const yyyy = now.getUTCFullYear();
  const mm = String(now.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(now.getUTCDate()).padStart(2, '0');
  const todayPrefix = `${yyyy}.${mm}.${dd}`;
  if (typeof prevVersion === 'string' && prevVersion.startsWith(`${todayPrefix}.`)) {
    const seq = Number.parseInt(prevVersion.slice(todayPrefix.length + 1), 10);
    if (Number.isInteger(seq) && seq >= 1) return `${todayPrefix}.${seq + 1}`;
  }
  return `${todayPrefix}.1`;
}

export function formatUtcIso(now = new Date()) {
  return now.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function buildManifestObject(repoRoot = REPO_ROOT, opts = {}) {
  const now = opts.now instanceof Date ? opts.now : new Date();
  const manifestPath = path.join(repoRoot, 'manifest.json');
  let prevManifest = null;
  if (fs.existsSync(manifestPath)) {
    try {
      prevManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    } catch {
      prevManifest = null;
    }
  }

  const prevFiles = prevManifest?.files && typeof prevManifest.files === 'object' ? prevManifest.files : {};
  const files = {};
  let maxVersion = null;
  let anyChanged = false;
  const fallbackVersion = opts.version && DATA_VERSION_RE.test(opts.version)
    ? opts.version
    : nextDataVersion(prevManifest?.dataVersion, now);

  for (const relPath of EXPECTED_DATA_FILES) {
    const absPath = path.join(repoRoot, ...relPath.split('/'));
    const rawBuf = fs.readFileSync(absPath);
    const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
    const doc = JSON.parse(rawBuf.toString('utf8'));
    const prevEntry = prevFiles[relPath];

    let dataVersion;
    if (typeof doc.dataVersion === 'string' && DATA_VERSION_RE.test(doc.dataVersion)) {
      dataVersion = doc.dataVersion;
    } else if (prevEntry && prevEntry.sha256 === sha256 && DATA_VERSION_RE.test(prevEntry.dataVersion || '')) {
      dataVersion = prevEntry.dataVersion;
    } else {
      dataVersion = opts.version && DATA_VERSION_RE.test(opts.version)
        ? opts.version
        : nextDataVersion(prevEntry?.dataVersion, now);
    }

    if (!prevEntry || prevEntry.sha256 !== sha256 || prevEntry.dataVersion !== dataVersion) {
      anyChanged = true;
    }

    if (!maxVersion || compareDataVersion(dataVersion, maxVersion) > 0) {
      maxVersion = dataVersion;
    }

    files[relPath] = {
      schemaVersion: doc.schemaVersion,
      dataVersion,
      updatedAt: doc.updatedAt,
      bytes: rawBuf.byteLength,
      sha256,
    };
  }

  let topVersion = maxVersion || fallbackVersion;
  if (opts.version && DATA_VERSION_RE.test(opts.version)) {
    topVersion = opts.version;
  } else if (!anyChanged && prevManifest?.dataVersion && DATA_VERSION_RE.test(prevManifest.dataVersion)) {
    topVersion = prevManifest.dataVersion;
  } else if (anyChanged && prevManifest?.dataVersion && compareDataVersion(topVersion, prevManifest.dataVersion) <= 0) {
    topVersion = nextDataVersion(prevManifest.dataVersion, now);
  }

  const updatedAt = (!anyChanged && prevManifest?.updatedAt)
    ? prevManifest.updatedAt
    : formatUtcIso(now);

  return {
    schemaVersion: 1,
    dataVersion: topVersion,
    updatedAt,
    minHmVersion: '3.0.0',
    files,
  };
}

export function writeManifest(repoRoot = REPO_ROOT, opts = {}) {
  const manifest = buildManifestObject(repoRoot, opts);
  const serialized = `${JSON.stringify(manifest, null, 2)}\n`;
  const manifestPath = path.join(repoRoot, 'manifest.json');
  if (opts.check) {
    const existing = fs.existsSync(manifestPath) ? fs.readFileSync(manifestPath, 'utf8') : '';
    return { changed: existing !== serialized, manifest, serialized };
  }
  const tmpPath = `${manifestPath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmpPath, serialized, 'utf8');
  fs.renameSync(tmpPath, manifestPath);
  return { changed: true, manifest, serialized };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const check = args.includes('--check');
  const verIdx = args.indexOf('--version');
  const version = verIdx !== -1 ? args[verIdx + 1] : undefined;
  const res = writeManifest(REPO_ROOT, { check, version });
  if (check) {
    if (res.changed) {
      console.error('manifest.json is out of date. Run: npm run manifest');
      process.exit(1);
    }
    console.log(`manifest.json up to date (dataVersion=${res.manifest.dataVersion})`);
  } else {
    const report = validateRepo(REPO_ROOT);
    if (!report.ok) {
      console.error(`manifest.json written, but validation failed (${report.totalErrors} error(s))`);
      process.exit(1);
    }
    console.log(`Wrote manifest.json (dataVersion=${res.manifest.dataVersion}, files=${Object.keys(res.manifest.files).length})`);
  }
}
