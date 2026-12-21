#!/usr/bin/env node
// Self-contained zero-dependency refresher for littledog-inds/harness-mgr-data.
// Refreshes registry.json star counts/radar metadata, history.json rolling snapshots,
// feeds/*.json discovery snapshots, and regenerates manifest.json.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALLOWED_COLLECTOR_HOSTS,
  aggregateAllFeeds,
  formatFeedsSummaryMarkdown,
} from './lib/discover-feeds.mjs';
import { BUILTIN_FEED_IDS } from './lib/feed-schema.mjs';
import { parseSafeSkillRepo } from './lib/skill-repo.mjs';
import {
  formatUtcIso,
  nextDataVersion,
  writeManifest,
} from './build-manifest.mjs';
import {
  REGISTRY_CATEGORIES,
  validateHistoryDocument,
  validateRegistryDocument,
  validateRepo,
} from './validate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const MAX_FETCH_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const FETCH_TIMEOUT_MS = 15_000;
const MAX_HISTORY_SNAPSHOTS = 8;

const ALLOWED_FETCH_HOSTS = new Set([...ALLOWED_COLLECTOR_HOSTS, 'api.github.com']);

function writeAtomic(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, content, 'utf8');
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
}

export function resolveEntryGithubSlug(entry) {
  if (!entry || typeof entry !== 'object') return null;
  if (entry.githubRepo) {
    const parsed = parseSafeSkillRepo(entry.githubRepo);
    if (parsed && !parsed.skill) return parsed.slug;
  }
  if (entry.skillRepo) {
    const parsed = parseSafeSkillRepo(entry.skillRepo);
    if (parsed) return parsed.slug;
  }
  for (const rawUrl of [entry.homepage, entry.url]) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) continue;
    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl.trim());
    } catch {
      continue;
    }
    const host = parsedUrl.hostname.toLowerCase();
    if (parsedUrl.protocol !== 'https:' || (host !== 'github.com' && host !== 'www.github.com')) continue;
    const segments = parsedUrl.pathname.split('/').filter(Boolean);
    if (segments.length < 2) continue;
    const candidate = parseSafeSkillRepo(`${segments[0]}/${segments[1]}`);
    if (candidate && !candidate.skill) return candidate.slug;
  }
  return null;
}

export async function fetchJsonBounded(rawUrl, opts = {}) {
  const allowedHosts = opts.allowedHosts || ALLOWED_FETCH_HOSTS;
  const maxBytes = opts.maxBytes || MAX_FETCH_BYTES;
  const timeoutMs = opts.timeoutMs || FETCH_TIMEOUT_MS;
  let currentUrl = String(rawUrl || '');

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'https:') throw new Error(`Refusing non-HTTPS URL: ${currentUrl}`);
    if (!allowedHosts.has(parsed.hostname.toLowerCase())) {
      throw new Error(`Host not allowlisted: ${parsed.hostname}`);
    }

    const headers = {
      Accept: 'application/json',
      'User-Agent': 'harness-mgr-data-refresh/1.0 (+https://github.com/littledog-inds/harness-mgr-data)',
      ...(opts.headers || {}),
    };
    if (parsed.hostname.toLowerCase() === 'api.github.com' && process.env.GITHUB_TOKEN && !headers.Authorization) {
      headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      headers['X-GitHub-Api-Version'] = '2022-11-28';
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(parsed.href, {
        method: 'GET',
        headers,
        redirect: 'manual',
        signal: controller.signal,
      });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        try { await res.body?.cancel(); } catch {}
        if (!location || hop === MAX_REDIRECTS) {
          throw new Error(`Too many or empty redirects (${res.status}) for ${parsed.hostname}`);
        }
        currentUrl = new URL(location, parsed.href).href;
        continue;
      }

      if (!res.ok) {
        try { await res.body?.cancel(); } catch {}
        throw new Error(`HTTP ${res.status} from ${parsed.hostname}${parsed.pathname}`);
      }

      const chunks = [];
      let total = 0;
      const reader = res.body?.getReader();
      if (!reader) return null;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`Response exceeded ${maxBytes} byte cap from ${parsed.hostname}`);
        }
        chunks.push(value);
      }
      const text = Buffer.concat(chunks).toString('utf8');
      return JSON.parse(text);
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error(`Redirect loop for ${rawUrl}`);
}

export function createCollectorFetchAdapter(fetchJson = fetchJsonBounded) {
  return async function fetchCollectorJson(rawUrl, opts = {}) {
    try {
      const data = await fetchJson(rawUrl, opts);
      return { ok: true, data };
    } catch (err) {
      return { ok: false, error: err?.message || String(err) };
    }
  };
}

export function updateCatalogHistory(history, registry, snapshotDate, maxSnapshots = MAX_HISTORY_SNAPSHOTS, observedIds = null) {
  const existing = Array.isArray(history?.snapshots) ? history.snapshots : [];
  const stars = {};
  for (const cat of REGISTRY_CATEGORIES) {
    for (const entry of registry[cat] || []) {
      if (!entry?.id || !Number.isInteger(entry.stars) || entry.stars < 0) continue;
      if (observedIds instanceof Set && !observedIds.has(entry.id)) continue;
      stars[entry.id] = entry.stars;
    }
  }
  const filtered = existing
    .filter((s) => s && typeof s.date === 'string' && s.date !== snapshotDate)
    .map((s) => ({ date: s.date, stars: { ...s.stars } }));
  if (Object.keys(stars).length > 0) {
    filtered.push({ date: snapshotDate, stars });
  }
  filtered.sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
  const trimmed = filtered.slice(-maxSnapshots);
  return {
    schemaVersion: 1,
    dataVersion: history?.dataVersion || nextDataVersion(null),
    updatedAt: history?.updatedAt || formatUtcIso(),
    snapshots: trimmed,
  };
}

export function findBaselineStars(snapshots, targetDays, todayDate, id) {
  const todayMs = Date.parse(`${todayDate}T00:00:00Z`);
  const tolerance = Math.max(2, Math.ceil(targetDays * 0.45));
  const minAge = Math.max(1, targetDays - tolerance);
  const maxAge = targetDays + tolerance;
  let best = null;
  let bestDiff = Infinity;
  for (const snap of snapshots) {
    if (!snap || snap.date === todayDate || !snap.stars || !Number.isInteger(snap.stars[id])) continue;
    const ageDays = Math.round((todayMs - Date.parse(`${snap.date}T00:00:00Z`)) / 86_400_000);
    if (ageDays < minAge || ageDays > maxAge) continue;
    const diff = Math.abs(ageDays - targetDays);
    if (diff < bestDiff) {
      bestDiff = diff;
      best = snap.stars[id];
    }
  }
  return best;
}

export async function refreshCatalogStars(repoRoot = REPO_ROOT, opts = {}) {
  const fetchJson = opts.fetchJson || fetchJsonBounded;
  const now = opts.now instanceof Date ? opts.now : new Date();
  const todayDate = now.toISOString().slice(0, 10);

  const registryPath = path.join(repoRoot, 'registry.json');
  const historyPath = path.join(repoRoot, 'history.json');
  const registry = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
  const history = JSON.parse(fs.readFileSync(historyPath, 'utf8'));

  const repoEntries = [];
  for (const cat of REGISTRY_CATEGORIES) {
    for (const entry of registry[cat] || []) {
      const slug = resolveEntryGithubSlug(entry);
      if (slug) repoEntries.push({ entry, slug });
    }
  }

  const repoCache = new Map();
  const observedIds = new Set();
  let updatedCount = 0;
  let failedCount = 0;
  const archivedEntries = [];

  for (const { entry, slug } of repoEntries) {
    let data = repoCache.get(slug);
    if (data === undefined) {
      try {
        data = await fetchJson(`https://api.github.com/repos/${slug}`);
      } catch (err) {
        console.warn(`[refresh] Skipping ${slug}: ${err.message}`);
        data = null;
        failedCount += 1;
      }
      repoCache.set(slug, data);
    }
    if (!data || typeof data !== 'object') continue;

    if (Number.isInteger(data.stargazers_count) && data.stargazers_count >= 0) {
      if (entry.stars !== data.stargazers_count) updatedCount += 1;
      entry.stars = data.stargazers_count;
      observedIds.add(entry.id);
    }
    if (typeof data.pushed_at === 'string' && /^\d{4}-\d{2}-\d{2}/.test(data.pushed_at)) {
      entry.lastPushedAt = data.pushed_at.slice(0, 10);
    }
    if (typeof data.archived === 'boolean') {
      if (data.archived) {
        entry.archived = true;
        archivedEntries.push({ id: entry.id, name: entry.name, slug });
      } else if (entry.archived !== undefined) {
        entry.archived = false;
      }
    }
  }

  if (observedIds.size === 0) {
    throw new Error(`Catalog star refresh aborted: 0/${repoEntries.length} GitHub lookups succeeded (${failedCount} failed)`);
  }

  const nextHistory = updateCatalogHistory(history, registry, todayDate, MAX_HISTORY_SNAPSHOTS, observedIds);
  for (const cat of REGISTRY_CATEGORIES) {
    for (const entry of registry[cat] || []) {
      if (!observedIds.has(entry.id) || !Number.isInteger(entry.stars)) {
        delete entry.starDelta7d;
        delete entry.starDelta30d;
        continue;
      }
      const base7 = findBaselineStars(nextHistory.snapshots, 7, todayDate, entry.id);
      if (base7 !== null) entry.starDelta7d = entry.stars - base7;
      else delete entry.starDelta7d;

      const base30 = findBaselineStars(nextHistory.snapshots, 30, todayDate, entry.id);
      if (base30 !== null) entry.starDelta30d = entry.stars - base30;
      else delete entry.starDelta30d;
    }
  }

  registry.updatedAt = todayDate;
  registry.dataVersion = nextDataVersion(registry.dataVersion, now);
  nextHistory.updatedAt = formatUtcIso(now);
  nextHistory.dataVersion = nextDataVersion(history.dataVersion, now);

  const regJson = `${JSON.stringify(registry, null, 2)}\n`;
  const histJson = `${JSON.stringify(nextHistory, null, 2)}\n`;

  const regErrors = validateRegistryDocument(registry, Buffer.byteLength(regJson, 'utf8'), regJson);
  if (regErrors.length > 0) throw new Error(`Updated registry.json invalid: ${regErrors.slice(0, 5).join('; ')}`);
  const histErrors = validateHistoryDocument(nextHistory, Buffer.byteLength(histJson, 'utf8'), histJson);
  if (histErrors.length > 0) throw new Error(`Updated history.json invalid: ${histErrors.slice(0, 5).join('; ')}`);

  writeAtomic(registryPath, regJson);
  writeAtomic(historyPath, histJson);
  console.log(`[refresh] Wrote registry.json (dataVersion=${registry.dataVersion}, observed=${observedIds.size}, updated=${updatedCount}, failed=${failedCount}) and history.json (${nextHistory.snapshots.length} snapshots).`);
  return { observedCount: observedIds.size, updatedCount, failedCount, archivedEntries, dataVersion: registry.dataVersion };
}

export async function refreshDiscoveryFeeds(repoRoot = REPO_ROOT, opts = {}) {
  const fetchJson = opts.fetchCollectorJson || createCollectorFetchAdapter(opts.fetchJson || fetchJsonBounded);
  const now = opts.now instanceof Date ? opts.now : new Date();
  const registry = JSON.parse(fs.readFileSync(path.join(repoRoot, 'registry.json'), 'utf8'));
  const history = JSON.parse(fs.readFileSync(path.join(repoRoot, 'history.json'), 'utf8'));
  const feedsDir = path.join(repoRoot, 'feeds');
  fs.mkdirSync(feedsDir, { recursive: true });

  const aggregated = await aggregateAllFeeds({
    registry,
    history,
    nowMs: now.getTime(),
    fetchJson,
    githubToken: process.env.GITHUB_TOKEN || '',
  });

  if (aggregated.succeededCount === 0) {
    throw new Error(`Discovery feed refresh failed: 0/${BUILTIN_FEED_IDS.length} collectors succeeded (${aggregated.warnings.slice(0, 3).join('; ')})`);
  }

  let written = 0;
  for (const res of aggregated.results || []) {
    if (!res?.ok || !res.json || !BUILTIN_FEED_IDS.includes(res.feedId)) continue;
    const targetPath = path.join(feedsDir, `${res.feedId}.json`);
    const existing = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : '';
    if (existing !== res.json) {
      writeAtomic(targetPath, res.json);
      written += 1;
    }
  }
  console.log(`[refresh] Refreshed discovery feeds (${written} changed, ${aggregated.succeededCount}/${BUILTIN_FEED_IDS.length} succeeded).`);
  return { aggregated, written };
}

function resolveSafeSummaryPath(rawPath, repoRoot) {
  if (!rawPath) return null;
  const resolved = path.resolve(rawPath);
  const rel = path.relative(repoRoot, resolved);
  if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
    throw new Error(`Refusing to write --pr-summary inside repository: ${resolved}`);
  }
  return resolved;
}

async function main() {
  const args = process.argv.slice(2);
  const doStars = args.includes('--refresh-stars');
  const doFeeds = args.includes('--refresh-feeds');
  const summaryIdx = args.indexOf('--pr-summary');
  const summaryPath = summaryIdx !== -1 ? resolveSafeSummaryPath(args[summaryIdx + 1], REPO_ROOT) : null;

  if (!doStars && !doFeeds) {
    console.error('Usage: node scripts/refresh-registry.mjs [--refresh-stars] [--refresh-feeds] [--pr-summary <path>]');
    process.exit(1);
  }

  const summaryParts = [];
  if (doStars) {
    const starRes = await refreshCatalogStars(REPO_ROOT);
    summaryParts.push(`### Catalog Star Refresh\n- Observed entries: **${starRes.observedCount}** (updated: **${starRes.updatedCount}**, failed lookups: ${starRes.failedCount})\n- New registry \`dataVersion\`: \`${starRes.dataVersion}\``);
    if (starRes.archivedEntries.length > 0) {
      summaryParts.push(`- Newly observed archived repos: ${starRes.archivedEntries.map((e) => `\`${e.slug}\``).join(', ')}`);
    }
  }

  if (doFeeds) {
    const feedRes = await refreshDiscoveryFeeds(REPO_ROOT);
    if (typeof formatFeedsSummaryMarkdown === 'function') {
      summaryParts.push(formatFeedsSummaryMarkdown(feedRes.aggregated.results));
    }
  }

  const manifestRes = writeManifest(REPO_ROOT);
  const report = validateRepo(REPO_ROOT);
  if (!report.ok) {
    console.error(`Validation failed after refresh (${report.totalErrors} error(s)):`);
    for (const r of report.results) {
      if (!r.ok) {
        console.error(`  ${r.file}: ${r.errors.join('; ')}`);
      }
    }
    process.exit(1);
  }

  console.log(`[refresh] Rebuilt manifest.json (dataVersion=${manifestRes.manifest.dataVersion}) and passed full validation.`);
  if (summaryPath && summaryParts.length > 0) {
    writeAtomic(summaryPath, `${summaryParts.join('\n\n')}\n`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(`[refresh] Fatal error: ${err?.stack || err?.message || err}`);
    process.exit(1);
  });
}
