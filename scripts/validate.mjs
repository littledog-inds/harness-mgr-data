#!/usr/bin/env node
// Strict zero-dependency validator for littledog-inds/harness-mgr-data:
// validates knowledge.json, registry.json, history.json, feeds/*.json, and manifest.json.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BUILTIN_FEED_IDS,
  MAX_FEED_BYTES,
  containsDisallowedControlOrAnsi,
  scanTextForSecretsOrInjection,
  validateFeedPayload,
} from './lib/feed-schema.mjs';
import { parseSafeSkillRepo, parseSafeSkillSelector } from './lib/skill-repo.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

export const MAX_KNOWLEDGE_BYTES = 512 * 1024;
export const MAX_REGISTRY_BYTES = 512 * 1024;
export const MAX_HISTORY_BYTES = 512 * 1024;
export const MAX_MANIFEST_BYTES = 64 * 1024;

export const REGISTRY_CATEGORIES = Object.freeze([
  'apps',
  'utilities',
  'mcps',
  'skills',
  'lsps',
  'harnesses',
]);

export const EXPECTED_DATA_FILES = Object.freeze([
  ...BUILTIN_FEED_IDS.map((id) => `feeds/${id}.json`),
  'history.json',
  'knowledge.json',
  'registry.json',
].sort());

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
export const DATA_VERSION_RE = /^\d{4}\.\d{2}\.\d{2}(?:\.\d+)?$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const SAFE_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const CAPABILITY_RE = /^[a-z][a-z0-9_.-]{1,63}$/;
const ENV_VAR_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const REPO_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/;
const NPM_PKG_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*(?:@(?:latest|next|beta|alpha|canary|rc|stable|[~^]?v?\d+(?:\.\d+){0,2}(?:-[a-z0-9.-]+)?))?$/i;
const UV_PKG_RE = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;
const CARGO_CRATE_RE = /^[a-z0-9_-]+$/i;
const WINGET_ID_RE = /^[A-Za-z0-9._-]+$/;
const RUSTUP_COMP_RE = /^[a-z0-9_-]+$/i;
const GO_MOD_RE = /^[a-z0-9.-]+\/[a-z0-9._/-]+@(?:latest|v[a-z0-9._-]+)$/i;
const BREW_FORMULA_RE = /^[a-z0-9][a-z0-9._+-]{0,63}(?:@[0-9][a-z0-9._-]{0,31})?$/;
const BREW_CASK_RE = /^[a-z0-9][a-z0-9._-]{0,63}(?:@[a-z0-9._-]{1,31})?$/;
const FLATPAK_ID_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z0-9_-]{1,63}){2,6}$/;
const MAC_APP_RE = /^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,62}\.app$/;
const MAC_BUNDLE_RE = /^[A-Za-z0-9][A-Za-z0-9._*-]{1,127}$/;
const APPX_FAMILY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}_[0-9a-hjkmnp-tv-z]{13}$/;
const KEY_PATH_RE = /^[A-Za-z0-9_.-]{1,128}$/;

const ALLOWED_PLATFORMS = new Set(['win32', 'darwin', 'linux', 'wsl']);
const ALLOWED_PATH_ROOTS = new Set(['$HOME', '$APPDATA', '$LOCALAPPDATA', '$PROGRAMFILES', '$XDG_CONFIG_HOME']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_SEVERITIES = new Set(['info', 'warn', 'error']);

const HARNESS_PATCH_KEYS = new Set([
  'npmPackages', 'brewCask', 'brewFormula', 'wingetId', 'githubRepo', 'homepage',
  'installWin', 'installMac', 'installLinux', 'defaultInstall', 'knownBrokenVersions',
]);
const DESKTOP_PATCH_KEYS = new Set([
  'harnessId', 'appxNames', 'appxFamilyName', 'macAppNames', 'macBundleIds', 'relativeExePaths', 'processNames',
]);

const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isString = (v) => typeof v === 'string';

function walkSafety(node, loc, fail) {
  if (typeof node === 'string') {
    if (containsDisallowedControlOrAnsi(node)) fail(`${loc}: contains control/ANSI/BiDi characters`);
    return;
  }
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    node.forEach((item, i) => walkSafety(item, `${loc}[${i}]`, fail));
    return;
  }
  for (const key of Object.keys(node)) {
    if (FORBIDDEN_KEYS.has(key)) fail(`${loc}: forbidden key "${key}"`);
    walkSafety(node[key], `${loc}.${key}`, fail);
  }
}

function checkSafeString(val, loc, fail, maxLen = 240) {
  if (!isString(val) || !val.trim()) {
    fail(`${loc}: must be a non-empty string`);
    return false;
  }
  if (val.length > maxLen) fail(`${loc}: exceeds max length ${maxLen}`);
  return true;
}

function checkRegexString(val, re, loc, label, fail) {
  if (!isString(val) || !re.test(val)) {
    fail(`${loc}: invalid ${label}`);
    return false;
  }
  return true;
}

function checkHttpsUrl(val, loc, fail) {
  if (!checkSafeString(val, loc, fail, 512)) return;
  let parsed;
  try {
    parsed = new URL(val);
  } catch {
    fail(`${loc}: invalid URL`);
    return;
  }
  if (parsed.protocol !== 'https:') fail(`${loc}: URL must use https:`);
  if (parsed.username || parsed.password) fail(`${loc}: URL must not embed credentials`);
}

function checkIsoUtc(val, loc, fail) {
  if (!isString(val) || !ISO_UTC_RE.test(val)) {
    fail(`${loc}: must be ISO-8601 UTC YYYY-MM-DDTHH:MM:SSZ`);
    return false;
  }
  const parsed = new Date(val);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().replace(/\.000Z$/, 'Z') !== val) {
    fail(`${loc}: invalid UTC calendar timestamp "${val}"`);
    return false;
  }
  return true;
}

function checkCalendarDate(val, loc, fail) {
  if (!isString(val) || !SAFE_DATE_RE.test(val)) {
    fail(`${loc}: must be YYYY-MM-DD`);
    return false;
  }
  const [y, m, d] = val.split('-').map((n) => Number.parseInt(n, 10));
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    fail(`${loc}: invalid calendar date "${val}"`);
    return false;
  }
  return true;
}

function checkInstallAction(action, loc, fail) {
  if (action === undefined || action === null) return;
  if (!isPlainObject(action)) {
    fail(`${loc}: install action must be an object`);
    return;
  }
  const { cmd, args } = action;
  if (!isString(cmd) || !Array.isArray(args) || args.length === 0 || args.length > 8 || !args.every((a) => isString(a) && a.length > 0 && a.length <= 160)) {
    fail(`${loc}: invalid install action structure`);
    return;
  }
  const a = args;
  let valid = false;
  switch (cmd) {
    case 'npm':
      valid =
        a.length >= 3 &&
        a.length <= 6 &&
        a[0] === 'install' &&
        a[1] === '-g' &&
        a.slice(2).every((pkg) => NPM_PKG_RE.test(pkg));
      break;
    case 'uv':
      valid = a.length === 3 && a[0] === 'tool' && a[1] === 'install' && UV_PKG_RE.test(a[2]);
      break;
    case 'cargo':
      valid =
        (a.length === 2 && a[0] === 'install' && CARGO_CRATE_RE.test(a[1])) ||
        (a.length === 3 && a[0] === 'install' && CARGO_CRATE_RE.test(a[1]) && a[2] === '--locked');
      break;
    case 'winget':
      valid = a.length === 4 && a[0] === 'install' && a[1] === '--id' && WINGET_ID_RE.test(a[2]) && a[3] === '-e';
      break;
    case 'rustup':
      valid = a.length === 3 && a[0] === 'component' && a[1] === 'add' && RUSTUP_COMP_RE.test(a[2]);
      break;
    case 'go':
      valid = a.length === 2 && a[0] === 'install' && GO_MOD_RE.test(a[1]);
      break;
    case 'brew':
      valid =
        (a.length === 2 && a[0] === 'install' && BREW_FORMULA_RE.test(a[1])) ||
        (a.length === 3 && a[0] === 'install' && a[1] === '--cask' && BREW_CASK_RE.test(a[2]));
      break;
    case 'flatpak':
      valid =
        (a.length === 3 && a[0] === 'install' && a[1] === 'flathub' && FLATPAK_ID_RE.test(a[2])) ||
        (a.length === 5 && a[0] === 'install' && a[1] === '--user' && a[2] === '-y' && a[3] === 'flathub' && FLATPAK_ID_RE.test(a[4]));
      break;
    default:
      valid = false;
  }
  if (!valid) fail(`${loc}: install action "${cmd} ${a.join(' ')}" violates strict install-only grammar`);
}

function checkPlatforms(platforms, loc, fail) {
  if (platforms === undefined) return;
  if (!Array.isArray(platforms) || platforms.length === 0 || platforms.length > 4) {
    fail(`${loc}: platforms must be a non-empty array of up to 4 values`);
    return;
  }
  for (const p of platforms) {
    if (!isString(p) || !ALLOWED_PLATFORMS.has(p)) fail(`${loc}: unsupported platform "${p}"`);
  }
}

export function validateKnowledgeDocument(doc, byteLength = 0, rawText = null) {
  const errors = [];
  const fail = (msg) => errors.push(msg);

  function checkHmVersionRange(range, loc) {
    if (range === undefined || range === null) return;
    if (!isPlainObject(range)) {
      fail(`${loc}: hmVersion must be an object`);
      return;
    }
    for (const key of Object.keys(range)) {
      if (key !== 'min' && key !== 'max') fail(`${loc}: unknown hmVersion key "${key}"`);
    }
    if (range.min !== undefined && range.min !== null) checkRegexString(range.min, SEMVER_RE, `${loc}.min`, 'semver', fail);
    if (range.max !== undefined && range.max !== null) checkRegexString(range.max, SEMVER_RE, `${loc}.max`, 'semver', fail);
  }

  function checkCapabilities(caps, loc) {
    if (caps === undefined) return;
    if (!Array.isArray(caps) || caps.length > 16) {
      fail(`${loc}: requiresCapabilities must be an array of up to 16 strings`);
      return;
    }
    caps.forEach((c, i) => checkRegexString(c, CAPABILITY_RE, `${loc}[${i}]`, 'capability id', fail));
  }

  function checkRelativePathTemplate(p, loc) {
    if (!checkSafeString(p, loc, fail, 200)) return;
    if (p.includes('\\')) fail(`${loc}: use forward slashes "/" in path templates`);
    const parts = p.split('/');
    if (!ALLOWED_PATH_ROOTS.has(parts[0]) || parts.length < 2) {
      fail(`${loc}: path template must start with an allowlisted root (${[...ALLOWED_PATH_ROOTS].join(', ')})`);
      return;
    }
    for (let i = 1; i < parts.length; i++) {
      const seg = parts[i];
      if (!seg || seg === '.' || seg === '..' || seg.includes('\0')) {
        fail(`${loc}: unsafe path segment "${seg}"`);
      }
    }
  }

  function checkHarnessFields(obj, loc) {
    if (obj.npmPackages !== undefined) {
      if (!Array.isArray(obj.npmPackages) || obj.npmPackages.length > 8) fail(`${loc}.npmPackages: must be an array of up to 8 package names`);
      else obj.npmPackages.forEach((p, idx) => checkRegexString(p, NPM_PKG_RE, `${loc}.npmPackages[${idx}]`, 'npm package', fail));
    }
    if (obj.brewCask !== undefined) checkRegexString(obj.brewCask, BREW_CASK_RE, `${loc}.brewCask`, 'brew cask', fail);
    if (obj.brewFormula !== undefined) checkRegexString(obj.brewFormula, BREW_FORMULA_RE, `${loc}.brewFormula`, 'brew formula', fail);
    if (obj.wingetId !== undefined) checkRegexString(obj.wingetId, WINGET_ID_RE, `${loc}.wingetId`, 'winget id', fail);
    if (obj.githubRepo !== undefined) checkRegexString(obj.githubRepo, REPO_RE, `${loc}.githubRepo`, 'owner/repo', fail);
    if (obj.homepage !== undefined) checkHttpsUrl(obj.homepage, `${loc}.homepage`, fail);
    for (const k of ['installWin', 'installMac', 'installLinux', 'defaultInstall']) {
      if (obj[k] !== undefined) checkInstallAction(obj[k], `${loc}.${k}`, fail);
    }
    if (obj.knownBrokenVersions !== undefined) {
      if (!Array.isArray(obj.knownBrokenVersions)) fail(`${loc}.knownBrokenVersions: must be an array`);
      else {
        obj.knownBrokenVersions.forEach((b, j) => {
          const bloc = `${loc}.knownBrokenVersions[${j}]`;
          if (!isPlainObject(b)) return fail(`${bloc}: must be an object`);
          checkSafeString(b.reason, `${bloc}.reason`, fail, 240);
          checkPlatforms(b.platforms, `${bloc}.platforms`, fail);
          if (b.fixedIn !== undefined) checkRegexString(b.fixedIn, SEMVER_RE, `${bloc}.fixedIn`, 'semver', fail);
          if (b.docsUrl !== undefined) checkHttpsUrl(b.docsUrl, `${bloc}.docsUrl`, fail);
        });
      }
    }
  }

  function checkDesktopFields(obj, loc) {
    if (obj.harnessId !== undefined && obj.harnessId !== null) checkRegexString(obj.harnessId, SAFE_ID_RE, `${loc}.harnessId`, 'harness id', fail);
    if (obj.appxNames !== undefined) {
      if (!Array.isArray(obj.appxNames) || obj.appxNames.length > 16) fail(`${loc}.appxNames: must be an array`);
      else obj.appxNames.forEach((n, idx) => checkSafeString(n, `${loc}.appxNames[${idx}]`, fail, 120));
    }
    if (obj.appxFamilyName !== undefined && obj.appxFamilyName !== null) {
      checkRegexString(obj.appxFamilyName, APPX_FAMILY_RE, `${loc}.appxFamilyName`, 'MSIX package family name', fail);
    }
    if (obj.macAppNames !== undefined) {
      if (!Array.isArray(obj.macAppNames) || obj.macAppNames.length > 16) fail(`${loc}.macAppNames: must be an array`);
      else obj.macAppNames.forEach((n, idx) => checkRegexString(n, MAC_APP_RE, `${loc}.macAppNames[${idx}]`, 'macOS .app name', fail));
    }
    if (obj.macBundleIds !== undefined) {
      if (!Array.isArray(obj.macBundleIds) || obj.macBundleIds.length > 16) fail(`${loc}.macBundleIds: must be an array`);
      else obj.macBundleIds.forEach((n, idx) => checkRegexString(n, MAC_BUNDLE_RE, `${loc}.macBundleIds[${idx}]`, 'macOS bundle id', fail));
    }
    if (obj.processNames !== undefined) {
      if (!Array.isArray(obj.processNames) || obj.processNames.length > 16) fail(`${loc}.processNames: must be an array`);
      else obj.processNames.forEach((n, idx) => checkSafeString(n, `${loc}.processNames[${idx}]`, fail, 80));
    }
    if (obj.relativeExePaths !== undefined) {
      if (!Array.isArray(obj.relativeExePaths) || obj.relativeExePaths.length > 16) fail(`${loc}.relativeExePaths: must be an array`);
      else obj.relativeExePaths.forEach((p, idx) => checkRelativePathTemplate(p, `${loc}.relativeExePaths[${idx}]`));
    }
  }

  function checkVersionOverrides(overrides, kind, loc) {
    if (overrides === undefined) return;
    if (!Array.isArray(overrides) || overrides.length > 16) {
      fail(`${loc}: versionOverrides must be an array of up to 16 entries`);
      return;
    }
    const allowedKeys = kind === 'harness' ? HARNESS_PATCH_KEYS : DESKTOP_PATCH_KEYS;
    overrides.forEach((ov, i) => {
      const oloc = `${loc}[${i}]`;
      if (!isPlainObject(ov)) return fail(`${oloc}: must be an object`);
      checkHmVersionRange(ov.hmVersion, `${oloc}.hmVersion`);
      checkCapabilities(ov.requiresCapabilities, `${oloc}.requiresCapabilities`);
      if (!isPlainObject(ov.patch)) return fail(`${oloc}.patch: must be an object`);
      for (const key of Object.keys(ov.patch)) {
        if (!allowedKeys.has(key)) fail(`${oloc}.patch.${key}: disallowed override key for ${kind}`);
      }
      if (kind === 'harness') checkHarnessFields(ov.patch, `${oloc}.patch`);
      else checkDesktopFields(ov.patch, `${oloc}.patch`);
    });
  }

  if (byteLength > MAX_KNOWLEDGE_BYTES) {
    fail(`knowledge.json exceeds ${MAX_KNOWLEDGE_BYTES} byte cap (${byteLength} bytes)`);
  }
  if (!isPlainObject(doc)) {
    fail('root must be a JSON object');
    return errors;
  }

  const secretHits = scanTextForSecretsOrInjection(rawText ?? JSON.stringify(doc));
  if (secretHits.length > 0) fail(`secret/injection scan failed: ${secretHits.join(', ')}`);

  walkSafety(doc, 'root', fail);
  if (doc.schemaVersion !== 1) fail(`schemaVersion must be 1 (got ${JSON.stringify(doc.schemaVersion)})`);
  checkRegexString(doc.dataVersion, DATA_VERSION_RE, 'dataVersion', 'YYYY.MM.DD[.N]', fail);
  checkIsoUtc(doc.updatedAt, 'updatedAt', fail);
  if (doc.minHmVersion !== null && doc.minHmVersion !== undefined) checkRegexString(doc.minHmVersion, SEMVER_RE, 'minHmVersion', 'semver', fail);
  if (doc.maxHmVersion !== null && doc.maxHmVersion !== undefined) checkRegexString(doc.maxHmVersion, SEMVER_RE, 'maxHmVersion', 'semver', fail);

  if (!Array.isArray(doc.harnesses)) fail('harnesses must be an array');
  else {
    doc.harnesses.forEach((h, i) => {
      const loc = `harnesses[${i}]`;
      if (!isPlainObject(h)) return fail(`${loc}: must be an object`);
      checkRegexString(h.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
      checkHmVersionRange(h.hmVersion, `${loc}.hmVersion`);
      checkCapabilities(h.requiresCapabilities, `${loc}.requiresCapabilities`);
      checkHarnessFields(h, loc);
      checkVersionOverrides(h.versionOverrides, 'harness', `${loc}.versionOverrides`);
    });
  }

  if (!Array.isArray(doc.desktopApps)) fail('desktopApps must be an array');
  else {
    doc.desktopApps.forEach((d, i) => {
      const loc = `desktopApps[${i}]`;
      if (!isPlainObject(d)) return fail(`${loc}: must be an object`);
      checkRegexString(d.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
      checkHmVersionRange(d.hmVersion, `${loc}.hmVersion`);
      checkCapabilities(d.requiresCapabilities, `${loc}.requiresCapabilities`);
      checkDesktopFields(d, loc);
      checkVersionOverrides(d.versionOverrides, 'desktopApp', `${loc}.versionOverrides`);
    });
  }

  if (!isPlainObject(doc.doctor)) fail('doctor must be an object');
  else {
    for (const k of ['advisories', 'authEnvVars', 'providerOverrideEnvVars', 'limits', 'deprecatedConfigKeys']) {
      if (!Array.isArray(doc.doctor[k])) fail(`doctor.${k} must be an array`);
    }
    if (Array.isArray(doc.doctor.authEnvVars)) {
      doc.doctor.authEnvVars.forEach((e, i) => {
        const loc = `doctor.authEnvVars[${i}]`;
        if (!isPlainObject(e)) return fail(`${loc}: must be an object`);
        checkRegexString(e.name, ENV_VAR_RE, `${loc}.name`, 'env var', fail);
        checkRegexString(e.harnessId, SAFE_ID_RE, `${loc}.harnessId`, 'harness id', fail);
        checkSafeString(e.label, `${loc}.label`, fail, 80);
        checkHmVersionRange(e.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(e.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.providerOverrideEnvVars)) {
      doc.doctor.providerOverrideEnvVars.forEach((e, i) => {
        const loc = `doctor.providerOverrideEnvVars[${i}]`;
        if (!isPlainObject(e)) return fail(`${loc}: must be an object`);
        checkRegexString(e.name, ENV_VAR_RE, `${loc}.name`, 'env var', fail);
        checkSafeString(e.label, `${loc}.label`, fail, 80);
        if (e.severity !== undefined && (!isString(e.severity) || !ALLOWED_SEVERITIES.has(e.severity))) fail(`${loc}.severity: invalid severity`);
        checkHmVersionRange(e.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(e.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.advisories)) {
      doc.doctor.advisories.forEach((a, i) => {
        const loc = `doctor.advisories[${i}]`;
        if (!isPlainObject(a)) return fail(`${loc}: must be an object`);
        checkRegexString(a.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
        checkSafeString(a.title, `${loc}.title`, fail, 160);
        checkSafeString(a.remediation, `${loc}.remediation`, fail, 360);
        if (a.severity !== undefined && (!isString(a.severity) || !ALLOWED_SEVERITIES.has(a.severity))) fail(`${loc}.severity: invalid severity`);
        if (a.docsUrl !== undefined) checkHttpsUrl(a.docsUrl, `${loc}.docsUrl`, fail);
        checkPlatforms(a.platforms, `${loc}.platforms`, fail);
        checkHmVersionRange(a.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(a.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.limits)) {
      doc.doctor.limits.forEach((l, i) => {
        const loc = `doctor.limits[${i}]`;
        if (!isPlainObject(l)) return fail(`${loc}: must be an object`);
        checkRegexString(l.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
        if (typeof l.warnThreshold !== 'number' || !Number.isFinite(l.warnThreshold) || l.warnThreshold <= 0) {
          fail(`${loc}.warnThreshold: must be a positive number`);
        }
        checkHmVersionRange(l.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(l.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.deprecatedConfigKeys)) {
      doc.doctor.deprecatedConfigKeys.forEach((d, i) => {
        const loc = `doctor.deprecatedConfigKeys[${i}]`;
        if (!isPlainObject(d)) return fail(`${loc}: must be an object`);
        checkRegexString(d.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
        checkRegexString(d.harnessId, SAFE_ID_RE, `${loc}.harnessId`, 'harness id', fail);
        checkRegexString(d.keyPath, KEY_PATH_RE, `${loc}.keyPath`, 'config key path', fail);
        if (d.replacement !== undefined) checkSafeString(d.replacement, `${loc}.replacement`, fail, 160);
        if (d.docsUrl !== undefined) checkHttpsUrl(d.docsUrl, `${loc}.docsUrl`, fail);
        checkHmVersionRange(d.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(d.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
  }

  if (!Array.isArray(doc.deprecations)) fail('deprecations must be an array');
  else {
    doc.deprecations.forEach((dep, i) => {
      const loc = `deprecations[${i}]`;
      if (!isPlainObject(dep)) return fail(`${loc}: must be an object`);
      checkRegexString(dep.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
      checkSafeString(dep.message, `${loc}.message`, fail, 280);
      if (dep.docsUrl !== undefined) checkHttpsUrl(dep.docsUrl, `${loc}.docsUrl`, fail);
      checkHmVersionRange(dep.hmVersion, `${loc}.hmVersion`);
      checkCapabilities(dep.requiresCapabilities, `${loc}.requiresCapabilities`);
    });
  }

  if (!Array.isArray(doc.runtimeRequirements)) fail('runtimeRequirements must be an array');
  else {
    doc.runtimeRequirements.forEach((r, i) => {
      const loc = `runtimeRequirements[${i}]`;
      if (!isPlainObject(r)) return fail(`${loc}: must be an object`);
      checkRegexString(r.id, SAFE_ID_RE, `${loc}.id`, 'id', fail);
      checkRegexString(r.minVersion, SEMVER_RE, `${loc}.minVersion`, 'semver', fail);
      checkPlatforms(r.platforms, `${loc}.platforms`, fail);
      checkHmVersionRange(r.hmVersion, `${loc}.hmVersion`);
      checkCapabilities(r.requiresCapabilities, `${loc}.requiresCapabilities`);
    });
  }

  return errors;
}

export function validateRegistryDocument(doc, byteLength = 0, rawText = null) {
  const errors = [];
  const fail = (msg) => errors.push(msg);

  if (byteLength > MAX_REGISTRY_BYTES) {
    fail(`registry.json exceeds ${MAX_REGISTRY_BYTES} byte cap (${byteLength} bytes)`);
  }
  if (!isPlainObject(doc)) {
    fail('root must be a JSON object');
    return errors;
  }

  const secretHits = scanTextForSecretsOrInjection(rawText ?? JSON.stringify(doc));
  if (secretHits.length > 0) fail(`secret/injection scan failed: ${secretHits.join(', ')}`);

  walkSafety(doc, 'root', fail);

  if (doc.schemaVersion !== 2) fail(`schemaVersion must be 2 (got ${JSON.stringify(doc.schemaVersion)})`);
  checkRegexString(doc.dataVersion, DATA_VERSION_RE, 'dataVersion', 'YYYY.MM.DD[.N]', fail);
  checkCalendarDate(doc.updatedAt, 'updatedAt', fail);

  const seenGlobalIds = new Set();
  let totalEntries = 0;

  for (const cat of REGISTRY_CATEGORIES) {
    if (!Array.isArray(doc[cat])) {
      fail(`${cat}: must be an array`);
      continue;
    }
    doc[cat].forEach((entry, i) => {
      const loc = `${cat}[${i}]`;
      if (!isPlainObject(entry)) {
        fail(`${loc}: must be an object`);
        return;
      }
      totalEntries += 1;
      if (checkRegexString(entry.id, SAFE_ID_RE, `${loc}.id`, 'id', fail)) {
        if (seenGlobalIds.has(entry.id)) fail(`${loc}.id: duplicate catalog id "${entry.id}"`);
        seenGlobalIds.add(entry.id);
      }
      checkSafeString(entry.name, `${loc}.name`, fail, 120);
      if (entry.description !== undefined) checkSafeString(entry.description, `${loc}.description`, fail, 360);
      if (entry.homepage !== undefined && entry.homepage !== null) checkHttpsUrl(entry.homepage, `${loc}.homepage`, fail);
      if (entry.url !== undefined && entry.url !== null) checkHttpsUrl(entry.url, `${loc}.url`, fail);
      if (entry.docsUrl !== undefined && entry.docsUrl !== null) checkHttpsUrl(entry.docsUrl, `${loc}.docsUrl`, fail);
      if (entry.githubRepo !== undefined && entry.githubRepo !== null) {
        const parsed = parseSafeSkillRepo(entry.githubRepo);
        if (!parsed || parsed.skill) fail(`${loc}.githubRepo: invalid owner/repo "${entry.githubRepo}"`);
      }
      if (entry.skillRepo !== undefined && entry.skillRepo !== null) {
        if (!parseSafeSkillRepo(entry.skillRepo)) fail(`${loc}.skillRepo: invalid skillRepo "${entry.skillRepo}"`);
      }
      if (entry.skillSelector !== undefined && entry.skillSelector !== null) {
        if (!parseSafeSkillSelector(entry.skillSelector)) fail(`${loc}.skillSelector: invalid skillSelector "${entry.skillSelector}"`);
      }
      if (Object.hasOwn(entry, 'serverInstall')) {
        fail(`${loc}.serverInstall: free-form shell installation pipelines are forbidden; use structured install actions or docsUrl`);
      }
      for (const actionKey of ['install', 'installWin', 'installMac', 'installLinux', 'installUnix', 'defaultInstall']) {
        if (entry[actionKey] !== undefined && entry[actionKey] !== null) {
          checkInstallAction(entry[actionKey], `${loc}.${actionKey}`, fail);
        }
      }
      if (entry.platforms !== undefined) checkPlatforms(entry.platforms, `${loc}.platforms`, fail);
      if (entry.manualPlatforms !== undefined) checkPlatforms(entry.manualPlatforms, `${loc}.manualPlatforms`, fail);
      if (entry.manualDownloadPlatforms !== undefined) checkPlatforms(entry.manualDownloadPlatforms, `${loc}.manualDownloadPlatforms`, fail);
      if (entry.stars !== undefined && entry.stars !== null) {
        if (!Number.isInteger(entry.stars) || entry.stars < 0) fail(`${loc}.stars: must be a non-negative integer`);
      }
      for (const deltaKey of ['starDelta7d', 'starDelta30d']) {
        if (entry[deltaKey] !== undefined && entry[deltaKey] !== null) {
          if (!Number.isInteger(entry[deltaKey])) fail(`${loc}.${deltaKey}: must be an integer`);
        }
      }
      for (const dateKey of ['addedAt', 'lastPushedAt']) {
        if (entry[dateKey] !== undefined && entry[dateKey] !== null) {
          checkCalendarDate(entry[dateKey], `${loc}.${dateKey}`, fail);
        }
      }
      if (entry.archived !== undefined && typeof entry.archived !== 'boolean') {
        fail(`${loc}.archived: must be a boolean`);
      }
    });
  }

  if (totalEntries === 0) fail('registry.json must contain at least one catalog entry');
  return errors;
}

export function validateHistoryDocument(doc, byteLength = 0, rawText = null) {
  const errors = [];
  const fail = (msg) => errors.push(msg);

  if (byteLength > MAX_HISTORY_BYTES) {
    fail(`history.json exceeds ${MAX_HISTORY_BYTES} byte cap (${byteLength} bytes)`);
  }
  if (!isPlainObject(doc)) {
    fail('root must be a JSON object');
    return errors;
  }

  const secretHits = scanTextForSecretsOrInjection(rawText ?? JSON.stringify(doc));
  if (secretHits.length > 0) fail(`secret/injection scan failed: ${secretHits.join(', ')}`);

  walkSafety(doc, 'root', fail);

  if (doc.schemaVersion !== 1) fail(`schemaVersion must be 1 (got ${JSON.stringify(doc.schemaVersion)})`);
  checkRegexString(doc.dataVersion, DATA_VERSION_RE, 'dataVersion', 'YYYY.MM.DD[.N]', fail);
  checkIsoUtc(doc.updatedAt, 'updatedAt', fail);

  if (!Array.isArray(doc.snapshots) || doc.snapshots.length === 0) {
    fail('snapshots: must be a non-empty array');
    return errors;
  }

  let prevDate = '';
  doc.snapshots.forEach((snap, i) => {
    const loc = `snapshots[${i}]`;
    if (!isPlainObject(snap)) return fail(`${loc}: must be an object`);
    if (checkCalendarDate(snap.date, `${loc}.date`, fail)) {
      if (prevDate && snap.date <= prevDate) {
        fail(`${loc}.date: snapshots must be strictly ascending (${snap.date} <= ${prevDate})`);
      }
      prevDate = snap.date;
    }
    if (!isPlainObject(snap.stars)) {
      fail(`${loc}.stars: must be an object`);
      return;
    }
    for (const [id, count] of Object.entries(snap.stars)) {
      if (!SAFE_ID_RE.test(id)) fail(`${loc}.stars.${id}: invalid catalog id`);
      if (!Number.isInteger(count) || count < 0) fail(`${loc}.stars.${id}: star count must be a non-negative integer`);
    }
  });

  return errors;
}

export function validateFeedDocument(doc, byteLength = 0, expectedFeedId = null, rawText = null) {
  const errors = [];
  if (byteLength > MAX_FEED_BYTES) {
    errors.push(`feed exceeds ${MAX_FEED_BYTES} byte cap (${byteLength} bytes)`);
  }
  const secretHits = scanTextForSecretsOrInjection(rawText ?? JSON.stringify(doc));
  if (secretHits.length > 0) {
    errors.push(`secret/injection scan failed: ${secretHits.join(', ')}`);
  }
  const res = validateFeedPayload(doc, { requireBuiltinFeedId: true });
  if (!res.ok) errors.push(...res.errors);
  if (expectedFeedId && doc?.feedId !== expectedFeedId) {
    errors.push(`feedId "${doc?.feedId}" does not match filename "${expectedFeedId}.json"`);
  }
  return errors;
}

export function validateManifestDocument(doc, repoRoot, byteLength = 0, rawText = null) {
  const errors = [];
  const fail = (msg) => errors.push(msg);

  if (byteLength > MAX_MANIFEST_BYTES) {
    fail(`manifest.json exceeds ${MAX_MANIFEST_BYTES} byte cap (${byteLength} bytes)`);
  }
  if (!isPlainObject(doc)) {
    fail('root must be a JSON object');
    return errors;
  }

  const secretHits = scanTextForSecretsOrInjection(rawText ?? JSON.stringify(doc));
  if (secretHits.length > 0) fail(`secret/injection scan failed: ${secretHits.join(', ')}`);

  walkSafety(doc, 'root', fail);

  if (doc.schemaVersion !== 1) fail(`schemaVersion must be 1 (got ${JSON.stringify(doc.schemaVersion)})`);
  checkRegexString(doc.dataVersion, DATA_VERSION_RE, 'dataVersion', 'YYYY.MM.DD[.N]', fail);
  checkIsoUtc(doc.updatedAt, 'updatedAt', fail);
  if (doc.minHmVersion !== undefined && doc.minHmVersion !== null) {
    checkRegexString(doc.minHmVersion, SEMVER_RE, 'minHmVersion', 'semver', fail);
  }

  if (!isPlainObject(doc.files)) {
    fail('files must be an object');
    return errors;
  }

  const actualKeys = Object.keys(doc.files).sort();
  if (actualKeys.length !== EXPECTED_DATA_FILES.length || actualKeys.some((k, idx) => k !== EXPECTED_DATA_FILES[idx])) {
    fail(`files keys mismatch: expected [${EXPECTED_DATA_FILES.join(', ')}], got [${actualKeys.join(', ')}]`);
  }

  for (const relPath of EXPECTED_DATA_FILES) {
    const entry = doc.files[relPath];
    const loc = `files["${relPath}"]`;
    if (!isPlainObject(entry)) {
      fail(`${loc}: missing or non-object entry`);
      continue;
    }
    if (!Number.isInteger(entry.schemaVersion) || entry.schemaVersion < 1) {
      fail(`${loc}.schemaVersion: must be a positive integer`);
    }
    checkRegexString(entry.dataVersion, DATA_VERSION_RE, `${loc}.dataVersion`, 'YYYY.MM.DD[.N]', fail);
    if (relPath === 'registry.json') checkCalendarDate(entry.updatedAt, `${loc}.updatedAt`, fail);
    else checkIsoUtc(entry.updatedAt, `${loc}.updatedAt`, fail);
    if (!Number.isInteger(entry.bytes) || entry.bytes <= 0) fail(`${loc}.bytes: must be a positive integer`);
    checkRegexString(entry.sha256, SHA256_HEX_RE, `${loc}.sha256`, '64-char lowercase hex sha256', fail);

    const absPath = path.join(repoRoot, ...relPath.split('/'));
    if (!fs.existsSync(absPath)) {
      fail(`${loc}: referenced file does not exist on disk`);
      continue;
    }
    const rawBuf = fs.readFileSync(absPath);
    const actualSha = crypto.createHash('sha256').update(rawBuf).digest('hex');
    if (entry.bytes !== rawBuf.byteLength) {
      fail(`${loc}.bytes: manifest says ${entry.bytes}, disk has ${rawBuf.byteLength}`);
    }
    if (entry.sha256 !== actualSha) {
      fail(`${loc}.sha256: manifest digest drifted from disk (run: npm run manifest)`);
    }
    try {
      const parsed = JSON.parse(rawBuf.toString('utf8'));
      if (parsed.schemaVersion !== entry.schemaVersion) {
        fail(`${loc}.schemaVersion: manifest says ${entry.schemaVersion}, file has ${parsed.schemaVersion}`);
      }
      if (parsed.updatedAt !== entry.updatedAt) {
        fail(`${loc}.updatedAt: manifest says "${entry.updatedAt}", file has "${parsed.updatedAt}"`);
      }
      if (parsed.dataVersion !== undefined && parsed.dataVersion !== entry.dataVersion) {
        fail(`${loc}.dataVersion: manifest says "${entry.dataVersion}", file has "${parsed.dataVersion}"`);
      }
    } catch (err) {
      fail(`${loc}: failed to parse JSON on disk: ${err.message}`);
    }
  }

  return errors;
}

function readJsonFile(absPath) {
  const rawBuf = fs.readFileSync(absPath);
  const rawText = rawBuf.toString('utf8');
  const doc = JSON.parse(rawText);
  return { rawBuf, rawText, doc };
}

export function validateRepo(repoRoot = REPO_ROOT) {
  const results = [];
  let totalErrors = 0;

  const runCheck = (relPath, validator) => {
    const absPath = path.join(repoRoot, ...relPath.split('/'));
    if (!fs.existsSync(absPath)) {
      results.push({ file: relPath, ok: false, errors: [`Missing required file ${relPath}`] });
      totalErrors += 1;
      return null;
    }
    let loaded;
    try {
      loaded = readJsonFile(absPath);
    } catch (err) {
      results.push({ file: relPath, ok: false, errors: [`Invalid JSON: ${err.message}`] });
      totalErrors += 1;
      return null;
    }
    const errs = validator(loaded.doc, loaded.rawBuf.byteLength, loaded.rawText);
    results.push({
      file: relPath,
      ok: errs.length === 0,
      bytes: loaded.rawBuf.byteLength,
      schemaVersion: loaded.doc?.schemaVersion,
      dataVersion: loaded.doc?.dataVersion,
      errors: errs,
    });
    totalErrors += errs.length;
    return loaded.doc;
  };

  runCheck('knowledge.json', (doc, bytes, text) => validateKnowledgeDocument(doc, bytes, text));
  runCheck('registry.json', (doc, bytes, text) => validateRegistryDocument(doc, bytes, text));
  runCheck('history.json', (doc, bytes, text) => validateHistoryDocument(doc, bytes, text));
  for (const feedId of BUILTIN_FEED_IDS) {
    runCheck(`feeds/${feedId}.json`, (doc, bytes, text) => validateFeedDocument(doc, bytes, feedId, text));
  }
  runCheck('manifest.json', (doc, bytes, text) => validateManifestDocument(doc, repoRoot, bytes, text));

  // Reject unexpected extra JSON files in feeds/
  const feedsDir = path.join(repoRoot, 'feeds');
  if (fs.existsSync(feedsDir)) {
    const allowedFeeds = new Set(BUILTIN_FEED_IDS.map((id) => `${id}.json`));
    for (const name of fs.readdirSync(feedsDir)) {
      if (!allowedFeeds.has(name)) {
        results.push({ file: `feeds/${name}`, ok: false, errors: [`Unexpected file in feeds/: ${name}`] });
        totalErrors += 1;
      }
    }
  }

  return { ok: totalErrors === 0, totalErrors, results };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const report = validateRepo(REPO_ROOT);
  if (!report.ok) {
    console.error(`harness-mgr-data validation FAILED (${report.totalErrors} error(s)):`);
    for (const r of report.results) {
      if (!r.ok) {
        console.error(`  ${r.file}:`);
        for (const err of r.errors) console.error(`    - ${err}`);
      }
    }
    process.exit(1);
  }
  for (const r of report.results) {
    const dv = r.dataVersion ? `, dataVersion=${r.dataVersion}` : '';
    console.log(`OK  ${r.file} (${r.bytes} bytes, schemaVersion=${r.schemaVersion}${dv})`);
  }
}
