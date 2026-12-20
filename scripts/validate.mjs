#!/usr/bin/env node
// Strict zero-dependency validator for littledog-inds/harness-mgr-data/knowledge.json.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KNOWLEDGE_PATH = path.resolve(__dirname, '..', 'knowledge.json');

const MAX_BYTES = 512 * 1024;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const DATA_VERSION_RE = /^\d{4}\.\d{2}\.\d{2}(?:\.\d+)?$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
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
const KEY_PATH_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const CTRL_RE = /[\x00-\x1f\x7f\x80-\x9f]/;
const ALLOWED_PLATFORMS = new Set(['win32', 'darwin', 'linux', 'wsl']);
const ALLOWED_PATH_ROOTS = new Set(['$HOME', '$APPDATA', '$LOCALAPPDATA', '$PROGRAMFILES', '$XDG_CONFIG_HOME']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_SEVERITIES = new Set(['info', 'warn', 'error']);

const HARNESS_PATCH_KEYS = new Set([
  'npmPackages', 'brewCask', 'brewFormula', 'wingetId', 'githubRepo', 'homepage',
  'installWin', 'installMac', 'installLinux', 'defaultInstall', 'knownBrokenVersions',
]);
const DESKTOP_PATCH_KEYS = new Set([
  'harnessId', 'appxNames', 'macAppNames', 'macBundleIds', 'relativeExePaths', 'processNames',
]);

export function validateKnowledgeDocument(doc, byteLength = 0) {
  const errors = [];
  const fail = (msg) => errors.push(msg);

  const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  const isString = (v) => typeof v === 'string';

  function walkSafety(node, loc) {
    if (typeof node === 'string') {
      if (CTRL_RE.test(node)) fail(`${loc}: contains control/ANSI characters`);
      return;
    }
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      node.forEach((item, i) => walkSafety(item, `${loc}[${i}]`));
      return;
    }
    for (const key of Object.keys(node)) {
      if (FORBIDDEN_KEYS.has(key)) fail(`${loc}: forbidden key "${key}"`);
      walkSafety(node[key], `${loc}.${key}`);
    }
  }

  function checkSafeString(val, loc, maxLen = 240) {
    if (!isString(val) || !val.trim()) {
      fail(`${loc}: must be a non-empty string`);
      return false;
    }
    if (val.length > maxLen) fail(`${loc}: exceeds max length ${maxLen}`);
    return true;
  }

  function checkRegexString(val, re, loc, label) {
    if (!isString(val) || !re.test(val)) {
      fail(`${loc}: invalid ${label}`);
      return false;
    }
    return true;
  }

  function checkHttpsUrl(val, loc) {
    if (!checkSafeString(val, loc, 512)) return;
    let parsed;
    try {
      parsed = new URL(val);
    } catch {
      fail(`${loc}: invalid URL`);
      return;
    }
    if (parsed.protocol !== 'https:') fail(`${loc}: URL must use https:`);
  }

  function checkIsoUtc(val, loc) {
    if (!isString(val) || !ISO_UTC_RE.test(val)) {
      fail(`${loc}: must be ISO-8601 UTC YYYY-MM-DDTHH:MM:SSZ`);
      return;
    }
    const parsed = new Date(val);
    if (Number.isNaN(parsed.getTime()) || parsed.toISOString().replace(/\.000Z$/, 'Z') !== val) {
      fail(`${loc}: invalid UTC calendar timestamp "${val}"`);
    }
  }

  function checkHmVersionRange(range, loc) {
    if (range === undefined || range === null) return;
    if (!isPlainObject(range)) {
      fail(`${loc}: hmVersion must be an object`);
      return;
    }
    for (const key of Object.keys(range)) {
      if (key !== 'min' && key !== 'max') fail(`${loc}: unknown hmVersion key "${key}"`);
    }
    if (range.min !== undefined && range.min !== null) checkRegexString(range.min, SEMVER_RE, `${loc}.min`, 'semver');
    if (range.max !== undefined && range.max !== null) checkRegexString(range.max, SEMVER_RE, `${loc}.max`, 'semver');
  }

  function checkCapabilities(caps, loc) {
    if (caps === undefined) return;
    if (!Array.isArray(caps) || caps.length > 16) {
      fail(`${loc}: requiresCapabilities must be an array of up to 16 strings`);
      return;
    }
    caps.forEach((c, i) => checkRegexString(c, CAPABILITY_RE, `${loc}[${i}]`, 'capability id'));
  }

  function checkPlatforms(platforms, loc) {
    if (platforms === undefined) return;
    if (!Array.isArray(platforms) || platforms.length === 0 || platforms.length > 4) {
      fail(`${loc}: platforms must be a non-empty array of up to 4 values`);
      return;
    }
    for (const p of platforms) {
      if (!isString(p) || !ALLOWED_PLATFORMS.has(p)) fail(`${loc}: unsupported platform "${p}"`);
    }
  }

  function checkRelativePathTemplate(p, loc) {
    if (!checkSafeString(p, loc, 200)) return;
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

  function checkInstallAction(action, loc) {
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
        valid = a.length === 3 && a[0] === 'install' && a[1] === '-g' && NPM_PKG_RE.test(a[2]);
        break;
      case 'uv':
        valid = a.length === 3 && a[0] === 'tool' && a[1] === 'install' && UV_PKG_RE.test(a[2]);
        break;
      case 'cargo':
        valid = a.length === 2 && a[0] === 'install' && CARGO_CRATE_RE.test(a[1]);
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
        valid = a.length === 3 && a[0] === 'install' && a[1] === 'flathub' && FLATPAK_ID_RE.test(a[2]);
        break;
      default:
        valid = false;
    }
    if (!valid) fail(`${loc}: install action "${cmd} ${a.join(' ')}" violates strict install-only grammar`);
  }

  function checkHarnessFields(obj, loc) {
    if (obj.npmPackages !== undefined) {
      if (!Array.isArray(obj.npmPackages) || obj.npmPackages.length > 8) fail(`${loc}.npmPackages: must be an array of up to 8 package names`);
      else obj.npmPackages.forEach((p, idx) => checkRegexString(p, NPM_PKG_RE, `${loc}.npmPackages[${idx}]`, 'npm package'));
    }
    if (obj.brewCask !== undefined) checkRegexString(obj.brewCask, BREW_CASK_RE, `${loc}.brewCask`, 'brew cask');
    if (obj.brewFormula !== undefined) checkRegexString(obj.brewFormula, BREW_FORMULA_RE, `${loc}.brewFormula`, 'brew formula');
    if (obj.wingetId !== undefined) checkRegexString(obj.wingetId, WINGET_ID_RE, `${loc}.wingetId`, 'winget id');
    if (obj.githubRepo !== undefined) checkRegexString(obj.githubRepo, REPO_RE, `${loc}.githubRepo`, 'owner/repo');
    if (obj.homepage !== undefined) checkHttpsUrl(obj.homepage, `${loc}.homepage`);
    for (const k of ['installWin', 'installMac', 'installLinux', 'defaultInstall']) {
      if (obj[k] !== undefined) checkInstallAction(obj[k], `${loc}.${k}`);
    }
    if (obj.knownBrokenVersions !== undefined) {
      if (!Array.isArray(obj.knownBrokenVersions)) fail(`${loc}.knownBrokenVersions: must be an array`);
      else {
        obj.knownBrokenVersions.forEach((b, j) => {
          const bloc = `${loc}.knownBrokenVersions[${j}]`;
          if (!isPlainObject(b)) return fail(`${bloc}: must be an object`);
          checkSafeString(b.reason, `${bloc}.reason`, 240);
          checkPlatforms(b.platforms, `${bloc}.platforms`);
          if (b.fixedIn !== undefined) checkRegexString(b.fixedIn, SEMVER_RE, `${bloc}.fixedIn`, 'semver');
          if (b.docsUrl !== undefined) checkHttpsUrl(b.docsUrl, `${bloc}.docsUrl`);
        });
      }
    }
  }

  function checkDesktopFields(obj, loc) {
    if (obj.harnessId !== undefined && obj.harnessId !== null) checkRegexString(obj.harnessId, SAFE_ID_RE, `${loc}.harnessId`, 'harness id');
    if (obj.appxNames !== undefined) {
      if (!Array.isArray(obj.appxNames) || obj.appxNames.length > 16) fail(`${loc}.appxNames: must be an array`);
      else obj.appxNames.forEach((n, idx) => checkSafeString(n, `${loc}.appxNames[${idx}]`, 120));
    }
    if (obj.macAppNames !== undefined) {
      if (!Array.isArray(obj.macAppNames) || obj.macAppNames.length > 16) fail(`${loc}.macAppNames: must be an array`);
      else obj.macAppNames.forEach((n, idx) => checkRegexString(n, MAC_APP_RE, `${loc}.macAppNames[${idx}]`, 'macOS .app name'));
    }
    if (obj.macBundleIds !== undefined) {
      if (!Array.isArray(obj.macBundleIds) || obj.macBundleIds.length > 16) fail(`${loc}.macBundleIds: must be an array`);
      else obj.macBundleIds.forEach((n, idx) => checkRegexString(n, MAC_BUNDLE_RE, `${loc}.macBundleIds[${idx}]`, 'macOS bundle id'));
    }
    if (obj.processNames !== undefined) {
      if (!Array.isArray(obj.processNames) || obj.processNames.length > 16) fail(`${loc}.processNames: must be an array`);
      else obj.processNames.forEach((n, idx) => checkSafeString(n, `${loc}.processNames[${idx}]`, 80));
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

  if (byteLength > MAX_BYTES) {
    fail(`knowledge.json exceeds ${MAX_BYTES} byte cap (${byteLength} bytes)`);
  }
  if (!isPlainObject(doc)) {
    fail('root must be a JSON object');
    return errors;
  }

  walkSafety(doc, 'root');
  if (doc.schemaVersion !== 1) fail(`schemaVersion must be 1 (got ${JSON.stringify(doc.schemaVersion)})`);
  checkRegexString(doc.dataVersion, DATA_VERSION_RE, 'dataVersion', 'YYYY.MM.DD[.N]');
  checkIsoUtc(doc.updatedAt, 'updatedAt');
  if (doc.minHmVersion !== null && doc.minHmVersion !== undefined) checkRegexString(doc.minHmVersion, SEMVER_RE, 'minHmVersion', 'semver');
  if (doc.maxHmVersion !== null && doc.maxHmVersion !== undefined) checkRegexString(doc.maxHmVersion, SEMVER_RE, 'maxHmVersion', 'semver');

  if (!Array.isArray(doc.harnesses)) fail('harnesses must be an array');
  else {
    doc.harnesses.forEach((h, i) => {
      const loc = `harnesses[${i}]`;
      if (!isPlainObject(h)) return fail(`${loc}: must be an object`);
      checkRegexString(h.id, SAFE_ID_RE, `${loc}.id`, 'id');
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
      checkRegexString(d.id, SAFE_ID_RE, `${loc}.id`, 'id');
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
        checkRegexString(e.name, ENV_VAR_RE, `${loc}.name`, 'env var');
        checkRegexString(e.harnessId, SAFE_ID_RE, `${loc}.harnessId`, 'harness id');
        checkSafeString(e.label, `${loc}.label`, 80);
        checkHmVersionRange(e.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(e.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.providerOverrideEnvVars)) {
      doc.doctor.providerOverrideEnvVars.forEach((e, i) => {
        const loc = `doctor.providerOverrideEnvVars[${i}]`;
        if (!isPlainObject(e)) return fail(`${loc}: must be an object`);
        checkRegexString(e.name, ENV_VAR_RE, `${loc}.name`, 'env var');
        checkSafeString(e.label, `${loc}.label`, 80);
        if (e.severity !== undefined && (!isString(e.severity) || !ALLOWED_SEVERITIES.has(e.severity))) fail(`${loc}.severity: invalid severity`);
        checkHmVersionRange(e.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(e.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.advisories)) {
      doc.doctor.advisories.forEach((a, i) => {
        const loc = `doctor.advisories[${i}]`;
        if (!isPlainObject(a)) return fail(`${loc}: must be an object`);
        checkRegexString(a.id, SAFE_ID_RE, `${loc}.id`, 'id');
        checkSafeString(a.title, `${loc}.title`, 160);
        checkSafeString(a.remediation, `${loc}.remediation`, 360);
        if (a.severity !== undefined && (!isString(a.severity) || !ALLOWED_SEVERITIES.has(a.severity))) fail(`${loc}.severity: invalid severity`);
        if (a.docsUrl !== undefined) checkHttpsUrl(a.docsUrl, `${loc}.docsUrl`);
        checkPlatforms(a.platforms, `${loc}.platforms`);
        checkHmVersionRange(a.hmVersion, `${loc}.hmVersion`);
        checkCapabilities(a.requiresCapabilities, `${loc}.requiresCapabilities`);
      });
    }
    if (Array.isArray(doc.doctor.limits)) {
      doc.doctor.limits.forEach((l, i) => {
        const loc = `doctor.limits[${i}]`;
        if (!isPlainObject(l)) return fail(`${loc}: must be an object`);
        checkRegexString(l.id, SAFE_ID_RE, `${loc}.id`, 'id');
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
        checkRegexString(d.id, SAFE_ID_RE, `${loc}.id`, 'id');
        checkRegexString(d.harnessId, SAFE_ID_RE, `${loc}.harnessId`, 'harness id');
        checkRegexString(d.keyPath, KEY_PATH_RE, `${loc}.keyPath`, 'config key path');
        if (d.replacement !== undefined) checkSafeString(d.replacement, `${loc}.replacement`, 160);
        if (d.docsUrl !== undefined) checkHttpsUrl(d.docsUrl, `${loc}.docsUrl`);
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
      checkRegexString(dep.id, SAFE_ID_RE, `${loc}.id`, 'id');
      checkSafeString(dep.message, `${loc}.message`, 280);
      if (dep.docsUrl !== undefined) checkHttpsUrl(dep.docsUrl, `${loc}.docsUrl`);
      checkHmVersionRange(dep.hmVersion, `${loc}.hmVersion`);
      checkCapabilities(dep.requiresCapabilities, `${loc}.requiresCapabilities`);
    });
  }

  if (!Array.isArray(doc.runtimeRequirements)) fail('runtimeRequirements must be an array');
  else {
    doc.runtimeRequirements.forEach((r, i) => {
      const loc = `runtimeRequirements[${i}]`;
      if (!isPlainObject(r)) return fail(`${loc}: must be an object`);
      checkRegexString(r.id, SAFE_ID_RE, `${loc}.id`, 'id');
      checkRegexString(r.minVersion, SEMVER_RE, `${loc}.minVersion`, 'semver');
      checkPlatforms(r.platforms, `${loc}.platforms`);
      checkHmVersionRange(r.hmVersion, `${loc}.hmVersion`);
      checkCapabilities(r.requiresCapabilities, `${loc}.requiresCapabilities`);
    });
  }

  return errors;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const raw = fs.readFileSync(KNOWLEDGE_PATH);
  let doc;
  try {
    doc = JSON.parse(raw.toString('utf8'));
  } catch (err) {
    console.error(`knowledge.json is not valid JSON: ${err.message}`);
    process.exit(1);
  }
  const errors = validateKnowledgeDocument(doc, raw.byteLength);
  if (errors.length > 0) {
    console.error(`knowledge.json validation FAILED (${errors.length} error(s)):`);
    for (const err of errors) console.error(`  - ${err}`);
    process.exit(1);
  }
  console.log(`knowledge.json validation OK (${raw.byteLength} bytes, dataVersion=${doc.dataVersion}, schemaVersion=${doc.schemaVersion})`);
}
