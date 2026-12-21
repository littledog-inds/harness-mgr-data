// Strictly validate GitHub owner/repo (and optional @skillId) identifiers.
// Zero runtime npm dependencies; Node built-ins only.

const CTRL_CHAR_RE = /[\x00-\x1f\x7f\x80-\x9f]/;
const SAFE_SKILL_SELECTOR_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_REPO_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const SAFE_REPO_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/;
const WINDOWS_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;

export function parseSafeSkillSelector(raw) {
  if (typeof raw !== 'string' || CTRL_CHAR_RE.test(raw)) return null;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > 64 ||
    trimmed.startsWith('-') ||
    trimmed.endsWith('.') ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    !SAFE_SKILL_SELECTOR_RE.test(trimmed) ||
    WINDOWS_RESERVED_RE.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

export function parseSafeSkillRepo(raw) {
  if (typeof raw !== 'string' || CTRL_CHAR_RE.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 160) return null;
  if (trimmed.includes('\\') || trimmed.includes('..')) return null;

  let repoPart = trimmed;
  let skill = null;
  const atIdx = trimmed.indexOf('@');
  if (atIdx !== -1) {
    if (trimmed.indexOf('@', atIdx + 1) !== -1) return null;
    repoPart = trimmed.slice(0, atIdx);
    skill = parseSafeSkillSelector(trimmed.slice(atIdx + 1));
    if (!skill) return null;
  }

  if (!repoPart || repoPart.length > 96) return null;

  const parts = repoPart.split('/');
  if (parts.length !== 2) return null;
  const owner = parts[0];
  let repo = parts[1];
  if (!owner || !repo) return null;
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..') return null;
  if (!SAFE_REPO_SEGMENT_RE.test(owner) || !SAFE_REPO_SEGMENT_RE.test(repo)) return null;
  if (owner.endsWith('.') || repo.endsWith('.')) return null;

  if (/\.git$/i.test(repo)) {
    repo = repo.slice(0, -4);
    if (
      !repo ||
      repo === '.' ||
      repo === '..' ||
      !SAFE_REPO_SEGMENT_RE.test(repo) ||
      repo.endsWith('.') ||
      /\.git$/i.test(repo)
    ) {
      return null;
    }
  }

  const slug = `${owner}/${repo}`;
  if (!SAFE_REPO_RE.test(slug)) return null;
  return skill
    ? { owner, repo, slug, skill, url: `https://github.com/${slug}` }
    : { owner, repo, slug, url: `https://github.com/${slug}` };
}
