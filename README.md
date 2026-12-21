# harness-mgr-data

Fast-updating, strictly declarative data repository for [Harness Manager (`hm`)](https://github.com/littledog-inds/harness-mgr).

## Published Files

All files are served directly from `main` via `https://raw.githubusercontent.com/littledog-inds/harness-mgr-data/main/<file>`:

| File | Purpose | Versioning |
|---|---|---|
| `manifest.json` | Lightweight update index (`dataVersion`, `updatedAt`, per-file `sha256` & `bytes`) for single conditional `If-None-Match` update checks | `schemaVersion: 1`, `dataVersion`, `updatedAt` |
| `knowledge.json` | Harness overrides, desktop app signatures (`appxNames`, `appxFamilyName`, `macAppNames`, `macBundleIds`, `relativeExePaths`), Doctor advisories/env/limits, deprecations, and runtime floors | `schemaVersion: 1`, `dataVersion`, `updatedAt`, `minHmVersion` |
| `registry.json` | Curated Discover catalog (apps, utilities, MCPs, skills, LSPs, harnesses) | `schemaVersion: 2`, `dataVersion`, `updatedAt` (`YYYY-MM-DD`) |
| `history.json` | Rolling star-count snapshots used for 7d/30d star deltas | `schemaVersion: 1`, `dataVersion`, `updatedAt` |
| `feeds/*.json` | 6 sanitized discovery feed snapshots (`github-breakouts`, `hackernews`, `lobsters`, `mcp-skills-registries`, `npm-brew-movers`, `trusted-orgs`) | `schemaVersion: 1`, `feedId`, `updatedAt` (tracked with `dataVersion` + `sha256` in `manifest.json`) |

`hm` ships release-pinned offline fallback snapshots in `catalog/` and checks `manifest.json` conditionally (`If-None-Match` ETag) to detect and apply updates without waiting for a new `hm` release.

## Version Differentiation Contract

1. **Top-level manifest:** `manifest.json` publishes `dataVersion` (`YYYY.MM.DD.N`), `updatedAt` (ISO-8601 UTC), `minHmVersion`, and per-file `{ schemaVersion, dataVersion, updatedAt, bytes, sha256 }`.
2. **`knowledge.json` per-entry gating:**
   - `hmVersion: { min?: string, max?: string }` (`min` inclusive `>=`, `max` exclusive `<`)
   - `requiresCapabilities: string[]`
   - `versionOverrides: [{ hmVersion?, requiresCapabilities?, patch }]` applied in order on allowlisted keys.

## Security Rules

- **Zero runtime dependencies:** All scripts use Node.js built-ins only.
- **100% declarative:** No arbitrary shell commands (`pwsh`, `bash`, `cmd`, `curl | bash`, `npx`). Install actions must match the strict package-manager allowlist (`npm`, `uv`, `cargo`, `winget`, `rustup`, `go`, `brew`, `flatpak`).
- **Anchored relative paths only:** Desktop paths must begin with an allowlisted root token (`$HOME`, `$APPDATA`, `$LOCALAPPDATA`, `$PROGRAMFILES`, `$XDG_CONFIG_HOME`) with forward slashes and no `..`.
- **HTTPS-only URLs**, **no control/ANSI/BiDi characters**, **secret & injection scanning**, **strict byte caps**, and **exact `manifest.json` SHA-256 parity** enforced in CI.

## Local Commands

```sh
npm run validate        # Validate all schemas and manifest.json SHA-256 parity
npm run manifest        # Regenerate manifest.json after editing data files
npm run manifest:check  # Verify manifest.json is up to date
npm test                # Full validation + manifest check + unit tests
```
