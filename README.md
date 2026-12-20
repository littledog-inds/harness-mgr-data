# harness-mgr-data

Fast-updating, strictly declarative knowledge pack for [Harness Manager (`hm`)](https://github.com/littledog-inds/harness-mgr).

## Purpose

Vendors rename packages, move desktop app binaries, ship broken releases, and add environment variables faster than full `hm` releases. `knowledge.json` lets `hm` (`>= 3.0.0`) sync updated app/harness metadata, Doctor advisories, limits, deprecation notices, and runtime floors from GitHub without waiting for a new npm publish.

## Sync URL

```text
https://raw.githubusercontent.com/littledog-inds/harness-mgr-data/main/knowledge.json
```

`hm` ships a bundled offline fallback snapshot in `catalog/knowledge.json` and syncs updates conditionally (`If-None-Match` ETag, 6-hour cache TTL) via `hm data sync` / `hm data status`.

## Version Differentiation Contract

1. **File envelope:** `schemaVersion` (hard format guard), `dataVersion` (`YYYY.MM.DD[.N]`), and optional `minHmVersion` / `maxHmVersion`.
2. **Per-entry gating:**
   - `hmVersion: { min?: string, max?: string }` (`min` inclusive `>=`, `max` exclusive `<`)
   - `requiresCapabilities: string[]` (e.g. `harnesses.overrides.v1`, `desktop.signatures.v1`, `doctor.advisories.v1`, `doctor.env.v1`, `doctor.limits.v1`, `deprecations.v1`, `runtime.requirements.v1`)
3. **Per-entry `versionOverrides`:** `[{ hmVersion?, requiresCapabilities?, patch }]` applied in order on allowlisted keys for entries whose fields differ across `hm` versions.

## Security Rules

- **100% declarative:** No arbitrary shell commands (`pwsh`, `bash`, `cmd`, `curl | bash`, `npx`). Install actions must use the strict package-manager allowlist (`npm`, `uv`, `cargo`, `winget`, `rustup`, `go`, `brew`, `flatpak`).
- **Anchored relative paths only:** Desktop paths must begin with an allowlisted root token (`$HOME`, `$APPDATA`, `$LOCALAPPDATA`, `$PROGRAMFILES`, `$XDG_CONFIG_HOME`) with forward slashes and no `..`.
- **HTTPS-only URLs**, **no control/ANSI characters**, **512 KiB maximum file size**.
- Validate locally before opening a PR:

```sh
node scripts/validate.mjs
```
