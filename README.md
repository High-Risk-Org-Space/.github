# High-Risk-Org-Space/.github

Central reusable GitHub Actions workflows and shared secret-scan config for `High-Risk-Org-Space` repositories.

- `.github/workflows/pr-fast.yml` — Shared `workflow_call` fast PR gate (`Fast PR Gate`) with per-ref concurrency (`cancel-in-progress: true`). Each repository defines its own `setup_cmd` / `check_cmd` and runtime versions.
- `.github/workflows/pull-public-pair.yml` — Reusable pull-from-public snapshot workflow (runs on free `ubuntu-slim` runners using read-only `PAIR_SYNC_READ_TOKEN`). Clones the private pair's `source_branch`, runs fail-closed filename and `gitleaks` scans against `config/gitleaks.toml`, preserves the public repo's `.github/workflows/` directory verbatim, and publishes a single-parent snapshot commit with no private history.
- `config/gitleaks.toml` — Shared fail-closed `gitleaks` ruleset used by pair-sync and local git-guard hooks (no personal literals committed).
