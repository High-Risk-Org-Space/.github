# High-Risk-Org-Space/.github

Central reusable GitHub Actions workflows for `oxwhcul` public repositories.

- `.github/workflows/pr-fast.yml` — Shared `workflow_call` fast PR gate (`Fast PR Gate`) with per-ref concurrency (`cancel-in-progress: true`). Each repository defines its own `setup_cmd` / `check_cmd` and runtime versions.
