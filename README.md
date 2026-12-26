# High-Risk-Org-Space/.github

Central reusable GitHub Actions workflows and shared secret-scan config for `High-Risk-Org-Space` repositories.

- `.github/workflows/pr-fast.yml` — Shared `workflow_call` fast PR gate (`Fast PR Gate`) with per-ref concurrency (`cancel-in-progress: true`). Each repository defines its own `setup_cmd` / `check_cmd` and runtime versions.
- `.github/workflows/pull-public-pair.yml` — Reusable pull-from-public snapshot workflow (runs on free `ubuntu-slim` runners using read-only `PAIR_SYNC_READ_TOKEN`). Clones the private pair's `source_branch`, runs fail-closed filename and `gitleaks` scans against `config/gitleaks.toml`, preserves the public repo's `.github/workflows/` directory verbatim, and publishes a single-parent snapshot commit with no private history.
- `.github/workflows/release-licensing.yml` — Reusable `workflow_call` public release licensing audit and notice generator backed by `scripts/licensing_audit.py` (Python stdlib only). Scans root and subfolder/vendored license & notice files, optional SPDX headers, and lightweight ecosystem dependency metadata (Node, Python, Go, Rust), then writes deterministic `THIRD_PARTY_NOTICES.md`, `licensing-report.json`, `CHANGELOG_LICENSING.md`, and `summary.md`.
- `scripts/licensing_audit.py` — Zero-dependency Python 3 licensing scanner, classifier, allowlist evaluator, and notice/changelog generator.
- `config/gitleaks.toml` — Shared fail-closed `gitleaks` ruleset used by pair-sync and local git-guard hooks (no personal literals committed).

## Release Licensing Audit Usage

Default permissions are minimal (`contents: read`). Grant additional permissions in the **caller** workflow only when enabling write features:

- `commit_mode: commit` or `release_tag`: grant `contents: write`
- `commit_mode: pr`: grant `contents: write` and `pull-requests: write`
- `comment_pr: true`: grant `pull-requests: write`

### 1. PR Check (read-only + summary + optional PR comment)

```yaml
jobs:
  licensing:
    permissions:
      contents: read
      pull-requests: write # only needed when comment_pr: true
    uses: High-Risk-Org-Space/.github/.github/workflows/release-licensing.yml@dev
    with:
      fail_on: "missing_root,unknown,copyleft"
      comment_pr: true
      write_summary: true
      upload_artifact: true
```

### 2. Automated Notice Update PR or Direct Commit

```yaml
jobs:
  licensing:
    permissions:
      contents: write
      pull-requests: write # only needed when commit_mode: pr
    uses: High-Risk-Org-Space/.github/.github/workflows/release-licensing.yml@dev
    with:
      commit_mode: pr # or "commit"
      target_branch: main
      pr_branch: chore/update-third-party-notices
      notices_path: THIRD_PARTY_NOTICES.md
```

### 3. Attach Notices, Report, and Changelog to a GitHub Release

```yaml
jobs:
  licensing:
    permissions:
      contents: write
    uses: High-Risk-Org-Space/.github/.github/workflows/release-licensing.yml@dev
    with:
      release_tag: ${{ github.ref_name }}
      include_changelog: true
      upload_artifact: true
```

### Outputs for Notifications / Downstream Jobs

Available outputs: `has_findings`, `changed`, `root_license`, `subfolder_license_count`, `dependency_count`, `copyleft_count`, `unknown_count`, `notices_path`, `report_path`, `changelog_path`, and `summary_path`.

### Allowlist JSON Format

Pass `allowlist_path` to approve specific paths (glob supported), packages (`name` or `ecosystem:name`), or licenses:

```json
{
  "paths": ["vendor/example/LICENSE"],
  "packages": ["npm:some-pkg"],
  "licenses": ["MPL-2.0"],
  "reasons": {
    "vendor/example/LICENSE": "Reviewed and approved for public distribution"
  }
}
```
