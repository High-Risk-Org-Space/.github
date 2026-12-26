"""Lightweight stdlib unit tests for scripts/licensing_audit.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import licensing_audit as la  # noqa: E402

MIT_TEXT = """MIT License

Copyright (c) 2026 Example Author

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software.
"""

APACHE_TEXT = """Apache License
Version 2.0, January 2004
http://www.apache.org/licenses/

Copyright 2025 Apache Vendor Inc.
"""

BSD3_TEXT = """Copyright (c) 2024 BSD Corp.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
Neither the name of the copyright holder nor the names of its contributors
may be used to endorse or promote products derived from this software.
"""

GPL3_TEXT = """GNU GENERAL PUBLIC LICENSE
Version 3, 29 June 2007

Copyright (C) 2007 Free Software Foundation, Inc.
"""

LGPL21_TEXT = """GNU LESSER GENERAL PUBLIC LICENSE
Version 2.1, February 1999
"""

AGPL3_TEXT = """GNU AFFERO GENERAL PUBLIC LICENSE
Version 3, 19 November 2007
"""

MPL2_TEXT = """Mozilla Public License Version 2.0
"""


class TestLicenseClassification(unittest.TestCase):
    def test_classify_common_licenses(self) -> None:
        self.assertEqual(la.classify_license_text(MIT_TEXT), "MIT")
        self.assertEqual(la.classify_license_text(APACHE_TEXT), "Apache-2.0")
        self.assertEqual(la.classify_license_text(BSD3_TEXT), "BSD-3-Clause")
        self.assertEqual(la.classify_license_text(GPL3_TEXT), "GPL-3.0")
        self.assertEqual(la.classify_license_text(LGPL21_TEXT), "LGPL-2.1")
        self.assertEqual(la.classify_license_text(AGPL3_TEXT), "AGPL-3.0")
        self.assertEqual(la.classify_license_text(MPL2_TEXT), "MPL-2.0")
        self.assertEqual(la.classify_license_text("Some custom mystery terms."), "Unknown")
        self.assertEqual(la.classify_license_text("Third-party attributions only.", is_notice=True), "Notice")

    def test_copyleft_detection(self) -> None:
        self.assertTrue(la.is_copyleft("GPL-3.0"))
        self.assertTrue(la.is_copyleft("LGPL-2.1"))
        self.assertTrue(la.is_copyleft("AGPL-3.0"))
        self.assertTrue(la.is_copyleft("MPL-2.0"))
        self.assertFalse(la.is_copyleft("MIT"))
        self.assertFalse(la.is_copyleft("Apache-2.0"))
        self.assertFalse(la.is_copyleft("BSD-3-Clause"))


class TestAuditWorkflow(unittest.TestCase):
    def test_root_subfolder_and_skipped_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "libfoo").mkdir(parents=True)
            (root / "vendor" / "libfoo" / "LICENSE").write_text(APACHE_TEXT, encoding="utf-8")
            (root / "vendor" / "libfoo" / "NOTICE").write_text("Copyright 2025 Foo", encoding="utf-8")
            # Directories that must be skipped
            (root / ".git").mkdir()
            (root / ".git" / "LICENSE").write_text(GPL3_TEXT, encoding="utf-8")
            (root / ".venv").mkdir()
            (root / ".venv" / "LICENSE").write_text(GPL3_TEXT, encoding="utf-8")
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "LICENSE").write_text(GPL3_TEXT, encoding="utf-8")

            report = la.run_audit(root=root, output_dir="dist/licensing", bundle_texts=False)
            self.assertEqual(report["root_license"], "MIT")
            self.assertEqual(report["counts"]["subfolder_license_count"], 2)
            self.assertEqual(report["counts"]["copyleft_count"], 0)
            self.assertEqual(report["counts"]["unknown_count"], 0)
            self.assertTrue(report["passed"])
            self.assertTrue(report["changed"])

            sub_paths = [e["path"] for e in report["subfolder_licenses"]]
            self.assertEqual(sub_paths, ["vendor/libfoo/LICENSE", "vendor/libfoo/NOTICE"])
            self.assertEqual(report["subfolder_licenses"][0]["license"], "Apache-2.0")
            self.assertEqual(report["subfolder_licenses"][1]["license"], "Notice")

            # Re-run with notices copied into root -> changed must be False
            generated_notices = Path(report["outputs"]["notices_path"]).read_text(encoding="utf-8")
            (root / "THIRD_PARTY_NOTICES.md").write_text(generated_notices, encoding="utf-8")
            report2 = la.run_audit(root=root, output_dir="dist/licensing", bundle_texts=False)
            self.assertFalse(report2["changed"])
            changelog = Path(report2["outputs"]["changelog_path"]).read_text(encoding="utf-8")
            self.assertIn("No changes since previous notices file.", changelog)

    def test_spdx_header_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text(
                "# SPDX-License-Identifier: BSD-2-Clause\nprint('hi')\n",
                encoding="utf-8",
            )
            report = la.run_audit(root=root, scan_spdx_headers_flag=True, bundle_texts=False)
            self.assertEqual(report["counts"]["spdx_hit_count"], 1)
            self.assertEqual(report["spdx_hits"][0]["spdx"], "BSD-2-Clause")

            report_off = la.run_audit(root=root, scan_spdx_headers_flag=False, bundle_texts=False)
            self.assertEqual(report_off["counts"]["spdx_hit_count"], 0)

    def test_ecosystem_dependency_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")

            # Node package-lock v2/v3
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "name": "demo",
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo", "version": "1.0.0"},
                            "node_modules/chalk": {"version": "5.3.0", "license": "MIT"},
                            "node_modules/@scope/pkg": {
                                "version": "2.0.0",
                                "license": "GPL-3.0-only",
                                "dev": True,
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            # Python pyproject.toml
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = ["nonexistent-pkg-xyz>=1.0"]\n',
                encoding="utf-8",
            )
            # Go go.mod
            (root / "go.mod").write_text(
                "module example.com/demo\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n",
                encoding="utf-8",
            )
            # Rust Cargo.toml + Cargo.lock
            (root / "Cargo.toml").write_text(
                '[package]\nname = "demo-rs"\nversion = "0.1.0"\nlicense = "Apache-2.0"\n',
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "demo-rs"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "serde"\nversion = "1.0.200"\n',
                encoding="utf-8",
            )

            report = la.run_audit(root=root, fail_on="copyleft", bundle_texts=False)
            ecosystems = {d["ecosystem"] for d in report["dependencies"]}
            self.assertEqual(ecosystems, {"node", "python", "go", "rust"})
            self.assertEqual(report["counts"]["copyleft_count"], 1)
            self.assertFalse(report["passed"])
            self.assertTrue(any("copyleft" in r for r in report["fail_reasons"]))

    def test_fail_on_policies_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing root license
            report_missing = la.run_audit(root=root, fail_on="missing_root", bundle_texts=False)
            self.assertEqual(report_missing["root_license"], "MISSING")
            self.assertFalse(report_missing["passed"])

            # Add root license + unknown subfolder license + copyleft subfolder license
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "third_party" / "mystery").mkdir(parents=True)
            (root / "third_party" / "mystery" / "LICENSE").write_text(
                "Unrecognized custom terms here.", encoding="utf-8"
            )
            (root / "third_party" / "gpl").mkdir(parents=True)
            (root / "third_party" / "gpl" / "COPYING").write_text(GPL3_TEXT, encoding="utf-8")

            report_fail = la.run_audit(root=root, fail_on="unknown,copyleft", bundle_texts=False)
            self.assertFalse(report_fail["passed"])
            self.assertEqual(report_fail["counts"]["unknown_count"], 1)
            self.assertEqual(report_fail["counts"]["copyleft_count"], 1)

            # Allowlist both findings via relative allowlist path
            (root / "allowlist.json").write_text(
                json.dumps(
                    {
                        "paths": ["third_party/mystery/LICENSE"],
                        "licenses": ["GPL-3.0"],
                    }
                ),
                encoding="utf-8",
            )
            report_allowed = la.run_audit(
                root=root,
                fail_on="unknown,copyleft",
                allowlist_path="allowlist.json",
                bundle_texts=False,
            )
            self.assertTrue(report_allowed["passed"])
            self.assertEqual(report_allowed["counts"]["unknown_count"], 0)
            self.assertEqual(report_allowed["counts"]["copyleft_count"], 0)
            self.assertEqual(report_allowed["counts"]["allowlisted_count"], 2)

    def test_relative_allowlist_from_outside_root(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as target:
            outer_path = Path(outer)
            root = Path(target)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor").mkdir()
            (root / "vendor" / "COPYING").write_text(GPL3_TEXT, encoding="utf-8")
            (root / "allowlist.json").write_text(
                json.dumps({"paths": ["vendor/COPYING"]}),
                encoding="utf-8",
            )
            # Put a misleading empty allowlist in cwd (outer) to prove root wins.
            (outer_path / "allowlist.json").write_text(
                json.dumps({"paths": []}),
                encoding="utf-8",
            )

            prev_cwd = os.getcwd()
            try:
                os.chdir(outer_path)
                report = la.run_audit(
                    root=root,
                    fail_on="copyleft",
                    allowlist_path="allowlist.json",
                    bundle_texts=False,
                )
            finally:
                os.chdir(prev_cwd)

            self.assertTrue(report["passed"])
            self.assertEqual(report["counts"]["copyleft_count"], 0)
            self.assertEqual(report["counts"]["allowlisted_count"], 1)
            self.assertEqual(report["tool_warnings"], [])

            warnings: list[str] = []
            loaded = la.load_allowlist("allowlist.json", warnings, root=root)
            self.assertEqual(loaded["paths"], ["vendor/COPYING"])
            self.assertEqual(warnings, [])

    def test_changelog_diff_and_github_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "THIRD_PARTY_NOTICES.md").write_text("# Old Notices\n", encoding="utf-8")
            gh_out = root / "gh_output.txt"

            report = la.run_audit(
                root=root,
                notices_path="THIRD_PARTY_NOTICES.md",
                github_output_path=str(gh_out),
                bundle_texts=False,
            )
            self.assertTrue(report["changed"])
            changelog = Path(report["outputs"]["changelog_path"]).read_text(encoding="utf-8")
            self.assertIn("Lines added:", changelog)
            self.assertIn("Lines removed:", changelog)

            kv_text = gh_out.read_text(encoding="utf-8")
            for key in (
                "has_findings=",
                "changed=true",
                "root_license=MIT",
                "subfolder_license_count=0",
                "dependency_count=0",
                "copyleft_count=0",
                "third_party_copyleft_count=0",
                "unknown_count=0",
                "unresolved_count=0",
                "triggered_template_ids=MIT",
                "notices_path=",
                "report_path=",
                "changelog_path=",
                "summary_path=",
                "licenses_dir=",
                "bundle_manifest_path=",
            ):
                self.assertIn(key, kv_text)


class TestTemplateBasedCompliance(unittest.TestCase):
    def test_templates_trigger_once_per_unique_spdx_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "a").mkdir(parents=True)
            (root / "vendor" / "a" / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "b").mkdir(parents=True)
            (root / "vendor" / "b" / "LICENSE").write_text(APACHE_TEXT, encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "x.py").write_text(
                "# SPDX-License-Identifier: MIT\n", encoding="utf-8"
            )
            (root / "src" / "y.py").write_text(
                "# SPDX-License-Identifier: Apache-2.0\n", encoding="utf-8"
            )
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo", "version": "1.0.0"},
                            "node_modules/chalk": {"version": "5.3.0", "license": "MIT"},
                            "node_modules/tslib": {"version": "2.6.0", "license": "Apache-2.0"},
                        },
                    }
                ),
                encoding="utf-8",
            )

            report = la.run_audit(root=root, bundle_texts=False)
            tpl_ids = [t["spdx_id"] for t in report["triggered_templates"]]
            self.assertEqual(tpl_ids, ["Apache-2.0", "MIT"])
            self.assertEqual(report["outputs"]["triggered_template_ids"], "Apache-2.0,MIT")
            self.assertEqual(report["manual_review_required"], [])

            mit_tpl = next(t for t in report["triggered_templates"] if t["spdx_id"] == "MIT")
            self.assertEqual(mit_tpl["category"], "permissive")
            self.assertEqual(mit_tpl["spdx_url"], "https://spdx.org/licenses/MIT.html")
            self.assertIn("root", mit_tpl["scopes"])
            self.assertIn("subfolder", mit_tpl["scopes"])
            self.assertIn("spdx_header", mit_tpl["scopes"])
            self.assertIn("dependency", mit_tpl["scopes"])

            notices = Path(report["outputs"]["notices_path"]).read_text(encoding="utf-8")
            # Each template heading should appear exactly once
            self.assertEqual(notices.count("### MIT — MIT License"), 1)
            self.assertEqual(notices.count("### Apache-2.0 — Apache License 2.0"), 1)
            self.assertIn("## Triggered Compliance Templates & Required Actions", notices)
            self.assertIn("## Manual Review Required", notices)
            self.assertIn("## Root & Subfolder Attributions", notices)
            self.assertIn("## Dependencies Summary", notices)

    def test_custom_and_unknown_licenses_go_to_manual_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "custom").mkdir(parents=True)
            (root / "vendor" / "custom" / "LICENSE").write_text(
                "Totally bespoke custom legal terms without standard headers.",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "weird.py").write_text(
                "# SPDX-License-Identifier: LicenseRef-MyCustom\n", encoding="utf-8"
            )

            report = la.run_audit(root=root, bundle_texts=False)
            self.assertEqual([t["spdx_id"] for t in report["triggered_templates"]], ["MIT"])
            manual_paths = [(m["scope"], m["path"], m["license"]) for m in report["manual_review_required"]]
            self.assertIn(("subfolder", "vendor/custom/LICENSE", "Unknown"), manual_paths)
            self.assertIn(("spdx_header", "src/weird.py", "LicenseRef-MyCustom"), manual_paths)

            notices = Path(report["outputs"]["notices_path"]).read_text(encoding="utf-8")
            self.assertIn("`vendor/custom/LICENSE`", notices)
            self.assertIn("`LicenseRef-MyCustom`", notices)

    def test_extract_copyright_lines_filters_boilerplate(self) -> None:
        sample = """
        Copyright (c) 2026 Example Author
        Copyright 2025 Apache Vendor Inc.
        # Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
        © 2024 Jane Doe
        (C) 2023 Acme Corp.
        copyright on the software, and (2) offer you this License
        Copyright and Related Rights are waived to the extent permitted.
        Copyright [yyyy] [name of copyright owner]
        Copyright (C) <year>  <name of author>
        The copyright owner that is granting the License.
        Permission is hereby granted, free of charge, to any person obtaining a copy
        """
        lines = la.extract_copyright_lines(sample)
        self.assertEqual(
            lines,
            [
                "Copyright (c) 2026 Example Author",
                "Copyright 2025 Apache Vendor Inc.",
                "Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>",
                "© 2024 Jane Doe",
                "(C) 2023 Acme Corp.",
            ],
        )

    def test_root_vs_third_party_copyleft_and_unresolved_split(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Root license is AGPL-3.0 (root copyleft)
            (root / "LICENSE").write_text(AGPL3_TEXT, encoding="utf-8")
            # Subfolder has LGPL-2.1 (third-party copyleft)
            (root / "vendor" / "lib").mkdir(parents=True)
            (root / "vendor" / "lib" / "LICENSE").write_text(LGPL21_TEXT, encoding="utf-8")
            # Unknown subfolder license
            (root / "vendor" / "mystery").mkdir(parents=True)
            (root / "vendor" / "mystery" / "LICENSE").write_text(
                "Completely custom proprietary prose.", encoding="utf-8"
            )
            # Unresolved manifest-only deps (must NOT increment unknown_count)
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = ["nonexistent-abc>=1.0"]\n',
                encoding="utf-8",
            )
            (root / "go.mod").write_text(
                "module example.com/demo\n\nrequire github.com/pkg/errors v0.9.1\n",
                encoding="utf-8",
            )

            report = la.run_audit(root=root, bundle_texts=False)
            counts = report["counts"]
            self.assertEqual(counts["root_copyleft_count"], 1)
            self.assertEqual(counts["third_party_copyleft_count"], 1)
            self.assertEqual(counts["copyleft_count"], 2)
            self.assertEqual(counts["unknown_count"], 1)
            self.assertEqual(counts["unresolved_count"], 2)
            self.assertEqual(report["outputs"]["third_party_copyleft_count"], "1")
            self.assertEqual(report["outputs"]["unresolved_count"], "2")

    def test_resolve_registry_licenses_mocked_no_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = ["requests>=2.31", "missing-pkg>=0.1"]\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "demo",
                        "dependencies": {"chalk": "^5.3.0", "@scope/unavail": "^1.0.0"},
                    }
                ),
                encoding="utf-8",
            )

            def fake_fetch(url: str, timeout: float = 5.0):
                if "pypi.org/pypi/requests/json" in url:
                    return {"info": {"license_expression": "Apache-2.0"}}
                if "registry.npmjs.org/chalk" in url:
                    return {"license": "MIT"}
                return None

            with mock.patch.object(la, "_fetch_json_url", side_effect=fake_fetch) as m_fetch:
                report = la.run_audit(root=root, resolve_registry=True, bundle_texts=False)

            # Should have queried each unresolved python/node package once
            self.assertEqual(m_fetch.call_count, 4)
            deps_by_name = {d["name"]: d for d in report["dependencies"]}
            self.assertEqual(deps_by_name["requests"]["license"], "Apache-2.0")
            self.assertEqual(deps_by_name["requests"]["source"], "pypi")
            self.assertFalse(deps_by_name["requests"]["unresolved"])

            self.assertEqual(deps_by_name["chalk"]["license"], "MIT")
            self.assertEqual(deps_by_name["chalk"]["source"], "npm-registry")
            self.assertFalse(deps_by_name["chalk"]["unresolved"])

            # Failed lookups remain unresolved gracefully without failing the audit
            self.assertTrue(deps_by_name["missing-pkg"]["unresolved"])
            self.assertTrue(deps_by_name["@scope/unavail"]["unresolved"])
            self.assertEqual(report["counts"]["unresolved_count"], 2)
            self.assertTrue(report["passed"])
            self.assertEqual(
                [t["spdx_id"] for t in report["triggered_templates"]],
                ["Apache-2.0", "MIT"],
            )


class TestLicenseBundle(unittest.TestCase):
    def test_bundle_deduplication_notices_custom_and_manifest(self) -> None:
        import hashlib
        import re

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "a").mkdir(parents=True)
            (root / "vendor" / "a" / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "a" / "NOTICE.txt").write_text(
                "Vendor A Notice\nCopyright 2025 Vendor A\n", encoding="utf-8"
            )
            (root / "vendor" / "b").mkdir(parents=True)
            (root / "vendor" / "b" / "LICENSE").write_text(LGPL21_TEXT, encoding="utf-8")
            (root / "vendor" / "custom").mkdir(parents=True)
            custom_body = "Bespoke custom license terms for Vendor Custom.\n"
            (root / "vendor" / "custom" / "LICENSE").write_text(custom_body, encoding="utf-8")

            fetched_urls: list[str] = []

            def fake_fetch_text(url: str, timeout: float = 5.0):
                fetched_urls.append(url)
                if url.endswith("/MIT.txt"):
                    return ("Canonical MIT License Text\n", 200, None)
                if url.endswith("/LGPL-2.1-only.txt"):
                    return ("Canonical LGPL-2.1 License Text\n", 200, None)
                return (None, 404, "HTTP 404: Not Found")

            with mock.patch.object(la, "_fetch_text_url", side_effect=fake_fetch_text):
                report = la.run_audit(
                    root=root,
                    notices_path="THIRD-PARTY-NOTICES",
                    bundle_texts=True,
                    bundle_custom=True,
                )

            out_dir = root / "dist" / "licensing"
            licenses_dir = out_dir / "LICENSES"
            self.assertTrue((licenses_dir / "MIT.txt").is_file())
            self.assertTrue((licenses_dir / "LGPL-2.1.txt").is_file())
            # MIT appeared in root and vendor/a, so it must only be fetched once
            self.assertEqual(len([u for u in fetched_urls if u.endswith("/MIT.txt")]), 1)
            self.assertEqual(len([u for u in fetched_urls if u.endswith("/LGPL-2.1-only.txt")]), 1)

            # NOTICE* copied to LICENSES/NOTICES/ and custom license copied to LICENSES/custom/
            notice_rel = "LICENSES/NOTICES/vendor__a__NOTICE.txt"
            custom_rel = "LICENSES/custom/vendor__custom__LICENSE"
            self.assertTrue((out_dir / notice_rel).is_file())
            self.assertTrue((out_dir / custom_rel).is_file())
            self.assertEqual((out_dir / custom_rel).read_text(encoding="utf-8"), custom_body)

            # Manifest integrity check
            manifest_path = out_dir / "BUNDLE_MANIFEST.json"
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["error_count"], 0)
            self.assertEqual(manifest["file_count"], 4)

            for rel_key, meta in manifest["files"].items():
                file_bytes = (out_dir / rel_key).read_bytes()
                self.assertEqual(meta["sha256"], hashlib.sha256(file_bytes).hexdigest())
                self.assertEqual(meta["bytes"], len(file_bytes))
                self.assertIn(meta["kind"], {"spdx-text", "notice", "custom"})
                self.assertTrue(meta["covered"])

            self.assertEqual(manifest["files"]["LICENSES/MIT.txt"]["kind"], "spdx-text")
            self.assertEqual(manifest["files"]["LICENSES/MIT.txt"]["spdx_id"], "MIT")
            self.assertEqual(
                sorted(manifest["files"]["LICENSES/MIT.txt"]["covered"]),
                ["LICENSE", "vendor/a/LICENSE"],
            )
            self.assertEqual(manifest["files"][notice_rel]["kind"], "notice")
            self.assertEqual(manifest["files"][custom_rel]["kind"], "custom")

            # Rendered notices filename matches THIRD-PARTY-NOTICES verbatim
            notices_file = out_dir / "THIRD-PARTY-NOTICES"
            self.assertTrue(notices_file.is_file())
            notices_text = notices_file.read_text(encoding="utf-8")
            # Local offline links present
            self.assertIn("(LICENSES/MIT.txt)", notices_text)
            self.assertIn("(LICENSES/LGPL-2.1.txt)", notices_text)
            self.assertIn(f"({notice_rel})", notices_text)
            self.assertIn(f"({custom_rel})", notices_text)
            # Copyleft Source: pointer line starts at column 0 (distribution-pack.sh rule)
            self.assertRegex(notices_text, re.compile(r"^Source:\s+\S+", re.MULTILINE))
            # No unfilled placeholders (distribution-pack.sh rule)
            self.assertIsNone(re.search(r"CHANGE-ME|TODO|XXX", notices_text))
            self.assertEqual(report["outputs"]["licenses_dir"], str(licenses_dir))
            self.assertEqual(report["outputs"]["bundle_manifest_path"], str(manifest_path))

    def test_bundle_offline_fetch_failure_and_404_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(MIT_TEXT, encoding="utf-8")
            (root / "vendor" / "lib").mkdir(parents=True)
            (root / "vendor" / "lib" / "LICENSE").write_text(APACHE_TEXT, encoding="utf-8")

            def fake_fetch_text(url: str, timeout: float = 5.0):
                if "v3.26.0/text/MIT.txt" in url:
                    return (None, 404, "HTTP 404: Not Found")
                if "main/text/MIT.txt" in url:
                    return ("Fallback MIT Text\n", 200, None)
                return (None, None, "URLError: offline")

            with mock.patch.object(la, "_fetch_text_url", side_effect=fake_fetch_text):
                report = la.run_audit(root=root, bundle_texts=True, bundle_custom=True)

            out_dir = root / "dist" / "licensing"
            self.assertTrue((out_dir / "LICENSES" / "MIT.txt").is_file())
            self.assertFalse((out_dir / "LICENSES" / "Apache-2.0.txt").exists())
            self.assertTrue(report["passed"])
            self.assertTrue(any("Apache-2.0" in w for w in report["tool_warnings"]))

            manifest = json.loads((out_dir / "BUNDLE_MANIFEST.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["file_count"], 1)
            self.assertEqual(manifest["error_count"], 1)
            self.assertEqual(manifest["errors"][0]["spdx_id"], "Apache-2.0")
            self.assertIn("offline", manifest["errors"][0]["error"])


if __name__ == "__main__":
    unittest.main()
