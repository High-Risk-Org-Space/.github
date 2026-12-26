"""Lightweight stdlib unit tests for scripts/licensing_audit.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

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

            report = la.run_audit(root=root, output_dir="dist/licensing")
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
            report2 = la.run_audit(root=root, output_dir="dist/licensing")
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
            report = la.run_audit(root=root, scan_spdx_headers_flag=True)
            self.assertEqual(report["counts"]["spdx_hit_count"], 1)
            self.assertEqual(report["spdx_hits"][0]["spdx"], "BSD-2-Clause")

            report_off = la.run_audit(root=root, scan_spdx_headers_flag=False)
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

            report = la.run_audit(root=root, fail_on="copyleft")
            ecosystems = {d["ecosystem"] for d in report["dependencies"]}
            self.assertEqual(ecosystems, {"node", "python", "go", "rust"})
            self.assertEqual(report["counts"]["copyleft_count"], 1)
            self.assertFalse(report["passed"])
            self.assertTrue(any("copyleft" in r for r in report["fail_reasons"]))

    def test_fail_on_policies_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing root license
            report_missing = la.run_audit(root=root, fail_on="missing_root")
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

            report_fail = la.run_audit(root=root, fail_on="unknown,copyleft")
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
                "unknown_count=0",
                "notices_path=",
                "report_path=",
                "changelog_path=",
                "summary_path=",
            ):
                self.assertIn(key, kv_text)


if __name__ == "__main__":
    unittest.main()
