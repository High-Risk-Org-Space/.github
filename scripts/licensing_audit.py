#!/usr/bin/env python3
"""Public release licensing audit and notice generator (stdlib only).

Scans repository root and subfolder/vendored license files, optional SPDX
headers, and lightweight ecosystem dependency metadata (Node, Python, Go, Rust)
without requiring external packages or package-manager installs.
"""

from __future__ import annotations

import argparse
import difflib
import fnmatch
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import importlib.metadata as importlib_metadata
except ImportError:  # pragma: no cover
    importlib_metadata = None  # type: ignore[assignment]

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

SCHEMA_VERSION = 1
SPDX_DATA_REF = "v3.26.0"
SPDX_TEXT_URL_TEMPLATE = "https://raw.githubusercontent.com/spdx/license-list-data/{ref}/text/{spdx_id}.txt"
# SPDX deprecated bare GPL/LGPL/AGPL IDs in favor of -only filenames in license-list-data.
SPDX_TEXT_FILE_ALIASES: dict[str, str] = {
    "AGPL-3.0": "AGPL-3.0-only",
    "GPL-2.0": "GPL-2.0-only",
    "GPL-3.0": "GPL-3.0-only",
    "LGPL-2.1": "LGPL-2.1-only",
    "LGPL-3.0": "LGPL-3.0-only",
}

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
}

LICENSE_FILE_RE = re.compile(
    r"^(licen[cs]e|copying|unlicense)([._-].*)?$", re.IGNORECASE
)
NOTICE_FILE_RE = re.compile(r"^notice([._-].*)?$", re.IGNORECASE)

COPYRIGHT_LINE_RE = re.compile(
    r"^(?:copyright\s+(?:(?:\(c\)|©)\s*)?\d{4}|(?:\(c\)|©)\s*\d{4})\b[^\r\n]*$",
    re.IGNORECASE,
)

LICENSE_TEMPLATES: dict[str, dict[str, Any]] = {
    "MIT": {
        "spdx_id": "MIT",
        "name": "MIT License",
        "category": "permissive",
        "spdx_url": "https://spdx.org/licenses/MIT.html",
        "required_actions": [
            "Retain the original copyright notice and permission notice in distributed copies or substantial portions.",
            "Include the MIT warranty disclaimer and liability limitation in release notices.",
        ],
        "release_notice_template": (
            "Licensed under the MIT License (https://spdx.org/licenses/MIT.html). "
            "Copyright and permission notices, including the warranty disclaimer, are retained in distributed copies."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
    "Apache-2.0": {
        "spdx_id": "Apache-2.0",
        "name": "Apache License 2.0",
        "category": "permissive",
        "spdx_url": "https://spdx.org/licenses/Apache-2.0.html",
        "required_actions": [
            "Provide a copy of the Apache-2.0 license with distributed releases.",
            "Preserve any upstream NOTICE file contents attributable to included components.",
            "Clearly state significant modifications made to Apache-2.0 licensed files.",
        ],
        "release_notice_template": (
            "Licensed under the Apache License, Version 2.0 (https://spdx.org/licenses/Apache-2.0.html). "
            "Applicable NOTICE attributions are preserved and modified files are marked where changed."
        ),
        "requires_source_offer": False,
        "requires_notice_file": True,
        "requires_full_text_in_release": False,
    },
    "BSD-2-Clause": {
        "spdx_id": "BSD-2-Clause",
        "name": "BSD 2-Clause \"Simplified\" License",
        "category": "permissive",
        "spdx_url": "https://spdx.org/licenses/BSD-2-Clause.html",
        "required_actions": [
            "Retain the copyright notice, list of conditions, and disclaimer in source and binary distributions.",
        ],
        "release_notice_template": (
            "Licensed under the BSD 2-Clause License (https://spdx.org/licenses/BSD-2-Clause.html). "
            "Copyright notices, conditions, and warranty disclaimers are retained in distributions."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
    "BSD-3-Clause": {
        "spdx_id": "BSD-3-Clause",
        "name": "BSD 3-Clause \"New\" or \"Revised\" License",
        "category": "permissive",
        "spdx_url": "https://spdx.org/licenses/BSD-3-Clause.html",
        "required_actions": [
            "Retain the copyright notice, list of conditions, and disclaimer in source and binary distributions.",
            "Do not use copyright holders' or contributors' names to endorse or promote derived products without prior written permission.",
        ],
        "release_notice_template": (
            "Licensed under the BSD 3-Clause License (https://spdx.org/licenses/BSD-3-Clause.html). "
            "Copyright notices, conditions, warranty disclaimer, and the no-endorsement clause apply."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
    "ISC": {
        "spdx_id": "ISC",
        "name": "ISC License",
        "category": "permissive",
        "spdx_url": "https://spdx.org/licenses/ISC.html",
        "required_actions": [
            "Retain the copyright notice and permission notice in all copies.",
        ],
        "release_notice_template": (
            "Licensed under the ISC License (https://spdx.org/licenses/ISC.html). "
            "Copyright and permission notices are retained in all copies."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
    "MPL-2.0": {
        "spdx_id": "MPL-2.0",
        "name": "Mozilla Public License 2.0",
        "category": "weak-copyleft",
        "spdx_url": "https://spdx.org/licenses/MPL-2.0.html",
        "required_actions": [
            "Keep MPL-2.0 copyright/license headers intact and distribute copies with a copy of MPL-2.0.",
            "Provide source code (and modifications) for MPL-2.0 covered files under MPL-2.0.",
        ],
        "release_notice_template": (
            "Covered files are subject to the Mozilla Public License 2.0 (https://spdx.org/licenses/MPL-2.0.html). "
            "Modified MPL-2.0 files remain available under MPL-2.0."
        ),
        "requires_source_offer": True,
        "requires_notice_file": False,
        "requires_full_text_in_release": True,
    },
    "LGPL-2.1": {
        "spdx_id": "LGPL-2.1",
        "name": "GNU Lesser General Public License v2.1",
        "category": "weak-copyleft",
        "spdx_url": "https://spdx.org/licenses/LGPL-2.1.html",
        "required_actions": [
            "Include the LGPL-2.1 license text and copyright notices with distributed releases.",
            "Provide corresponding source code or written offer and allow users to relink/replace the LGPL-2.1 library.",
        ],
        "release_notice_template": (
            "Includes component(s) under the GNU LGPL v2.1 (https://spdx.org/licenses/LGPL-2.1.html). "
            "License text, source availability, and relinking/replacement rights apply."
        ),
        "requires_source_offer": True,
        "requires_notice_file": False,
        "requires_full_text_in_release": True,
    },
    "LGPL-3.0": {
        "spdx_id": "LGPL-3.0",
        "name": "GNU Lesser General Public License v3.0",
        "category": "weak-copyleft",
        "spdx_url": "https://spdx.org/licenses/LGPL-3.0.html",
        "required_actions": [
            "Include both the GPL-3.0 and LGPL-3.0 license texts and copyright notices with distributed releases.",
            "Provide corresponding source code or written offer and preserve user ability to modify/relink the LGPL-3.0 library.",
        ],
        "release_notice_template": (
            "Includes component(s) under the GNU LGPL v3.0 (https://spdx.org/licenses/LGPL-3.0.html). "
            "License text, source availability, and relinking/modification rights apply."
        ),
        "requires_source_offer": True,
        "requires_notice_file": False,
        "requires_full_text_in_release": True,
    },
    "GPL-2.0": {
        "spdx_id": "GPL-2.0",
        "name": "GNU General Public License v2.0",
        "category": "strong-copyleft",
        "spdx_url": "https://spdx.org/licenses/GPL-2.0.html",
        "required_actions": [
            "Include the full GPL-2.0 license text and copyright notices with distributed releases.",
            "Provide the complete corresponding source code or a written offer valid for at least 3 years.",
            "Document modifications and ensure combined/derived works satisfy GPL-2.0 terms.",
        ],
        "release_notice_template": (
            "Includes component(s) under the GNU GPL v2.0 (https://spdx.org/licenses/GPL-2.0.html). "
            "Full license text and corresponding source code offer accompany distribution."
        ),
        "requires_source_offer": True,
        "requires_notice_file": False,
        "requires_full_text_in_release": True,
    },
    "GPL-3.0": {
        "spdx_id": "GPL-3.0",
        "name": "GNU General Public License v3.0",
        "category": "strong-copyleft",
        "spdx_url": "https://spdx.org/licenses/GPL-3.0.html",
        "required_actions": [
            "Include the full GPL-3.0 license text and copyright notices with distributed releases.",
            "Provide the complete corresponding source code (plus installation info if applicable) or a valid written offer.",
            "State prominent modification notices and ensure derived works satisfy GPL-3.0 terms.",
        ],
        "release_notice_template": (
            "Includes component(s) under the GNU GPL v3.0 (https://spdx.org/licenses/GPL-3.0.html). "
            "Full license text and corresponding source code offer accompany distribution."
        ),
        "requires_source_offer": True,
        "requires_notice_file": False,
        "requires_full_text_in_release": True,
    },
    "AGPL-3.0": {
        "spdx_id": "AGPL-3.0",
        "name": "GNU Affero General Public License v3.0",
        "category": "network-copyleft",
        "spdx_url": "https://spdx.org/licenses/AGPL-3.0.html",
        "required_actions": [
            "Include the full AGPL-3.0 license text and copyright notices with distributed releases.",
            "Provide the complete corresponding source code for distributed copies.",
            "Ensure users interacting remotely over a network have prominent access to the corresponding source code of the modified version.",
        ],
        "release_notice_template": (
            "Includes component(s) under the GNU AGPL v3.0 (https://spdx.org/licenses/AGPL-3.0.html). "
            "Corresponding source code is made available to recipients and remote network users."
        ),
        "requires_source_offer": True,
        "requires_notice_file": False,
        "requires_full_text_in_release": True,
    },
    "CC0-1.0": {
        "spdx_id": "CC0-1.0",
        "name": "Creative Commons Zero v1.0 Universal",
        "category": "public-domain",
        "spdx_url": "https://spdx.org/licenses/CC0-1.0.html",
        "required_actions": [
            "No attribution required; retain the CC0-1.0 dedication reference where practical for provenance.",
        ],
        "release_notice_template": (
            "Dedicated to the public domain under CC0-1.0 (https://spdx.org/licenses/CC0-1.0.html)."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
    "CC-BY-4.0": {
        "spdx_id": "CC-BY-4.0",
        "name": "Creative Commons Attribution 4.0 International",
        "category": "attribution",
        "spdx_url": "https://spdx.org/licenses/CC-BY-4.0.html",
        "required_actions": [
            "Provide appropriate credit to the creator(s) and retain copyright/attribution notices.",
            "Link to the CC-BY-4.0 license and indicate if any modifications were made.",
        ],
        "release_notice_template": (
            "Licensed under CC-BY-4.0 (https://spdx.org/licenses/CC-BY-4.0.html). "
            "Appropriate credit is given and changes are indicated where applicable."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
    "Unlicense": {
        "spdx_id": "Unlicense",
        "name": "The Unlicense",
        "category": "public-domain",
        "spdx_url": "https://spdx.org/licenses/Unlicense.html",
        "required_actions": [
            "No attribution required; retain the Unlicense reference where practical for provenance.",
        ],
        "release_notice_template": (
            "Released into the public domain under The Unlicense (https://spdx.org/licenses/Unlicense.html)."
        ),
        "requires_source_offer": False,
        "requires_notice_file": False,
        "requires_full_text_in_release": False,
    },
}

_LICENSE_TEMPLATES_LOWER: dict[str, str] = {
    k.lower(): k for k in LICENSE_TEMPLATES
}

_COMMON_LICENSE_ALIASES: dict[str, str] = {
    "mit license": "MIT",
    "apache software license": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "isc license": "ISC",
    "mozilla public license 2.0": "MPL-2.0",
    "gnu lesser general public license v2.1": "LGPL-2.1",
    "gnu lesser general public license v3": "LGPL-3.0",
    "gnu lesser general public license v3.0": "LGPL-3.0",
    "gnu general public license v2": "GPL-2.0",
    "gnu general public license v2.0": "GPL-2.0",
    "gnu general public license v3": "GPL-3.0",
    "gnu general public license v3.0": "GPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0",
    "gnu affero general public license v3.0": "AGPL-3.0",
    "the unlicense": "Unlicense",
}

SPDX_HEADER_RE = re.compile(
    r"SPDX-License-Identifier\s*:\s*([A-Za-z0-9.\-+() ]+)",
    re.IGNORECASE,
)

COPYLEFT_RE = re.compile(
    r"\b(?:AGPL|LGPL|GPL|MPL|SSPL|EUPL|CDDL|EPL|CPL)(?:[-_ ][0-9.]+)?\b",
    re.IGNORECASE,
)

SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cc",
    ".java",
    ".kt",
    ".sh",
    ".bash",
    ".rb",
    ".php",
    ".swift",
    ".css",
    ".scss",
    ".html",
    ".sql",
}

MAX_SPDX_FILES = 2000
MAX_SPDX_FILE_BYTES = 1024 * 1024
SPDX_HEAD_BYTES = 4096
MAX_LICENSE_READ_BYTES = 256 * 1024
MAX_COPYRIGHT_LINES = 8


def normalize_rel_path(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def normalize_license_token(raw: str) -> str:
    token = raw.strip()
    token = re.sub(r"\s*(?:\*/|-->|#).*$", "", token).strip()
    token = token.rstrip(".,;:`'\"")
    return token


def classify_license_text(text: str, is_notice: bool = False) -> str:
    """Heuristically classify license text into an SPDX-ish identifier."""
    low = " ".join(text.lower().split())
    if not low:
        return "Notice" if is_notice else "Unknown"

    if "gnu affero general public license" in low:
        if "version 3" in low:
            return "AGPL-3.0"
        return "AGPL-3.0"

    if "gnu lesser general public license" in low or "gnu library general public license" in low:
        if "version 3" in low:
            return "LGPL-3.0"
        if "version 2.1" in low or "version 2" in low:
            return "LGPL-2.1"
        return "LGPL-3.0"

    if "gnu general public license" in low:
        if "version 3" in low:
            return "GPL-3.0"
        if "version 2" in low:
            return "GPL-2.0"
        return "GPL-3.0"

    if "apache license" in low and ("version 2.0" in low or "2.0," in low):
        return "Apache-2.0"

    if "mozilla public license" in low and ("version 2.0" in low or "v. 2.0" in low):
        return "MPL-2.0"

    if "cc0 1.0 universal" in low or "creative commons zero" in low:
        return "CC0-1.0"

    if "creative commons attribution 4.0" in low or "cc-by-4.0" in low:
        return "CC-BY-4.0"

    if (
        "this is free and unencumbered software released into the public domain" in low
        or "unlicense.org" in low
    ):
        return "Unlicense"

    if "redistribution and use in source and binary forms" in low:
        if (
            "neither the name of" in low
            or "endorse or promote products derived from this software" in low
        ):
            return "BSD-3-Clause"
        return "BSD-2-Clause"

    if (
        "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted"
        in low
    ):
        return "ISC"

    if "permission is hereby granted, free of charge, to any person obtaining a copy" in low:
        return "MIT"

    if (
        "proprietary and confidential" in low
        or "commercial license" in low
        or ("all rights reserved" in low and "permission is hereby granted" not in low)
    ):
        return "Proprietary"

    if is_notice:
        return "Notice"

    return "Unknown"


def is_copyleft(license_id: str) -> bool:
    if not license_id:
        return False
    return bool(COPYLEFT_RE.search(license_id))


def is_unknown_license(license_id: str) -> bool:
    if not license_id:
        return True
    norm = license_id.strip().lower()
    return norm in {"unknown", "custom", "unclassified"}


def extract_copyright_lines(text: str) -> list[str]:
    """Strictly extract real copyright attribution lines, dropping prose boilerplate."""
    found: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("#/*-; ").strip()
        if not line:
            continue
        if not COPYRIGHT_LINE_RE.match(line):
            continue
        candidate = line[:200].strip()
        key = candidate.lower()
        if key not in seen:
            seen.add(key)
            found.append(candidate)
            if len(found) >= MAX_COPYRIGHT_LINES:
                break
    return found


def normalize_registry_license(raw: str) -> str:
    """Normalize a raw license name or classifier string to a canonical SPDX ID when obvious."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    low = cleaned.lower()
    if low in _LICENSE_TEMPLATES_LOWER:
        return _LICENSE_TEMPLATES_LOWER[low]
    if low in _COMMON_LICENSE_ALIASES:
        return _COMMON_LICENSE_ALIASES[low]
    for suffix in (" (mit)", " (apache-2.0)", " (bsd)"):
        if low.endswith(suffix):
            base = low[low.rfind("(") + 1 : -1]
            if base in _LICENSE_TEMPLATES_LOWER:
                return _LICENSE_TEMPLATES_LOWER[base]
    return cleaned


def match_template_ids(license_expr: str) -> tuple[list[str], list[str]]:
    """Map an SPDX license string/expression to matched LICENSE_TEMPLATES IDs and unmatched tokens."""
    if not license_expr:
        return [], []
    stripped = license_expr.strip()
    if stripped in {"Notice", "MISSING"} or stripped.startswith("Unspecified"):
        return [], []

    # Split compound expressions (OR / AND / ;) while stripping parentheses
    parts = re.split(r"\s+(?:OR|AND)\s+|;\s*", stripped)
    matched: list[str] = []
    unmatched: list[str] = []
    seen_m: set[str] = set()
    seen_u: set[str] = set()

    for part in parts:
        token = part.strip().strip("()").strip()
        if not token:
            continue
        # Handle SPDX exceptions like "GPL-2.0-only WITH Classpath-exception-2.0"
        base_token = re.split(r"\s+WITH\s+", token, maxsplit=1, flags=re.IGNORECASE)[0].strip()
        norm = normalize_registry_license(base_token)
        low = norm.lower()
        canonical = _LICENSE_TEMPLATES_LOWER.get(low)
        if canonical is None:
            # Strip SPDX qualifiers (-only, -or-later, +)
            trimmed = re.sub(r"(?:-only|-or-later|\+)$", "", low).strip()
            canonical = _LICENSE_TEMPLATES_LOWER.get(trimmed)
            if canonical is None and trimmed in _COMMON_LICENSE_ALIASES:
                canonical = _COMMON_LICENSE_ALIASES[trimmed]
        if canonical is not None:
            if canonical not in seen_m:
                seen_m.add(canonical)
                matched.append(canonical)
        else:
            if base_token not in seen_u:
                seen_u.add(base_token)
                unmatched.append(base_token)

    return matched, unmatched


def collect_templates_and_manual_review(
    root_license_files: list[dict[str, Any]],
    subfolder_licenses: list[dict[str, Any]],
    spdx_hits: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Trigger each unique LICENSE_TEMPLATE once and collect custom/unknown entries for manual review."""
    template_sources: dict[str, set[str]] = {}
    template_scopes: dict[str, set[str]] = {}
    manual_review: list[dict[str, Any]] = []
    seen_manual: set[tuple[str, str, str]] = set()

    def record_item(license_id: str, source_ref: str, scope: str, allowlisted: bool) -> None:
        if not license_id or license_id in {"Notice", "MISSING"} or license_id.startswith("Unspecified"):
            return
        matched, unmatched = match_template_ids(license_id)
        for spdx_id in matched:
            template_sources.setdefault(spdx_id, set()).add(source_ref)
            template_scopes.setdefault(spdx_id, set()).add(scope)
        if unmatched and not allowlisted:
            for raw_tok in unmatched:
                key = (scope, source_ref, raw_tok)
                if key not in seen_manual:
                    seen_manual.add(key)
                    manual_review.append(
                        {
                            "scope": scope,
                            "path": source_ref,
                            "license": raw_tok,
                            "reason": "No canonical template in LICENSE_TEMPLATES; manual legal review required.",
                        }
                    )

    for entry in root_license_files:
        if entry["role"] == "license":
            record_item(entry["license"], entry["path"], "root", entry["allowlisted"])

    for entry in subfolder_licenses:
        if entry["role"] == "license":
            record_item(entry["license"], entry["path"], "subfolder", entry["allowlisted"])

    for hit in spdx_hits:
        record_item(hit["spdx"], hit["path"], "spdx_header", hit["allowlisted"])

    for dep in dependencies:
        dep_ref = f"{dep['ecosystem']}:{dep['name']}@{dep['version']}" if dep["version"] else f"{dep['ecosystem']}:{dep['name']}"
        record_item(dep["license"], dep_ref, "dependency", dep["allowlisted"])

    triggered_templates: list[dict[str, Any]] = []
    template_actions: list[str] = []
    for spdx_id in sorted(template_sources):
        base = LICENSE_TEMPLATES[spdx_id]
        tpl_entry = {
            "spdx_id": base["spdx_id"],
            "name": base["name"],
            "category": base["category"],
            "spdx_url": base["spdx_url"],
            "required_actions": list(base["required_actions"]),
            "release_notice_template": base["release_notice_template"],
            "requires_source_offer": base["requires_source_offer"],
            "requires_notice_file": base["requires_notice_file"],
            "requires_full_text_in_release": base["requires_full_text_in_release"],
            "scopes": sorted(template_scopes[spdx_id]),
            "sources": sorted(template_sources[spdx_id]),
        }
        triggered_templates.append(tpl_entry)
        for action in base["required_actions"]:
            template_actions.append(f"[{spdx_id}] {action}")

    manual_review.sort(key=lambda m: (m["scope"], m["path"], m["license"]))
    return triggered_templates, template_actions, manual_review


def load_allowlist(
    allowlist_path: str | None,
    tool_warnings: list[str],
    root: Path | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "paths": [],
        "packages": [],
        "licenses": [],
        "reasons": {},
    }
    if not allowlist_path:
        return data
    path = Path(allowlist_path)
    if not path.is_absolute() and root is not None:
        path = root / path
    if not path.is_file():
        tool_warnings.append(f"Allowlist file not found: {allowlist_path}")
        return data
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            tool_warnings.append(f"Allowlist file must contain a JSON object: {allowlist_path}")
            return data
        data["paths"] = [str(p) for p in raw.get("paths", []) if p]
        data["packages"] = [str(p).lower() for p in raw.get("packages", []) if p]
        data["licenses"] = [str(lic).lower() for lic in raw.get("licenses", []) if lic]
        reasons = raw.get("reasons", {})
        if isinstance(reasons, dict):
            data["reasons"] = {str(k): str(v) for k, v in reasons.items()}
    except Exception as exc:
        tool_warnings.append(f"Failed to parse allowlist {allowlist_path}: {exc}")
    return data


def is_allowlisted(
    allowlist: dict[str, Any],
    *,
    path: str = "",
    package: str = "",
    ecosystem: str = "",
    license_id: str = "",
) -> bool:
    if path:
        for pattern in allowlist.get("paths", []):
            if fnmatch.fnmatch(path, pattern) or path == pattern:
                return True
    if package:
        pkg_low = package.lower()
        eco_pkg = f"{ecosystem.lower()}:{pkg_low}" if ecosystem else ""
        pkgs = allowlist.get("packages", [])
        if pkg_low in pkgs or (eco_pkg and eco_pkg in pkgs):
            return True
    if license_id:
        if license_id.lower() in allowlist.get("licenses", []):
            return True
    return False


def should_skip_dir(dir_path: Path, root: Path, output_rel: str | None) -> bool:
    name = dir_path.name
    if name in SKIP_DIRS:
        return True
    rel = normalize_rel_path(dir_path, root)
    if rel == "dist/licensing" or rel.startswith("dist/licensing/"):
        return True
    if output_rel and (rel == output_rel or rel.startswith(output_rel + "/")):
        return True
    return False


def iter_repo_files(root: Path, output_rel: str | None) -> list[Path]:
    files: list[Path] = []
    for current, dirnames, filenames in os.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(
            d for d in dirnames if not should_skip_dir(current_path / d, root, output_rel)
        )
        for filename in sorted(filenames):
            file_path = current_path / filename
            if file_path.is_file():
                files.append(file_path)
    return files


def read_text_safe(path: Path, max_bytes: int = MAX_LICENSE_READ_BYTES) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


def scan_license_files(
    root: Path,
    files: list[Path],
    allowlist: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    root_files: list[dict[str, Any]] = []
    subfolder_files: list[dict[str, Any]] = []

    for path in files:
        name = path.name
        is_license = bool(LICENSE_FILE_RE.match(name))
        is_notice = bool(NOTICE_FILE_RE.match(name))
        if not (is_license or is_notice):
            continue

        rel = normalize_rel_path(path, root)
        text = read_text_safe(path)
        lic = classify_license_text(text, is_notice=is_notice and not is_license)
        copyrights = extract_copyright_lines(text)
        role = "license" if is_license else "notice"
        allowlisted = is_allowlisted(allowlist, path=rel, license_id=lic)

        entry = {
            "path": rel,
            "role": role,
            "license": lic,
            "copyright": copyrights,
            "copyleft": is_copyleft(lic),
            "unknown": (role == "license") and is_unknown_license(lic),
            "allowlisted": allowlisted,
        }
        if path.parent == root:
            root_files.append(entry)
        else:
            subfolder_files.append(entry)

    return root_files, subfolder_files


def scan_spdx_headers(
    root: Path,
    files: list[Path],
    allowlist: dict[str, Any],
    tool_warnings: list[str],
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    scanned = 0
    for path in files:
        if path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        if scanned >= MAX_SPDX_FILES:
            tool_warnings.append(
                f"SPDX header scan capped at {MAX_SPDX_FILES} source files."
            )
            break
        try:
            if path.stat().st_size > MAX_SPDX_FILE_BYTES:
                continue
            with path.open("rb") as fh:
                head = fh.read(SPDX_HEAD_BYTES).decode("utf-8", errors="ignore")
        except Exception:
            continue
        scanned += 1
        rel = normalize_rel_path(path, root)
        for match in SPDX_HEADER_RE.finditer(head):
            spdx = normalize_license_token(match.group(1))
            if not spdx:
                continue
            allowlisted = is_allowlisted(allowlist, path=rel, license_id=spdx)
            hits.append(
                {
                    "path": rel,
                    "spdx": spdx,
                    "copyleft": is_copyleft(spdx),
                    "unknown": is_unknown_license(spdx),
                    "allowlisted": allowlisted,
                }
            )
    return hits


def _parse_node_dependencies(
    root: Path,
    allowlist: dict[str, Any],
    tool_warnings: list[str],
) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    lock_path = root / "package-lock.json"
    pkg_path = root / "package.json"

    seen_keys: set[tuple[str, str]] = set()

    if lock_path.is_file():
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            packages = lock.get("packages")
            if isinstance(packages, dict):
                for key, info in sorted(packages.items()):
                    if not key or not isinstance(info, dict):
                        continue
                    # Extract deepest package name after last node_modules/
                    marker = "node_modules/"
                    idx = key.rfind(marker)
                    name = key[idx + len(marker) :] if idx != -1 else key
                    version = str(info.get("version", ""))
                    lic_raw = info.get("license")
                    lic = _normalize_node_license(lic_raw)
                    dev = bool(info.get("dev", False))
                    if (name, version) in seen_keys:
                        continue
                    seen_keys.add((name, version))
                    deps.append(
                        _make_dep_entry(
                            ecosystem="node",
                            name=name,
                            version=version,
                            license_id=lic,
                            dev=dev,
                            source="package-lock.json",
                            allowlist=allowlist,
                        )
                    )
            else:
                tool_warnings.append(
                    "package-lock.json does not contain a v2/v3 'packages' map; skipping lockfile entries."
                )
        except Exception as exc:
            tool_warnings.append(f"Failed to parse package-lock.json: {exc}")

    if pkg_path.is_file():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
            if isinstance(pkg, dict):
                for section, is_dev in (
                    ("dependencies", False),
                    ("optionalDependencies", False),
                    ("peerDependencies", False),
                    ("devDependencies", True),
                ):
                    mapping = pkg.get(section)
                    if not isinstance(mapping, dict):
                        continue
                    for name, spec in sorted(mapping.items()):
                        if any(d["name"] == name and d["ecosystem"] == "node" for d in deps):
                            continue
                        deps.append(
                            _make_dep_entry(
                                ecosystem="node",
                                name=str(name),
                                version=str(spec),
                                license_id="Unspecified (manifest)",
                                dev=is_dev,
                                source="package.json",
                                allowlist=allowlist,
                                track_unknown=False,
                            )
                        )
        except Exception as exc:
            tool_warnings.append(f"Failed to parse package.json: {exc}")

    return deps


def _normalize_node_license(raw: Any) -> str:
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(raw, dict):
        typ = raw.get("type")
        if isinstance(typ, str) and typ.strip():
            return typ.strip()
    if isinstance(raw, list):
        parts = [_normalize_node_license(item) for item in raw]
        parts = [p for p in parts if p and p != "Unspecified (lockfile)"]
        if parts:
            return " OR ".join(parts)
    return "Unspecified (lockfile)"


def _parse_pyproject_toml(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if tomllib is not None:
        return tomllib.loads(text)
    # Minimal fallback if running on Python < 3.11
    return {}


def _extract_python_dist_license(pkg_name: str) -> str | None:
    if importlib_metadata is None:
        return None
    try:
        dist = importlib_metadata.distribution(pkg_name)
    except Exception:
        return None
    meta = dist.metadata
    lic_expr = meta.get("License-Expression")
    if lic_expr and lic_expr.strip():
        return lic_expr.strip()
    lic = meta.get("License")
    if lic and lic.strip() and len(lic.strip()) <= 80 and "\n" not in lic.strip():
        return lic.strip()
    classifiers = meta.get_all("Classifier") or []
    lic_classifiers = [
        c.split("::")[-1].strip()
        for c in classifiers
        if c.startswith("License ::")
    ]
    if lic_classifiers:
        return "; ".join(lic_classifiers)
    return None


def _extract_req_name(req_line: str) -> str:
    match = re.match(r"^\s*([A-Za-z0-9_.\-]+)", req_line)
    return match.group(1) if match else ""


def _parse_python_dependencies(
    root: Path,
    allowlist: dict[str, Any],
    tool_warnings: list[str],
) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        return deps
    try:
        data = _parse_pyproject_toml(pyproject_path)
        project = data.get("project", {}) if isinstance(data, dict) else {}
        if not isinstance(project, dict):
            return deps
        raw_deps = project.get("dependencies", [])
        if isinstance(raw_deps, list):
            for req in raw_deps:
                if not isinstance(req, str):
                    continue
                name = _extract_req_name(req)
                if not name:
                    continue
                lic = _extract_python_dist_license(name)
                if lic:
                    deps.append(
                        _make_dep_entry(
                            ecosystem="python",
                            name=name,
                            version=req.strip(),
                            license_id=lic,
                            dev=False,
                            source="importlib.metadata",
                            allowlist=allowlist,
                        )
                    )
                else:
                    deps.append(
                        _make_dep_entry(
                            ecosystem="python",
                            name=name,
                            version=req.strip(),
                            license_id="Unspecified (not installed)",
                            dev=False,
                            source="pyproject.toml",
                            allowlist=allowlist,
                            track_unknown=False,
                        )
                    )
        opt_deps = project.get("optional-dependencies", {})
        if isinstance(opt_deps, dict):
            for group, items in sorted(opt_deps.items()):
                if not isinstance(items, list):
                    continue
                is_dev = group.lower() in {"dev", "test", "tests", "lint", "docs"}
                for req in items:
                    if not isinstance(req, str):
                        continue
                    name = _extract_req_name(req)
                    if not name:
                        continue
                    if any(d["name"].lower() == name.lower() and d["ecosystem"] == "python" for d in deps):
                        continue
                    lic = _extract_python_dist_license(name)
                    deps.append(
                        _make_dep_entry(
                            ecosystem="python",
                            name=name,
                            version=req.strip(),
                            license_id=lic if lic else "Unspecified (not installed)",
                            dev=is_dev,
                            source="importlib.metadata" if lic else f"pyproject.toml[{group}]",
                            allowlist=allowlist,
                            track_unknown=bool(lic),
                        )
                    )
    except Exception as exc:
        tool_warnings.append(f"Failed to parse pyproject.toml: {exc}")
    return deps


def _parse_go_dependencies(
    root: Path,
    subfolder_licenses: list[dict[str, Any]],
    allowlist: dict[str, Any],
    tool_warnings: list[str],
) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    gomod_path = root / "go.mod"
    if not gomod_path.is_file():
        return deps
    try:
        text = gomod_path.read_text(encoding="utf-8")
        in_require = False
        vendor_licenses = [
            e["path"] for e in subfolder_licenses if e["path"].startswith("vendor/")
        ]
        if (root / "vendor").is_dir() and vendor_licenses:
            tool_warnings.append(
                f"Go vendor/ directory contains {len(vendor_licenses)} license/notice file(s) captured in subfolder scan."
            )
        for raw_line in text.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if line.startswith("require "):
                spec = line[len("require ") :].strip()
                parts = spec.split()
                if len(parts) >= 2:
                    deps.append(
                        _make_dep_entry(
                            ecosystem="go",
                            name=parts[0],
                            version=parts[1],
                            license_id="Unspecified (go.mod)",
                            dev=False,
                            source="go.mod",
                            allowlist=allowlist,
                            track_unknown=False,
                        )
                    )
                continue
            if in_require:
                parts = line.split()
                if len(parts) >= 2:
                    deps.append(
                        _make_dep_entry(
                            ecosystem="go",
                            name=parts[0],
                            version=parts[1],
                            license_id="Unspecified (go.mod)",
                            dev=False,
                            source="go.mod",
                            allowlist=allowlist,
                            track_unknown=False,
                        )
                    )
    except Exception as exc:
        tool_warnings.append(f"Failed to parse go.mod: {exc}")
    return deps


def _parse_rust_dependencies(
    root: Path,
    allowlist: dict[str, Any],
    tool_warnings: list[str],
) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    cargo_lock = root / "Cargo.lock"
    cargo_toml = root / "Cargo.toml"

    root_crate_name = ""
    root_crate_license = ""
    if cargo_toml.is_file():
        try:
            data = _parse_pyproject_toml(cargo_toml)
            pkg = data.get("package", {}) if isinstance(data, dict) else {}
            if isinstance(pkg, dict):
                root_crate_name = str(pkg.get("name", ""))
                root_crate_license = str(pkg.get("license", ""))
        except Exception as exc:
            tool_warnings.append(f"Failed to parse Cargo.toml: {exc}")

    if cargo_lock.is_file():
        try:
            text = cargo_lock.read_text(encoding="utf-8")
            blocks = re.split(r"(?m)^\[\[package\]\]\s*$", text)
            for block in blocks[1:]:
                name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
                ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
                if not name_m:
                    continue
                name = name_m.group(1)
                version = ver_m.group(1) if ver_m else ""
                if root_crate_name and name == root_crate_name and root_crate_license:
                    deps.append(
                        _make_dep_entry(
                            ecosystem="rust",
                            name=name,
                            version=version,
                            license_id=root_crate_license,
                            dev=False,
                            source="Cargo.toml",
                            allowlist=allowlist,
                        )
                    )
                else:
                    deps.append(
                        _make_dep_entry(
                            ecosystem="rust",
                            name=name,
                            version=version,
                            license_id="Unspecified (lockfile)",
                            dev=False,
                            source="Cargo.lock",
                            allowlist=allowlist,
                            track_unknown=False,
                        )
                    )
        except Exception as exc:
            tool_warnings.append(f"Failed to parse Cargo.lock: {exc}")
    elif cargo_toml.is_file():
        try:
            data = _parse_pyproject_toml(cargo_toml)
            for section, is_dev in (("dependencies", False), ("dev-dependencies", True)):
                mapping = data.get(section, {}) if isinstance(data, dict) else {}
                if not isinstance(mapping, dict):
                    continue
                for name, spec in sorted(mapping.items()):
                    ver = spec if isinstance(spec, str) else str(spec.get("version", "")) if isinstance(spec, dict) else ""
                    deps.append(
                        _make_dep_entry(
                            ecosystem="rust",
                            name=str(name),
                            version=ver,
                            license_id="Unspecified (manifest)",
                            dev=is_dev,
                            source="Cargo.toml",
                            allowlist=allowlist,
                            track_unknown=False,
                        )
                    )
        except Exception as exc:
            tool_warnings.append(f"Failed to read Cargo.toml dependencies: {exc}")

    return deps


def _make_dep_entry(
    *,
    ecosystem: str,
    name: str,
    version: str,
    license_id: str,
    dev: bool,
    source: str,
    allowlist: dict[str, Any],
    track_unknown: bool = True,
) -> dict[str, Any]:
    allowlisted = is_allowlisted(
        allowlist, package=name, ecosystem=ecosystem, license_id=license_id
    )
    unresolved = license_id.startswith("Unspecified")
    unknown = track_unknown and not unresolved and is_unknown_license(license_id)
    copyleft = is_copyleft(license_id)
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "license": license_id,
        "dev": dev,
        "source": source,
        "copyleft": copyleft,
        "unknown": unknown,
        "unresolved": unresolved,
        "allowlisted": allowlisted,
    }


def _fetch_json_url(url: str, timeout: float = 5.0) -> dict[str, Any] | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "release-licensing-audit/1.0 (stdlib)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def _lookup_pypi_license(pkg_name: str, timeout: float = 5.0) -> str | None:
    url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg_name, safe='')}/json"
    data = _fetch_json_url(url, timeout=timeout)
    if not data:
        return None
    info = data.get("info")
    if not isinstance(info, dict):
        return None
    lic_expr = info.get("license_expression")
    if isinstance(lic_expr, str) and lic_expr.strip():
        return normalize_registry_license(lic_expr.strip())
    lic = info.get("license")
    if isinstance(lic, str) and lic.strip() and len(lic.strip()) <= 80 and "\n" not in lic.strip():
        return normalize_registry_license(lic.strip())
    classifiers = info.get("classifiers")
    if isinstance(classifiers, list):
        lic_classifiers = [
            normalize_registry_license(c.split("::")[-1].strip())
            for c in classifiers
            if isinstance(c, str) and c.startswith("License ::")
        ]
        lic_classifiers = [c for c in lic_classifiers if c]
        if lic_classifiers:
            return "; ".join(dict.fromkeys(lic_classifiers))
    return None


def _lookup_npm_license(pkg_name: str, timeout: float = 5.0) -> str | None:
    encoded = urllib.parse.quote(pkg_name, safe="@")
    url = f"https://registry.npmjs.org/{encoded}"
    data = _fetch_json_url(url, timeout=timeout)
    if not data:
        return None
    lic_raw = data.get("license")
    if not lic_raw:
        dist_tags = data.get("dist-tags")
        versions = data.get("versions")
        if isinstance(dist_tags, dict) and isinstance(versions, dict):
            latest = dist_tags.get("latest")
            if isinstance(latest, str) and isinstance(versions.get(latest), dict):
                lic_raw = versions[latest].get("license")
    lic = _normalize_node_license(lic_raw)
    if lic and not lic.startswith("Unspecified"):
        return normalize_registry_license(lic)
    return None


def resolve_registry_licenses(
    dependencies: list[dict[str, Any]],
    allowlist: dict[str, Any],
    tool_warnings: list[str],
    timeout: float = 5.0,
) -> int:
    """Resolve unresolved Python/Node dependency licenses via PyPI/npm JSON APIs (cached, non-fatal)."""
    cache: dict[tuple[str, str], str | None] = {}
    resolved_count = 0
    for dep in dependencies:
        if not dep.get("unresolved"):
            continue
        eco = dep["ecosystem"]
        name = dep["name"]
        if eco not in {"python", "node"}:
            continue
        key = (eco, name.lower())
        if key not in cache:
            if eco == "python":
                cache[key] = _lookup_pypi_license(name, timeout=timeout)
            else:
                cache[key] = _lookup_npm_license(name, timeout=timeout)
        found = cache[key]
        if found:
            dep["license"] = found
            dep["source"] = "pypi" if eco == "python" else "npm-registry"
            dep["unresolved"] = False
            dep["copyleft"] = is_copyleft(found)
            dep["unknown"] = is_unknown_license(found)
            dep["allowlisted"] = is_allowlisted(
                allowlist, package=name, ecosystem=eco, license_id=found
            )
            resolved_count += 1
    return resolved_count


def scan_dependencies(
    root: Path,
    subfolder_licenses: list[dict[str, Any]],
    allowlist: dict[str, Any],
    tool_warnings: list[str],
) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    deps.extend(_parse_node_dependencies(root, allowlist, tool_warnings))
    deps.extend(_parse_python_dependencies(root, allowlist, tool_warnings))
    deps.extend(_parse_go_dependencies(root, subfolder_licenses, allowlist, tool_warnings))
    deps.extend(_parse_rust_dependencies(root, allowlist, tool_warnings))
    deps.sort(key=lambda d: (d["ecosystem"], d["name"].lower(), d["version"]))
    return deps


def evaluate_fail_on(
    fail_on_raw: str,
    root_license_files: list[dict[str, Any]],
    subfolder_licenses: list[dict[str, Any]],
    spdx_hits: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
) -> tuple[list[str], list[str]]:
    tokens = [t.strip().lower() for t in fail_on_raw.split(",") if t.strip()]
    if not tokens or tokens == ["none"]:
        return ["none"], []
    active = [t for t in tokens if t != "none"]
    reasons: list[str] = []

    has_root_license = any(e["role"] == "license" for e in root_license_files)
    if "missing_root" in active and not has_root_license:
        reasons.append("missing_root: no root LICENSE/COPYING/UNLICENSE file found")

    if "unknown" in active:
        unknown_items = (
            [e["path"] for e in root_license_files if e["unknown"] and not e["allowlisted"]]
            + [e["path"] for e in subfolder_licenses if e["unknown"] and not e["allowlisted"]]
            + [f"{h['path']} ({h['spdx']})" for h in spdx_hits if h["unknown"] and not h["allowlisted"]]
            + [f"{d['ecosystem']}:{d['name']}" for d in dependencies if d["unknown"] and not d["allowlisted"]]
        )
        if unknown_items:
            reasons.append(f"unknown: {len(unknown_items)} unclassified license(s)")

    if "copyleft" in active:
        copyleft_items = (
            [e["path"] for e in root_license_files if e["copyleft"] and not e["allowlisted"]]
            + [e["path"] for e in subfolder_licenses if e["copyleft"] and not e["allowlisted"]]
            + [f"{h['path']} ({h['spdx']})" for h in spdx_hits if h["copyleft"] and not h["allowlisted"]]
            + [f"{d['ecosystem']}:{d['name']} ({d['license']})" for d in dependencies if d["copyleft"] and not d["allowlisted"]]
        )
        if copyleft_items:
            reasons.append(f"copyleft: {len(copyleft_items)} copyleft license(s) detected")

    return active, reasons


def build_obligations_checklist(all_licenses: set[str]) -> list[str]:
    items = [
        "- Retain copyright notices and license texts for the root repository and all bundled/vendored components.",
    ]
    upper = {lic.upper() for lic in all_licenses}
    if any("APACHE" in lic for lic in upper):
        items.append(
            "- Apache-2.0: Preserve NOTICE files where present and document material modifications to Apache-licensed files."
        )
    if any("BSD-3" in lic for lic in upper):
        items.append(
            "- BSD-3-Clause: Do not use copyright holders' or contributors' names to endorse or promote derived products without permission."
        )
    if any("MPL" in lic for lic in upper):
        items.append(
            "- MPL-2.0: Make modified MPL-licensed files available under MPL-2.0."
        )
    if any(token in lic for lic in upper for token in ("AGPL", "LGPL", "GPL")):
        items.append(
            "- Copyleft (GPL/LGPL/AGPL): Review linking/distribution obligations and ensure corresponding source code is offered as required."
        )
    if any("CC-BY" in lic for lic in upper):
        items.append(
            "- CC-BY-4.0: Provide appropriate credit, link to the license, and indicate if changes were made."
        )
    if any(is_unknown_license(lic) for lic in all_licenses):
        items.append(
            "- Unknown licenses: Manually inspect and verify distribution rights before public release."
        )
    return items


def _sanitize_rel_path(rel_path: str) -> str:
    """Convert a repo-relative path into a flat, filesystem-safe filename."""
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p and p not in {".", ".."}]
    sanitized = [re.sub(r"[^A-Za-z0-9._-]", "_", p) for p in parts]
    return "__".join(sanitized) if sanitized else "license_file"


def _fetch_text_url(url: str, timeout: float = 5.0) -> tuple[str | None, int | None, str | None]:
    """Fetch a UTF-8 text document via stdlib urllib. Returns (text, status_code, error)."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "release-licensing-audit/1.0 (stdlib)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        return raw.decode("utf-8", errors="replace"), 200, None
    except urllib.error.HTTPError as exc:
        return None, exc.code, f"HTTP {exc.code}: {exc.reason}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, None, str(exc)


def _fetch_spdx_license_text(
    spdx_id: str,
    timeout: float = 5.0,
) -> tuple[str | None, str | None, str | None]:
    """Fetch canonical SPDX full license text from spdx/license-list-data (v3.26.0, fallback main)."""
    remote_id = SPDX_TEXT_FILE_ALIASES.get(spdx_id, spdx_id)
    encoded = urllib.parse.quote(remote_id, safe="")
    primary_url = SPDX_TEXT_URL_TEMPLATE.format(ref=SPDX_DATA_REF, spdx_id=encoded)
    text, status, err = _fetch_text_url(primary_url, timeout=timeout)
    if text is not None:
        return text, primary_url, None
    if status == 404:
        fallback_url = SPDX_TEXT_URL_TEMPLATE.format(ref="main", spdx_id=encoded)
        fb_text, _fb_status, fb_err = _fetch_text_url(fallback_url, timeout=timeout)
        if fb_text is not None:
            return fb_text, fallback_url, None
        return None, fallback_url, f"v3.26.0 returned 404; main fallback failed: {fb_err}"
    return None, primary_url, err


def _source_pointer_for_ref(ref: str) -> str:
    """Return a clean upstream Source: URL/pointer for a component reference."""
    if ref.startswith("python:"):
        pkg = ref[len("python:") :].split("@", 1)[0].strip()
        if pkg:
            return f"https://pypi.org/project/{urllib.parse.quote(pkg, safe='')}/"
    if ref.startswith("node:"):
        pkg = ref[len("node:") :].split("@", 1)[0].strip()
        if pkg:
            return f"https://www.npmjs.com/package/{urllib.parse.quote(pkg, safe='@')}"
    if ref.startswith("go:"):
        mod = ref[len("go:") :].split("@", 1)[0].strip()
        if mod and "." in mod.split("/")[0]:
            return f"https://{mod}"
    if ref.startswith("rust:"):
        crate = ref[len("rust:") :].split("@", 1)[0].strip()
        if crate:
            return f"https://crates.io/crates/{urllib.parse.quote(crate, safe='')}"
    return ref


def build_license_bundle(
    *,
    root: Path,
    out_dir: Path,
    triggered_templates: list[dict[str, Any]],
    root_license_files: list[dict[str, Any]],
    subfolder_licenses: list[dict[str, Any]],
    manual_review_required: list[dict[str, Any]],
    bundle_texts: bool,
    bundle_custom: bool,
    tool_warnings: list[str],
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Assemble self-contained LICENSES/ directory and BUNDLE_MANIFEST.json."""
    licenses_dir = out_dir / "LICENSES"
    if bundle_texts or bundle_custom:
        licenses_dir.mkdir(parents=True, exist_ok=True)

    files_map: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, Any]] = []
    spdx_links: dict[str, str] = {}
    notice_links: dict[str, str] = {}
    custom_links: dict[str, str] = {}

    if bundle_texts:
        for tpl in triggered_templates:
            spdx_id = tpl["spdx_id"]
            text, used_url, err = _fetch_spdx_license_text(spdx_id, timeout=timeout)
            if text is not None:
                dest_file = licenses_dir / f"{spdx_id}.txt"
                data = text.encode("utf-8")
                dest_file.write_bytes(data)
                rel_out = f"LICENSES/{spdx_id}.txt"
                files_map[rel_out] = {
                    "kind": "spdx-text",
                    "spdx_id": spdx_id,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": len(data),
                    "source_url": used_url,
                    "covered": list(tpl["sources"]),
                }
                spdx_links[spdx_id] = rel_out
            else:
                msg = f"Failed to fetch SPDX license text for {spdx_id}: {err or 'unknown error'}"
                tool_warnings.append(msg)
                errors.append(
                    {
                        "kind": "spdx-text",
                        "spdx_id": spdx_id,
                        "source_url": used_url,
                        "error": err or "unknown error",
                        "covered": list(tpl["sources"]),
                    }
                )

    if bundle_custom:
        for entry in root_license_files + subfolder_licenses:
            if entry.get("role") != "notice":
                continue
            src_rel = entry["path"]
            src_file = root / src_rel
            if not src_file.is_file():
                continue
            dest_name = _sanitize_rel_path(src_rel)
            dest_file = licenses_dir / "NOTICES" / dest_name
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            data = src_file.read_bytes()
            dest_file.write_bytes(data)
            rel_out = f"LICENSES/NOTICES/{dest_name}"
            files_map[rel_out] = {
                "kind": "notice",
                "spdx_id": None,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "source_path": src_rel,
                "covered": [src_rel],
            }
            notice_links[src_rel] = rel_out

        copied_custom: set[str] = set()
        for item in manual_review_required:
            if item.get("scope") not in {"root", "subfolder"}:
                continue
            src_rel = item["path"]
            if src_rel in copied_custom:
                continue
            src_file = root / src_rel
            if not src_file.is_file():
                continue
            copied_custom.add(src_rel)
            dest_name = _sanitize_rel_path(src_rel)
            dest_file = licenses_dir / "custom" / dest_name
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            data = src_file.read_bytes()
            dest_file.write_bytes(data)
            rel_out = f"LICENSES/custom/{dest_name}"
            files_map[rel_out] = {
                "kind": "custom",
                "spdx_id": item.get("license"),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "source_path": src_rel,
                "covered": [src_rel],
            }
            custom_links[src_rel] = rel_out

    manifest_path = out_dir / "BUNDLE_MANIFEST.json"
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "bundle_texts_enabled": bundle_texts,
        "bundle_custom_enabled": bundle_custom,
        "spdx_data_ref": SPDX_DATA_REF,
        "file_count": len(files_map),
        "error_count": len(errors),
        "files": {k: files_map[k] for k in sorted(files_map)},
        "errors": errors,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "licenses_dir": str(licenses_dir) if (bundle_texts or bundle_custom) else "",
        "manifest_path": str(manifest_path),
        "manifest": manifest,
        "spdx_links": spdx_links,
        "notice_links": notice_links,
        "custom_links": custom_links,
    }


def render_notices_markdown(
    report: dict[str, Any],
    bundle_info: dict[str, Any] | None = None,
) -> str:
    """Render deterministic template-based THIRD_PARTY_NOTICES.md (no volatile timestamps)."""
    spdx_links = bundle_info.get("spdx_links", {}) if bundle_info else {}
    notice_links = bundle_info.get("notice_links", {}) if bundle_info else {}
    custom_links = bundle_info.get("custom_links", {}) if bundle_info else {}

    lines: list[str] = [
        "# Third-Party Notices",
        "",
        "This file is automatically generated by the template-based release licensing audit workflow.",
        "",
        "## Triggered Compliance Templates & Required Actions",
        "",
    ]

    triggered_templates = report.get("triggered_templates", [])
    if triggered_templates:
        for tpl in triggered_templates:
            flags: list[str] = [tpl["category"]]
            if tpl["requires_source_offer"]:
                flags.append("source offer required")
            if tpl["requires_notice_file"]:
                flags.append("preserve NOTICE")
            if tpl["requires_full_text_in_release"]:
                flags.append("include full text in release")
            lines.append(f"### {tpl['spdx_id']} — {tpl['name']} ({', '.join(flags)})")
            lines.append("")
            local_text_link = spdx_links.get(tpl["spdx_id"])
            if local_text_link:
                lines.append(f"- Bundled license text: [{local_text_link}]({local_text_link})")
            lines.append(f"- Canonical SPDX URL: {tpl['spdx_url']}")
            lines.append(f"- Triggered in: `{', '.join(tpl['scopes'])}`")
            sources_preview = tpl["sources"][:12]
            extra = len(tpl["sources"]) - len(sources_preview)
            source_str = ", ".join(f"`{s}`" for s in sources_preview)
            if extra > 0:
                source_str += f", ... (+{extra} more)"
            lines.append(f"- Affected paths/packages: {source_str}")
            if tpl["requires_source_offer"] or is_copyleft(tpl["spdx_id"]):
                pointer = (
                    _source_pointer_for_ref(tpl["sources"][0])
                    if tpl["sources"]
                    else tpl["spdx_url"]
                )
                lines.append(f"Source: {pointer}")
            lines.append("- Required actions:")
            for action in tpl["required_actions"]:
                lines.append(f"  - {action}")
            lines.append(f"- Release notice template: {tpl['release_notice_template']}")
            lines.append("")
    else:
        lines.append("- No canonical SPDX license templates were triggered.")
        lines.append("")

    lines.extend(["## Manual Review Required", ""])
    manual_review = report.get("manual_review_required", [])
    if manual_review:
        lines.extend(
            [
                "| Scope | Path / Package | Detected License | Bundled Copy | Reason |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in manual_review:
            custom_link = custom_links.get(item["path"])
            bundled_cell = f"[{custom_link}]({custom_link})" if custom_link else "-"
            lines.append(
                f"| {item['scope']} | `{item['path']}` | `{item['license']}` | {bundled_cell} | {item['reason']} |"
            )
    else:
        lines.append("- No custom or unrecognized licenses require manual review.")

    lines.extend(["", "## Root & Subfolder Attributions", ""])
    root_files = report["root_license_files"]
    sub_files = report["subfolder_licenses"]
    combined_files = [("root", e) for e in root_files] + [("subfolder", e) for e in sub_files]
    if combined_files:
        lines.extend(
            [
                "| Scope | Path | License | Role | Copyright | Bundled File | Flags |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for scope, entry in combined_files:
            flags_list: list[str] = []
            if entry["copyleft"]:
                flags_list.append("copyleft")
            if entry["unknown"]:
                flags_list.append("unknown")
            if entry["allowlisted"]:
                flags_list.append("allowlisted")
            flags_str = ", ".join(flags_list) if flags_list else "-"
            cp_str = "; ".join(entry["copyright"]) if entry["copyright"] else "-"
            bundled_link = ""
            if entry["role"] == "notice" and entry["path"] in notice_links:
                lnk = notice_links[entry["path"]]
                bundled_link = f"[{lnk}]({lnk})"
            elif entry["path"] in custom_links:
                lnk = custom_links[entry["path"]]
                bundled_link = f"[{lnk}]({lnk})"
            elif entry["role"] == "license":
                matched_ids, _ = match_template_ids(entry["license"])
                linked = [
                    f"[{spdx_links[sid]}]({spdx_links[sid]})"
                    for sid in matched_ids
                    if sid in spdx_links
                ]
                bundled_link = ", ".join(linked)
            bundled_cell = bundled_link if bundled_link else "-"
            lines.append(
                f"| {scope} | `{entry['path']}` | **{entry['license']}** | {entry['role']} | {cp_str} | {bundled_cell} | {flags_str} |"
            )
    else:
        lines.append("- No root, subfolder, or vendored license/notice files detected.")

    spdx_hits = report["spdx_hits"]
    if spdx_hits:
        lines.extend(["", "## SPDX Header Attributions", ""])
        for hit in sorted(spdx_hits, key=lambda h: (h["path"], h["spdx"])):
            tag = " (allowlisted)" if hit["allowlisted"] else ""
            flag = " [copyleft]" if hit["copyleft"] else ""
            lines.append(f"- `{hit['path']}` — `{hit['spdx']}`{flag}{tag}")

    deps = report["dependencies"]
    counts = report["counts"]
    lines.extend(["", "## Dependencies Summary", ""])
    if deps:
        resolved_deps = sum(1 for d in deps if not d.get("unresolved"))
        unresolved_deps = sum(1 for d in deps if d.get("unresolved"))
        lines.append(
            f"- Total dependencies: **{len(deps)}** (resolved: **{resolved_deps}**, unresolved: **{unresolved_deps}**)"
        )
        lines.append("")
        lines.extend(
            [
                "| Ecosystem | Package | Version | License | Status | Scope | Source |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for dep in deps:
            scope = "dev" if dep["dev"] else "runtime"
            status = "unresolved" if dep.get("unresolved") else "resolved"
            lic = dep["license"]
            if dep["allowlisted"]:
                lic = f"{lic} (allowlisted)"
            lines.append(
                f"| {dep['ecosystem']} | `{dep['name']}` | `{dep['version']}` | {lic} | {status} | {scope} | `{dep['source']}` |"
            )
    else:
        lines.append("- No dependency metadata files detected or scanned.")

    lines.extend(["", "## Summary Counts", ""])
    lines.append(f"- Triggered templates: **{len(triggered_templates)}**")
    lines.append(f"- Manual review items: **{len(manual_review)}**")
    lines.append(f"- Root copyleft (active): **{counts['root_copyleft_count']}**")
    lines.append(f"- Third-party copyleft (active): **{counts['third_party_copyleft_count']}**")
    lines.append(f"- Unknown (active): **{counts['unknown_count']}**")
    lines.append(f"- Unresolved dependencies: **{counts['unresolved_count']}**")
    if bundle_info:
        lines.append(
            f"- Bundled license files: **{bundle_info['manifest']['file_count']}** (errors: **{bundle_info['manifest']['error_count']}**)"
        )
    lines.append("")
    return "\n".join(lines)


def render_changelog_markdown(
    report: dict[str, Any],
    previous_notices: str | None,
    new_notices: str,
) -> str:
    counts = report["counts"]
    tpl_ids = [t["spdx_id"] for t in report.get("triggered_templates", [])]
    lines = [
        "# Licensing Changelog",
        "",
        "## Current Summary",
        "",
        f"- Root license: **{report['root_license']}**",
        f"- Triggered templates: **{', '.join(tpl_ids) if tpl_ids else 'none'}**",
        f"- Manual review items: **{len(report.get('manual_review_required', []))}**",
        f"- Subfolder/vendored license files: **{counts['subfolder_license_count']}**",
        f"- SPDX header hits: **{counts['spdx_hit_count']}**",
        f"- Dependencies scanned: **{counts['dependency_count']}** (unresolved: **{counts['unresolved_count']}**)",
        f"- Copyleft findings (non-allowlisted): **{counts['copyleft_count']}** (root: **{counts['root_copyleft_count']}**, third-party: **{counts['third_party_copyleft_count']}**)",
        f"- Unknown findings (non-allowlisted): **{counts['unknown_count']}**",
        "",
        "## Triggered Template Actions",
        "",
    ]

    template_actions = report.get("template_actions", [])
    if template_actions:
        for action in template_actions:
            lines.append(f"- {action}")
    else:
        lines.append("- No template actions triggered.")

    lines.extend(["", "## Changes Since Previous Notices", ""])

    if previous_notices is None:
        lines.append("- Initial notices generation (no previous notices file found).")
    elif previous_notices == new_notices:
        lines.append("- No changes since previous notices file.")
    else:
        diff_lines = list(
            difflib.unified_diff(
                previous_notices.splitlines(),
                new_notices.splitlines(),
                fromfile="previous",
                tofile="current",
                lineterm="",
                n=0,
            )
        )
        added = [l[1:] for l in diff_lines if l.startswith("+") and not l.startswith("+++")]
        removed = [l[1:] for l in diff_lines if l.startswith("-") and not l.startswith("---")]
        lines.append(f"- Lines added: **{len(added)}**")
        lines.append(f"- Lines removed: **{len(removed)}**")
        if added:
            lines.append("- Sample additions:")
            for item in added[:10]:
                lines.append(f"  - `{item}`")
        if removed:
            lines.append("- Sample removals:")
            for item in removed[:10]:
                lines.append(f"  - `{item}`")
    lines.append("")
    return "\n".join(lines)


def render_summary_markdown(report: dict[str, Any]) -> str:
    counts = report["counts"]
    status = "PASS" if report["passed"] else "FAIL"
    tpl_ids = [t["spdx_id"] for t in report.get("triggered_templates", [])]
    lines = [
        "<!-- release-licensing-audit -->",
        f"### Release Licensing Audit ({status})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Root license | `{report['root_license']}` |",
        f"| Triggered templates | `{', '.join(tpl_ids) if tpl_ids else 'none'}` |",
        f"| Manual review items | {len(report.get('manual_review_required', []))} |",
        f"| Subfolder/vendored files | {counts['subfolder_license_count']} |",
        f"| Dependencies | {counts['dependency_count']} (unresolved: {counts['unresolved_count']}) |",
        f"| SPDX header hits | {counts['spdx_hit_count']} |",
        f"| Copyleft (root / third-party) | {counts['root_copyleft_count']} / {counts['third_party_copyleft_count']} |",
        f"| Unknown (active) | {counts['unknown_count']} |",
        f"| Notices changed | `{str(report['changed']).lower()}` |",
        f"| Policy (`fail_on`) | `{', '.join(report['fail_on'])}` |",
    ]
    if report.get("template_actions"):
        lines.extend(["", "**Required Template Actions:**", ""])
        for action in report["template_actions"]:
            lines.append(f"- {action}")
    if report.get("manual_review_required"):
        lines.extend(["", "**Manual Review Required:**", ""])
        for item in report["manual_review_required"]:
            lines.append(f"- `{item['path']}` (`{item['license']}`)")
    if report["fail_reasons"]:
        lines.extend(["", "**Policy violations:**", ""])
        for reason in report["fail_reasons"]:
            lines.append(f"- {reason}")
    if report["tool_warnings"]:
        lines.extend(["", "**Warnings:**", ""])
        for warning in report["tool_warnings"]:
            lines.append(f"- {warning}")
    lines.append("")
    return "\n".join(lines)


def run_audit(
    *,
    root: Path,
    notices_path: str = "THIRD_PARTY_NOTICES.md",
    report_path: str = "licensing-report.json",
    changelog_path: str = "CHANGELOG_LICENSING.md",
    output_dir: str = "dist/licensing",
    fail_on: str = "none",
    allowlist_path: str = "",
    scan_dependencies_flag: bool = True,
    scan_spdx_headers_flag: bool = True,
    resolve_registry: bool = False,
    include_changelog: bool = True,
    bundle_texts: bool = True,
    bundle_custom: bool = True,
    github_output_path: str = "",
) -> dict[str, Any]:
    root = root.resolve()
    out_dir = Path(output_dir)
    if not out_dir.is_absolute():
        out_dir = root / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        output_rel = out_dir.relative_to(root).as_posix()
    except ValueError:
        output_rel = None

    tool_warnings: list[str] = []
    allowlist = load_allowlist(allowlist_path or None, tool_warnings, root=root)
    files = iter_repo_files(root, output_rel)

    root_license_files, subfolder_licenses = scan_license_files(root, files, allowlist)
    spdx_hits = (
        scan_spdx_headers(root, files, allowlist, tool_warnings)
        if scan_spdx_headers_flag
        else []
    )
    dependencies = (
        scan_dependencies(root, subfolder_licenses, allowlist, tool_warnings)
        if scan_dependencies_flag
        else []
    )
    if resolve_registry and dependencies:
        resolve_registry_licenses(dependencies, allowlist, tool_warnings)

    root_lic_entry = next((e for e in root_license_files if e["role"] == "license"), None)
    root_license = root_lic_entry["license"] if root_lic_entry else "MISSING"

    root_copyleft_count = sum(
        1 for e in root_license_files if e["copyleft"] and not e["allowlisted"]
    )
    third_party_copyleft_count = (
        sum(1 for e in subfolder_licenses if e["copyleft"] and not e["allowlisted"])
        + sum(1 for h in spdx_hits if h["copyleft"] and not h["allowlisted"])
        + sum(1 for d in dependencies if d["copyleft"] and not d["allowlisted"])
    )
    copyleft_count = root_copyleft_count + third_party_copyleft_count
    unknown_count = (
        sum(1 for e in root_license_files if e["unknown"] and not e["allowlisted"])
        + sum(1 for e in subfolder_licenses if e["unknown"] and not e["allowlisted"])
        + sum(1 for h in spdx_hits if h["unknown"] and not h["allowlisted"])
        + sum(1 for d in dependencies if d["unknown"] and not d["allowlisted"])
    )
    unresolved_count = sum(
        1 for d in dependencies if d.get("unresolved") and not d["allowlisted"]
    )
    allowlisted_count = (
        sum(1 for e in root_license_files if e["allowlisted"])
        + sum(1 for e in subfolder_licenses if e["allowlisted"])
        + sum(1 for h in spdx_hits if h["allowlisted"])
        + sum(1 for d in dependencies if d["allowlisted"])
    )

    triggered_templates, template_actions, manual_review_required = (
        collect_templates_and_manual_review(
            root_license_files, subfolder_licenses, spdx_hits, dependencies
        )
    )
    triggered_template_ids = ",".join(t["spdx_id"] for t in triggered_templates)

    active_fail_on, fail_reasons = evaluate_fail_on(
        fail_on, root_license_files, subfolder_licenses, spdx_hits, dependencies
    )

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "root_license": root_license,
        "root_license_files": root_license_files,
        "subfolder_licenses": subfolder_licenses,
        "spdx_hits": spdx_hits,
        "dependencies": dependencies,
        "triggered_templates": triggered_templates,
        "template_actions": template_actions,
        "manual_review_required": manual_review_required,
        "counts": {
            "subfolder_license_count": len(subfolder_licenses),
            "spdx_hit_count": len(spdx_hits),
            "dependency_count": len(dependencies),
            "copyleft_count": copyleft_count,
            "root_copyleft_count": root_copyleft_count,
            "third_party_copyleft_count": third_party_copyleft_count,
            "unknown_count": unknown_count,
            "unresolved_count": unresolved_count,
            "allowlisted_count": allowlisted_count,
        },
        "has_findings": bool(copyleft_count or unknown_count or root_license == "MISSING"),
        "changed": False,
        "fail_on": active_fail_on,
        "fail_reasons": fail_reasons,
        "passed": len(fail_reasons) == 0,
        "tool_warnings": tool_warnings,
        "allowlist_path": allowlist_path,
    }

    bundle_info = build_license_bundle(
        root=root,
        out_dir=out_dir,
        triggered_templates=triggered_templates,
        root_license_files=root_license_files,
        subfolder_licenses=subfolder_licenses,
        manual_review_required=manual_review_required,
        bundle_texts=bundle_texts,
        bundle_custom=bundle_custom,
        tool_warnings=tool_warnings,
    )

    notices_target = Path(notices_path)
    if not notices_target.is_absolute():
        notices_target = root / notices_path
    previous_notices = (
        notices_target.read_text(encoding="utf-8") if notices_target.is_file() else None
    )

    new_notices = render_notices_markdown(report, bundle_info=bundle_info)
    changed = previous_notices != new_notices
    report["changed"] = changed
    report["bundle"] = {
        "licenses_dir": bundle_info["licenses_dir"],
        "manifest_path": bundle_info["manifest_path"],
        "file_count": bundle_info["manifest"]["file_count"],
        "error_count": bundle_info["manifest"]["error_count"],
    }

    out_notices_file = out_dir / Path(notices_path).name
    out_report_file = out_dir / Path(report_path).name
    out_changelog_file = out_dir / Path(changelog_path).name
    out_summary_file = out_dir / "summary.md"

    out_notices_file.write_text(new_notices, encoding="utf-8")
    out_report_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    changelog_out_str = ""
    if include_changelog:
        changelog_text = render_changelog_markdown(report, previous_notices, new_notices)
        out_changelog_file.write_text(changelog_text, encoding="utf-8")
        changelog_out_str = str(out_changelog_file)

    summary_text = render_summary_markdown(report)
    out_summary_file.write_text(summary_text, encoding="utf-8")

    outputs = {
        "has_findings": str(report["has_findings"]).lower(),
        "changed": str(changed).lower(),
        "root_license": root_license,
        "subfolder_license_count": str(len(subfolder_licenses)),
        "dependency_count": str(len(dependencies)),
        "copyleft_count": str(copyleft_count),
        "third_party_copyleft_count": str(third_party_copyleft_count),
        "unknown_count": str(unknown_count),
        "unresolved_count": str(unresolved_count),
        "triggered_template_ids": triggered_template_ids,
        "notices_path": str(out_notices_file),
        "report_path": str(out_report_file),
        "changelog_path": changelog_out_str,
        "summary_path": str(out_summary_file),
        "licenses_dir": bundle_info["licenses_dir"],
        "bundle_manifest_path": bundle_info["manifest_path"],
        "passed": str(report["passed"]).lower(),
    }
    report["outputs"] = outputs

    if github_output_path:
        with open(github_output_path, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")

    return report


def parse_bool(value: str) -> bool:
    low = value.strip().lower()
    if low in {"1", "true", "yes", "on"}:
        return True
    if low in {"0", "false", "no", "off"}:
        return False
    raise argparse.ArgumentTypeError(f"Expected boolean, got: {value!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit repository licenses and generate deterministic notices."
    )
    parser.add_argument("--root", default=".", help="Repository root to scan")
    parser.add_argument(
        "--notices-path",
        default="THIRD_PARTY_NOTICES.md",
        help="Existing notices path to diff against (and output filename)",
    )
    parser.add_argument(
        "--report-path",
        default="licensing-report.json",
        help="JSON report filename inside output-dir",
    )
    parser.add_argument(
        "--changelog-path",
        default="CHANGELOG_LICENSING.md",
        help="Changelog snippet filename inside output-dir",
    )
    parser.add_argument(
        "--output-dir",
        default="dist/licensing",
        help="Directory to write generated outputs",
    )
    parser.add_argument(
        "--fail-on",
        default="none",
        help="Comma-separated failure policy: none|missing_root|unknown|copyleft",
    )
    parser.add_argument(
        "--allowlist-path",
        default="",
        help="Optional JSON allowlist file path",
    )
    parser.add_argument(
        "--scan-dependencies",
        type=parse_bool,
        default=True,
        help="Scan lightweight dependency metadata (true/false)",
    )
    parser.add_argument(
        "--scan-spdx-headers",
        type=parse_bool,
        default=True,
        help="Scan SPDX-License-Identifier headers (true/false)",
    )
    parser.add_argument(
        "--resolve-registry",
        type=parse_bool,
        default=False,
        help="Resolve unresolved Python/Node deps via PyPI/npm JSON APIs (true/false)",
    )
    parser.add_argument(
        "--include-changelog",
        type=parse_bool,
        default=True,
        help="Write licensing changelog snippet (true/false)",
    )
    parser.add_argument(
        "--bundle-texts",
        type=parse_bool,
        default=True,
        help="Fetch canonical SPDX full license texts into LICENSES/<SPDX-ID>.txt (true/false)",
    )
    parser.add_argument(
        "--bundle-custom",
        type=parse_bool,
        default=True,
        help="Copy NOTICE* files to LICENSES/NOTICES/ and custom/unrecognized license files to LICENSES/custom/ (true/false)",
    )
    parser.add_argument(
        "--github-output",
        default="",
        help="Optional path to append GITHUB_OUTPUT key=value pairs",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_audit(
        root=Path(args.root),
        notices_path=args.notices_path,
        report_path=args.report_path,
        changelog_path=args.changelog_path,
        output_dir=args.output_dir,
        fail_on=args.fail_on,
        allowlist_path=args.allowlist_path,
        scan_dependencies_flag=args.scan_dependencies,
        scan_spdx_headers_flag=args.scan_spdx_headers,
        resolve_registry=args.resolve_registry,
        include_changelog=args.include_changelog,
        bundle_texts=args.bundle_texts,
        bundle_custom=args.bundle_custom,
        github_output_path=args.github_output,
    )
    if not report["passed"]:
        for reason in report["fail_reasons"]:
            print(f"ERROR: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
