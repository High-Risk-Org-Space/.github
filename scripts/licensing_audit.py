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
import json
import os
import re
import sys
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

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
}

LICENSE_FILE_RE = re.compile(
    r"^(licen[cs]e|copying|unlicense)([._-].*)?$", re.IGNORECASE
)
NOTICE_FILE_RE = re.compile(r"^notice([._-].*)?$", re.IGNORECASE)

COPYRIGHT_RE = re.compile(
    r"(?:^|\b)(copyright(?:\s+\(c\)|\s*©)?\s+.+)$", re.IGNORECASE
)
COPYRIGHT_SYMBOL_RE = re.compile(r"(©\s*\d{4}[^\n]*|\(c\)\s*\d{4}[^\n]*)", re.IGNORECASE)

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
    found: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("#/*-; ").strip()
        if not line:
            continue
        match = COPYRIGHT_RE.search(line)
        candidate = match.group(1).strip() if match else ""
        if not candidate:
            sym_match = COPYRIGHT_SYMBOL_RE.search(line)
            if sym_match:
                candidate = sym_match.group(1).strip()
        if candidate:
            candidate = candidate[:200]
            key = candidate.lower()
            if key not in seen:
                seen.add(key)
                found.append(candidate)
                if len(found) >= MAX_COPYRIGHT_LINES:
                    break
    return found


def load_allowlist(allowlist_path: str | None, tool_warnings: list[str]) -> dict[str, Any]:
    data: dict[str, Any] = {
        "paths": [],
        "packages": [],
        "licenses": [],
        "reasons": {},
    }
    if not allowlist_path:
        return data
    path = Path(allowlist_path)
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
    unknown = (
        track_unknown
        and not license_id.startswith("Unspecified")
        and is_unknown_license(license_id)
    )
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
        "allowlisted": allowlisted,
    }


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


def render_notices_markdown(report: dict[str, Any]) -> str:
    """Render deterministic THIRD_PARTY_NOTICES.md (no volatile timestamps)."""
    lines: list[str] = [
        "# Third-Party Notices",
        "",
        "This file is automatically generated by the release licensing audit workflow.",
        "",
        "## Root Repository License",
        "",
    ]

    root_files = report["root_license_files"]
    if root_files:
        for entry in root_files:
            tag = " (allowlisted)" if entry["allowlisted"] else ""
            lines.append(f"- `{entry['path']}` — **{entry['license']}** ({entry['role']}){tag}")
            for cp in entry["copyright"]:
                lines.append(f"  - {cp}")
    else:
        lines.append("- None detected (missing root license file).")

    lines.extend(["", "## Subfolder & Vendored Licenses", ""])
    sub_files = report["subfolder_licenses"]
    if sub_files:
        for entry in sub_files:
            tag = " (allowlisted)" if entry["allowlisted"] else ""
            flag = " [copyleft]" if entry["copyleft"] else ""
            lines.append(f"- `{entry['path']}` — **{entry['license']}** ({entry['role']}){flag}{tag}")
            for cp in entry["copyright"]:
                lines.append(f"  - {cp}")
    else:
        lines.append("- No subfolder or vendored license/notice files detected.")

    spdx_hits = report["spdx_hits"]
    if spdx_hits:
        lines.extend(["", "## SPDX Header Attributions", ""])
        for hit in sorted(spdx_hits, key=lambda h: (h["path"], h["spdx"])):
            tag = " (allowlisted)" if hit["allowlisted"] else ""
            flag = " [copyleft]" if hit["copyleft"] else ""
            lines.append(f"- `{hit['path']}` — `{hit['spdx']}`{flag}{tag}")

    deps = report["dependencies"]
    lines.extend(["", "## Dependencies", ""])
    if deps:
        lines.extend(
            [
                "| Ecosystem | Package | Version | License | Scope | Source |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for dep in deps:
            scope = "dev" if dep["dev"] else "runtime"
            lic = dep["license"]
            if dep["allowlisted"]:
                lic = f"{lic} (allowlisted)"
            lines.append(
                f"| {dep['ecosystem']} | `{dep['name']}` | `{dep['version']}` | {lic} | {scope} | `{dep['source']}` |"
            )
    else:
        lines.append("- No dependency metadata files detected or scanned.")

    all_licenses: set[str] = set()
    for entry in root_files + sub_files:
        all_licenses.add(entry["license"])
    for hit in spdx_hits:
        all_licenses.add(hit["spdx"])
    for dep in deps:
        all_licenses.add(dep["license"])

    lines.extend(["", "## Obligations Checklist", ""])
    lines.extend(build_obligations_checklist(all_licenses))
    lines.append("")
    return "\n".join(lines)


def render_changelog_markdown(
    report: dict[str, Any],
    previous_notices: str | None,
    new_notices: str,
) -> str:
    counts = report["counts"]
    lines = [
        "# Licensing Changelog",
        "",
        "## Current Summary",
        "",
        f"- Root license: **{report['root_license']}**",
        f"- Subfolder/vendored license files: **{counts['subfolder_license_count']}**",
        f"- SPDX header hits: **{counts['spdx_hit_count']}**",
        f"- Dependencies scanned: **{counts['dependency_count']}**",
        f"- Copyleft findings (non-allowlisted): **{counts['copyleft_count']}**",
        f"- Unknown findings (non-allowlisted): **{counts['unknown_count']}**",
        "",
        "## Changes Since Previous Notices",
        "",
    ]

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
    lines = [
        "<!-- release-licensing-audit -->",
        f"### Release Licensing Audit ({status})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Root license | `{report['root_license']}` |",
        f"| Subfolder/vendored files | {counts['subfolder_license_count']} |",
        f"| Dependencies | {counts['dependency_count']} |",
        f"| SPDX header hits | {counts['spdx_hit_count']} |",
        f"| Copyleft (active) | {counts['copyleft_count']} |",
        f"| Unknown (active) | {counts['unknown_count']} |",
        f"| Notices changed | `{str(report['changed']).lower()}` |",
        f"| Policy (`fail_on`) | `{', '.join(report['fail_on'])}` |",
    ]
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
    include_changelog: bool = True,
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
    resolved_allowlist = allowlist_path
    if allowlist_path and not Path(allowlist_path).is_absolute():
        candidate = root / allowlist_path
        if candidate.is_file() or not Path(allowlist_path).is_file():
            resolved_allowlist = str(candidate)
    allowlist = load_allowlist(resolved_allowlist or None, tool_warnings)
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

    root_lic_entry = next((e for e in root_license_files if e["role"] == "license"), None)
    root_license = root_lic_entry["license"] if root_lic_entry else "MISSING"

    copyleft_count = (
        sum(1 for e in root_license_files if e["copyleft"] and not e["allowlisted"])
        + sum(1 for e in subfolder_licenses if e["copyleft"] and not e["allowlisted"])
        + sum(1 for h in spdx_hits if h["copyleft"] and not h["allowlisted"])
        + sum(1 for d in dependencies if d["copyleft"] and not d["allowlisted"])
    )
    unknown_count = (
        sum(1 for e in root_license_files if e["unknown"] and not e["allowlisted"])
        + sum(1 for e in subfolder_licenses if e["unknown"] and not e["allowlisted"])
        + sum(1 for h in spdx_hits if h["unknown"] and not h["allowlisted"])
        + sum(1 for d in dependencies if d["unknown"] and not d["allowlisted"])
    )
    allowlisted_count = (
        sum(1 for e in root_license_files if e["allowlisted"])
        + sum(1 for e in subfolder_licenses if e["allowlisted"])
        + sum(1 for h in spdx_hits if h["allowlisted"])
        + sum(1 for d in dependencies if d["allowlisted"])
    )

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
        "counts": {
            "subfolder_license_count": len(subfolder_licenses),
            "spdx_hit_count": len(spdx_hits),
            "dependency_count": len(dependencies),
            "copyleft_count": copyleft_count,
            "unknown_count": unknown_count,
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

    notices_target = Path(notices_path)
    if not notices_target.is_absolute():
        notices_target = root / notices_path
    previous_notices = (
        notices_target.read_text(encoding="utf-8") if notices_target.is_file() else None
    )

    new_notices = render_notices_markdown(report)
    changed = previous_notices != new_notices
    report["changed"] = changed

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
        "unknown_count": str(unknown_count),
        "notices_path": str(out_notices_file),
        "report_path": str(out_report_file),
        "changelog_path": changelog_out_str,
        "summary_path": str(out_summary_file),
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
        "--include-changelog",
        type=parse_bool,
        default=True,
        help="Write licensing changelog snippet (true/false)",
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
        include_changelog=args.include_changelog,
        github_output_path=args.github_output,
    )
    if not report["passed"]:
        for reason in report["fail_reasons"]:
            print(f"ERROR: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
