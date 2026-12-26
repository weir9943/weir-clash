#!/usr/bin/env python3
"""Repository and release-binary hygiene checks for Weir.

Modes:
  source         Scan tracked source text for non-English comments/templates, unplanned
                 CJK in lang-en code paths, and local identity/path/test fingerprints.
  binary         Scan a release PE for local user/workspace path leaks and, for lang-en,
                 unplanned CJK string literals in read-only data sections.
  dev-guard      Compare new Dev update manifests against the currently published rolling
                 Dev feed manifests and reject version downgrades (fail closed).

The script itself stays ASCII-only. Allowed subscription parser terms are built
from Unicode escapes so the whitelist never puts CJK text into repository files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

CJK_RE = re.compile("[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")

# Exact CJK matching terms retained in English binaries only for parsing
# external subscription metadata rows and free-form Chinese node names.
# Do not add UI, CLI, error, or log copy; keep this script ASCII-only.
ALLOWED_PARSER_TERMS = [
    # Proxy selector-group aliases parsed by crates/weir-core/src/data_plane.rs
    "\u8282\u70b9\u9009\u62e9",  # primary selector group
    "\u4ee3\u7406",  # proxy alias

    # Region inference keywords from crates/weir-contract/src/region.rs
    # HK (Hong Kong)
    "\u9999\u6e2f",
    "\u6e2f\u5c9b",
    "\u4e5d\u9f99",
    "\u65b0\u754c",
    # TW (Taiwan)
    "\u53f0\u6e7e",
    "\u53f0\u7063",
    "\u53f0\u5317",
    "\u81fa\u5317",
    "\u65b0\u5317",
    "\u6843\u56ed",
    "\u53f0\u4e2d",
    "\u53f0\u5357",
    "\u9ad8\u96c4",
    "\u82b1\u83b2",
    # JP (Japan)
    "\u65e5\u672c",
    "\u4e1c\u4eac",
    "\u6771\u4eac",
    "\u5927\u962a",
    "\u540d\u53e4\u5c4b",
    "\u6a2a\u6ee8",
    "\u57fc\u7389",
    "\u672d\u5e4c",
    "\u798f\u5188",
    "\u51b2\u7ef3",
    # SG (Singapore)
    "\u65b0\u52a0\u5761",
    "\u72ee\u57ce",
    # KR (South Korea)
    "\u97e9\u56fd",
    "\u97d3\u570b",
    "\u9996\u5c14",
    "\u9996\u723e",
    "\u91dc\u5c71",
    "\u4ec1\u5ddd",
    # MY (Malaysia)
    "\u9a6c\u6765\u897f\u4e9a",
    "\u99ac\u4f86\u897f\u4e9e",
    "\u5409\u9686\u5761",
    "\u65b0\u5c71",
    "\u69df\u57ce",
    # IN (India)
    "\u5370\u5ea6",
    "\u5b5f\u4e70",
    "\u65b0\u5fb7\u91cc",
    "\u5fb7\u91cc",
    "\u73ed\u52a0\u7f57\u5c14",
    "\u91d1\u5948",
    # TH (Thailand)
    "\u6cf0\u56fd",
    "\u6cf0\u570b",
    "\u66fc\u8c37",
    "\u6e05\u8fc8",
    "\u666e\u5409",
    # VN (Vietnam)
    "\u8d8a\u5357",
    "\u80e1\u5fd7\u660e",
    "\u6cb3\u5185",
    "\u5c98\u6e2f",
    # PH (Philippines)
    "\u83f2\u5f8b\u5bbe",
    "\u83f2\u5f8b\u8cd3",
    "\u9a6c\u5c3c\u62c9",
    "\u5bbf\u52a1",
    # ID (Indonesia)
    "\u5370\u5c3c",
    "\u5370\u5ea6\u5c3c\u897f\u4e9a",
    "\u5370\u5ea6\u5c3c\u897f\u4e9e",
    "\u96c5\u52a0\u8fbe",
    "\u6cd7\u6c34",
    "\u5df4\u5398",
    # AU (Australia)
    "\u6fb3\u5927\u5229\u4e9a",
    "\u6fb3\u6d32",
    "\u6089\u5c3c",
    "\u58a8\u5c14\u672c",
    "\u5e03\u91cc\u65af\u73ed",
    "\u73c0\u65af",
    # NZ (New Zealand)
    "\u65b0\u897f\u5170",
    "\u7d10\u897f\u862d",
    "\u5965\u514b\u5170",
    "\u60e0\u7075\u987f",
    # MO (Macau)
    "\u6fb3\u95e8",
    "\u6fb3\u9580",
    "\u6c39\u4ed4",
    # UK (United Kingdom)
    "\u82f1\u56fd",
    "\u82f1\u570b",
    "\u4f26\u6566",
    "\u66fc\u5f7b\u65af\u7279",
    "\u4f2f\u660e\u7ff0",
    "\u7231\u4e01\u5821",
    # DE (Germany)
    "\u5fb7\u56fd",
    "\u5fb7\u570b",
    "\u6cd5\u5170\u514b\u798f",
    "\u67cf\u6797",
    "\u6155\u5c3c\u9ed1",
    "\u6c49\u5821",
    # FR (France)
    "\u6cd5\u56fd",
    "\u6cd5\u570b",
    "\u5df4\u9ece",
    "\u9a6c\u8d5b",
    "\u91cc\u6602",
    # IT (Italy)
    "\u610f\u5927\u5229",
    "\u7fa9\u5927\u5229",
    "\u7c73\u5170",
    "\u7f57\u9a6c",
    "\u90fd\u7075",
    "\u5a01\u5c3c\u65af",
    # NL (Netherlands)
    "\u8377\u5170",
    "\u8377\u862d",
    "\u963f\u59c6\u65af\u7279\u4e39",
    "\u9e7f\u7279\u4e39",
    # TR (Turkey)
    "\u571f\u8033\u5176",
    "\u4f0a\u65af\u5766\u5e03\u5c14",
    "\u5b89\u5361\u62c9",
    # RU (Russia)
    "\u4fc4\u7f57\u65af",
    "\u4fc4\u7f85\u65af",
    "\u83ab\u65af\u79d1",
    "\u5723\u5f7c\u5f97\u5821",
    "\u7b26\u62c9\u8fea\u6c83\u65af\u6258\u514b",
    # CH (Switzerland)
    "\u745e\u58eb",
    "\u82cf\u9ece\u4e16",
    "\u65e5\u5185\u74e6",
    # SE (Sweden)
    "\u745e\u5178",
    "\u65af\u5fb7\u54e5\u5c14\u6469",
    "\u54e5\u5fb7\u5821",
    # ES (Spain)
    "\u897f\u73ed\u7259",
    "\u9a6c\u5fb7\u91cc",
    "\u5df4\u585e\u7f57\u90a3",
    "\u74e6\u4f26\u897f\u4e9a",
    # PL (Poland)
    "\u6ce2\u5170",
    "\u6ce2\u862d",
    "\u534e\u6c99",
    "\u514b\u62c9\u79d1\u592b",
    # IE (Ireland)
    "\u7231\u5c14\u5170",
    "\u611b\u723e\u862d",
    "\u90fd\u67cf\u6797",
    # FI (Finland)
    "\u82ac\u5170",
    "\u82ac\u862d",
    "\u8d6b\u5c14\u8f9b\u57fa",
    # NO (Norway)
    "\u632a\u5a01",
    "\u5965\u65af\u9646",
    # UA (Ukraine)
    "\u4e4c\u514b\u5170",
    "\u70cf\u514b\u862d",
    "\u57fa\u8f85",
    "\u54c8\u5c14\u79d1\u592b",
    "\u6556\u5fb7\u8428",
    # US (United States)
    "\u7f8e\u56fd",
    "\u7f8e\u570b",
    "\u6d1b\u6749\u77f6",
    "\u65e7\u91d1\u5c71",
    "\u7845\u8c37",
    "\u7ebd\u7ea6",
    "\u897f\u96c5\u56fe",
    "\u829d\u52a0\u54e5",
    "\u8fbe\u62c9\u65af",
    "\u8fc8\u963f\u5bc6",
    "\u534e\u76db\u987f",
    "\u6ce2\u58eb\u987f",
    "\u51e4\u51f0\u57ce",
    "\u4e39\u4f5b",
    "\u62c9\u65af\u7ef4\u52a0\u65af",
    "\u5723\u4f55\u585e",
    "\u4f11\u65af\u987f",
    "\u4e9a\u7279\u5170\u5927",
    "\u6ce2\u7279\u5170",
    # CA (Canada)
    "\u52a0\u62ff\u5927",
    "\u591a\u4f26\u591a",
    "\u6e29\u54e5\u534e",
    "\u8499\u7279\u5229\u5c14",
    "\u5361\u5c14\u52a0\u91cc",
    "\u6e25\u592a\u534e",
    # BR (Brazil)
    "\u5df4\u897f",
    "\u5723\u4fdd\u7f57",
    "\u91cc\u7ea6",
    "\u91cc\u7ea6\u70ed\u5185\u5362",
    # AR (Argentina)
    "\u963f\u6839\u5ef7",
    "\u5e03\u5b9c\u8bfa\u65af\u827e\u5229\u65af",
    # MX (Mexico)
    "\u58a8\u897f\u54e5",
    "\u58a8\u897f\u54e5\u57ce",
    # CL (Chile)
    "\u667a\u5229",
    "\u5723\u5730\u4e9a\u54e5",
    "\u74e6\u5c14\u5e15\u83b1\u7d22",
    # AE (United Arab Emirates)
    "\u963f\u8054\u914b",
    "\u963f\u806f\u914b",
    "\u8fea\u62dc",
    "\u675c\u62dc",
    "\u963f\u5e03\u624e\u6bd4",
    # IL (Israel)
    "\u4ee5\u8272\u5217",
    "\u7279\u62c9\u7ef4\u592b",
    "\u8036\u8def\u6492\u51b7",
    # ZA (South Africa)
    "\u5357\u975e",
    "\u7ea6\u7ff0\u5185\u65af\u5821",
    "\u5f00\u666e\u6566",

    # Subscription metadata matcher keywords from crates/weir-contract/src/node_filter.rs
    "\u5b98\u7f51",
    "\u7f51\u5740",
    "\u57df\u540d",
    "\u5269\u4f59\u6d41\u91cf",
    "\u6c38\u4e45\u6d41\u91cf",
    "\u603b\u6d41\u91cf",
    "\u5df2\u7528\u6d41\u91cf",
    "\u6d41\u91cf\u91cd\u7f6e",
    "\u6d41\u91cf",
    "\u8ddd\u79bb\u4e0b\u6b21\u91cd\u7f6e",
    "\u5957\u9910",
    "\u5230\u671f",
    "\u8fc7\u671f",
    "\u91cd\u7f6e",
    "\u7eed\u8d39",
    "\u5931\u8054",
    "\u901a\u77e5",
    "\u516c\u544a",
    "\u5ba2\u670d",
    "\u7535\u62a5",
    "\u7fa4",  # fragment of the "tg group" metadata matcher
    "\u9891\u9053",
    "\u8ba2\u9605\u5730\u5740",
    "\u6700\u65b0\u5730\u5740",
    "\u53d1\u5e03\u9875",
    "\u8282\u70b9\u8d2d\u4e70",
]

# Parser modules may contain raw CJK only when every contiguous run segments
# into the exact ALLOWED_PARSER_TERMS entries above.
PARSER_ALLOWED_FILES = {
    "crates/weir-contract/src/lib.rs",
    "crates/weir-contract/src/node_filter.rs",
    "crates/weir-contract/src/region.rs",
    "crates/weir-core/src/data_plane.rs",
}

RELEASE_PINS_TOP_KEYS = {
    "schema_version",
    "version",
    "repo",
    "release_channel",
    "rolling_tag",
    "release_contract",
    "mihomo",
    "tun_service",
    "runners",
    "audit",
}
RELEASE_LATEST_KEYS = [
    "schema_version",
    "version",
    "tag",
    "published_date",
    "repo",
    "mihomo_version",
    "assets",
    "zh",
    "en",
    "setup",
    "portable",
    "verification",
    "sha256sums",
    "minisig_url",
    "installer_signatures",
    "minisign_public_key",
    "filename",
    "url",
    "size",
    "sha256",
]
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_BASE_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
VERSION_DEV_VERSION_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)-dev[-.]([0-9]+)$")

PAIR_RE = re.compile(
    r'weir_text!\s*\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)',
    re.S,
)

BS = "\\"
FORBIDDEN_SOURCE_PATTERNS = [
    ("windows_user_root", "C:" + BS + "Users" + BS),
    ("windows_user_root_fwd", "C:" + "/" + "Users" + "/"),
    ("workspace_path", "TR" + BS + "weir" + "-prototype"),
    ("workspace_path_fwd", "TR/weir" + "-prototype"),
    ("deploy_path", "Desktop" + BS + "Weir"),
    ("deploy_path_fwd", "Desktop" + "/" + "Weir"),
    ("cleanroom_name", "weir-release-" + "cleanroom"),
    ("repo_owner", "weir" + "-desktop"),
    ("test_token_tuic", "tuic-" + "443"),
    ("test_token_reality", "vless-" + "relity"),
    ("test_token_isp", "China" + "net"),
    ("test_token_ip1", "59." + "37"),
    ("test_token_ip2", "113." + "82"),
    ("test_token_ip3", "66." + "154"),
    ("test_token_vendor", "Multi" + "com"),
    ("test_token_asn", "AS" + "35916"),
]

TEXT_SUFFIXES = {".rs", ".js", ".ps1", ".py", ".toml", ".yml", ".yaml", ".json", ".md", ".hbs", ".txt", ".html", ".nsi", ".nsh"}
SKIP_DIRS = {"target", ".git", "node_modules", "__pycache__"}


def is_cjk_char(ch: str) -> bool:
    return bool(CJK_RE.match(ch))


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def iter_source_files(root: Path, subdir: str):
    base = root / subdir
    if not base.exists():
        return
    for p in sorted(base.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in TEXT_SUFFIXES or p.name in {"build.rs", "Cargo.toml"}:
            yield p


def rust_scan(text: str):
    """Return (comments, code_without_comments). Comments are (line, text)."""
    i = 0
    n = len(text)
    line = 1
    out_code = []
    comments = []
    block = 0
    block_start = 0
    block_buf = []
    in_str = False
    in_raw = 0
    raw_hashes = 0
    in_char = False
    while i < n:
        c = text[i]
        if block > 0:
            if c == "/" and i + 1 < n and text[i + 1] == "*":
                block += 1
                i += 2
                continue
            if c == "*" and i + 1 < n and text[i + 1] == "/":
                block -= 1
                i += 2
                if block == 0:
                    body = "".join(block_buf)
                    for off, ln in enumerate(body.split("\n")):
                        comments.append((block_start + off, ln))
                    block_buf = []
                continue
            if c == "\n":
                line += 1
                out_code.append("\n")
            else:
                out_code.append(" ")
            block_buf.append(c)
            i += 1
            continue
        if in_raw > 0:
            out_code.append(c)
            if c == '"' and text.startswith("#" * raw_hashes, i + 1):
                seg = "#" * raw_hashes
                out_code.append(seg)
                i += 1 + raw_hashes
                in_raw = 0
                raw_hashes = 0
                continue
            if c == "\n":
                line += 1
            i += 1
            continue
        if in_str:
            out_code.append(c)
            if c == "\\" and i + 1 < n:
                out_code.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            if c == "\n":
                line += 1
            i += 1
            continue
        if in_char:
            out_code.append(c)
            if c == "\\" and i + 1 < n:
                out_code.append(text[i + 1])
                i += 2
                continue
            if c == "'":
                in_char = False
            if c == "\n":
                line += 1
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j < 0:
                j = n
            comments.append((line, text[i:j]))
            out_code.append(" " * (j - i))
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            block = 1
            block_start = line
            block_buf = []
            out_code.append("  ")
            i += 2
            continue
        if c == "r" and i + 1 < n and text[i + 1] in '#"':
            j = i + 1
            h = 0
            while j < n and text[j] == "#":
                h += 1
                j += 1
            if j < n and text[j] == '"':
                in_raw = 1
                raw_hashes = h
                out_code.append(text[i:j + 1])
                i = j + 1
                continue
        if c == '"':
            in_str = True
            out_code.append(c)
            i += 1
            continue
        if c == "'":
            m = re.match(r"'(\\.|[^'\\\n])'", text[i:])
            if m:
                out_code.append(m.group(0))
                i += m.end()
                continue
        if c == "\n":
            line += 1
        out_code.append(c)
        i += 1
    return comments, "".join(out_code)


def js_comments(text: str):
    comments = []
    i = 0
    n = len(text)
    line = 1
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j < 0:
                j = n
            comments.append((line, text[i:j]))
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j < 0:
                j = n
            seg = text[i:j + 2]
            for off, ln in enumerate(seg.split("\n")):
                comments.append((line + off, ln))
            line += seg.count("\n")
            i = j + 2
            continue
        if c in ('"', "'", "`"):
            q = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            continue
        if c == "\n":
            line += 1
        i += 1
    return comments


def hash_comments(text: str):
    comments = []
    for idx, raw in enumerate(text.splitlines(), 1):
        stripped = raw.lstrip()
        if stripped.startswith("#"):
            comments.append((idx, raw))
        elif "#" in raw:
            pos = raw.find("#")
            if CJK_RE.search(raw[pos:]) and not stripped.startswith(("http", '"', "'")):
                comments.append((idx, raw[pos:]))
    return comments


def strip_test_module(code: str) -> str:
    lines = code.splitlines(keepends=True)
    out = []
    for line in lines:
        if re.match(r"^\s*#\[cfg\(test\)\]", line):
            break
        out.append(line)
    return "".join(out)


def format_hits(hits):
    summaries = []
    for f, ln, t in hits[:40]:
        digest = hashlib.sha256(t.strip().encode("utf-8", "replace")).hexdigest()[:16]
        summaries.append({"file": f, "line": ln, "sha256": digest})
    return summaries


def version_base(value):
    trimmed = str(value).strip().lstrip("v")
    return re.split(r"[-+]", trimmed, maxsplit=1)[0]


def parse_release_version(value):
    """Return a comparable key for the Dev display form X.Y.Z-dev-N."""
    if not isinstance(value, str):
        raise ValueError("manifest version must be a string")
    match = VERSION_DEV_VERSION_RE.match(value)
    if not match:
        raise ValueError(f"unsupported Dev manifest version syntax: {value!r}")
    major, minor, patch, number = match.groups()
    return ((int(major), int(minor), int(patch)), int(number))


def read_manifest_dev_version(path: Path) -> str:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} root must be an object")
    channels = data.get("channels")
    if not isinstance(channels, dict):
        raise ValueError(f"{path.name} is missing the channels object")
    dev = channels.get("dev")
    if not isinstance(dev, dict):
        raise ValueError(f"{path.name} is missing channels.dev")
    version = dev.get("version")
    if not isinstance(version, str) or not version:
        raise ValueError(f"{path.name} is missing channels.dev.version")
    return version


def check_dev_guard(new_dir: Path, current_dir: Path, expected_version: str):
    failures = []
    transitions = []
    for lang in ("zh", "en"):
        name = f"update-manifest-{lang}.json"
        new_path = new_dir / name
        if not new_path.is_file():
            failures.append(f"new {name} is missing from {new_dir}")
            continue
        try:
            new_version = read_manifest_dev_version(new_path)
            new_key = parse_release_version(new_version)
        except (OSError, ValueError) as exc:
            failures.append(f"new {name} cannot be parsed: {exc}")
            continue
        if expected_version and new_version != expected_version:
            failures.append(
                f"new {name} version {new_version} does not match build version {expected_version}"
            )
        current_path = current_dir / name
        if not current_path.is_file():
            transitions.append({"lang": lang, "current": "", "new": new_version, "result": "bootstrap"})
            continue
        try:
            current_version = read_manifest_dev_version(current_path)
            current_key = parse_release_version(current_version)
        except (OSError, ValueError) as exc:
            failures.append(f"published Dev {name} cannot be parsed: {exc}")
            continue
        result = "allowed" if new_key >= current_key else "downgrade"
        transitions.append({"lang": lang, "current": current_version, "new": new_version, "result": result})
        if result == "downgrade":
            failures.append(
                f"refusing rolling Dev feed downgrade for {lang}: published {current_version}, new {new_version}"
            )
    return {
        "mode": "dev-guard",
        "ok": not failures,
        "failures": failures,
        "metrics": {"expected_version": expected_version, "transitions": transitions},
    }


def check_release_pins(root: Path):
    failures = []
    metrics = {}
    pins_path = root / "release-pins.json"
    if not pins_path.is_file():
        return {
            "mode": "pins",
            "ok": False,
            "failures": ["release-pins.json is missing"],
            "metrics": metrics,
        }
    try:
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "mode": "pins",
            "ok": False,
            "failures": [f"release-pins.json is not valid JSON: {exc}"],
            "metrics": metrics,
        }
    if not isinstance(pins, dict):
        failures.append("release-pins.json root must be an object")
        pins = {}
    if set(pins.keys()) != RELEASE_PINS_TOP_KEYS:
        failures.append("release-pins.json top-level keys drifted from the fixed schema")
    if pins.get("schema_version") != 1:
        failures.append("release-pins.json schema_version must be 1")

    cargo_toml = root / "Cargo.toml"
    cargo_version = ""
    if cargo_toml.is_file():
        cargo_text = cargo_toml.read_text(encoding="utf-8", errors="replace")
        pkg_match = re.search(r"(?ms)^\[package\]\s*\n(.*?)(?=\n\[|\Z)", cargo_text)
        if pkg_match:
            ver_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pkg_match.group(1))
            if ver_match:
                cargo_version = ver_match.group(1)
    pin_version = pins.get("version")
    if not isinstance(pin_version, str) or pin_version != cargo_version:
        failures.append("release-pins.json version does not match Cargo.toml [package].version")
    version_kind = ""
    if isinstance(pin_version, str) and VERSION_BASE_RE.match(pin_version):
        version_kind = "dev"
    if not version_kind:
        failures.append("release-pins.json version must be an X.Y.Z base version on the Dev-only track")
    metrics["version"] = pin_version if isinstance(pin_version, str) else ""
    metrics["version_kind"] = version_kind
    if isinstance(pin_version, str) and pin_version:
        notes_root = root / "release-notes"
        notes_candidates = [
            notes_root / f"RELEASE_NOTES_v{pin_version}.md",
            notes_root / f"RELEASE_NOTES_v{version_base(pin_version)}.md",
        ]
        notes_file = next((item for item in notes_candidates if item.is_file()), None)
        if notes_file is None:
            failures.append(
                "release-notes Markdown for the pinned version is missing from the public repository"
            )
        else:
            notes_text = notes_file.read_text(encoding="utf-8", errors="replace")
            if "## " not in notes_text or "English" not in notes_text or "\u7b80\u4f53\u4e2d\u6587" not in notes_text:
                failures.append(
                    "release-notes Markdown must contain bilingual grouped sections for structured release_notes"
                )
            metrics["release_notes_file"] = rel_posix(notes_file, root)
    if pins.get("repo") != "weir9943/weir-clash":
        failures.append("release-pins.json repo must be weir9943/weir-clash")
    if pins.get("release_channel") != "dev":
        failures.append("release-pins.json release_channel must be dev")
    rolling_tag = pins.get("rolling_tag")
    if not isinstance(rolling_tag, str) or not re.match(r"^[A-Za-z0-9._-]+$", rolling_tag):
        failures.append("release-pins.json rolling_tag is invalid")
    metrics["release_channel"] = pins.get("release_channel", "")
    metrics["rolling_tag"] = rolling_tag if isinstance(rolling_tag, str) else ""

    release_contract = pins.get("release_contract") if isinstance(pins.get("release_contract"), dict) else {}
    if release_contract.get("asset_count") != 16:
        failures.append("release-pins.json release_contract.asset_count must be 16")
    if release_contract.get("sha256sums") != "SHA256SUMS.txt":
        failures.append("release-pins.json release_contract.sha256sums must be SHA256SUMS.txt")

    mihomo = pins.get("mihomo") if isinstance(pins.get("mihomo"), dict) else {}
    mihomo_version = mihomo.get("version")
    mihomo_url = mihomo.get("url")
    zip_sha = mihomo.get("zip_sha256")
    exe_sha = mihomo.get("exe_sha256")
    if not isinstance(mihomo_version, str) or not re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+$", mihomo_version):
        failures.append("release-pins.json mihomo.version is invalid")
    if not isinstance(mihomo_url, str) or f"/download/{mihomo_version}/" not in mihomo_url or not mihomo_url.endswith(f"-{mihomo_version}.zip"):
        failures.append("release-pins.json mihomo.url does not match mihomo.version")
    if not isinstance(zip_sha, str) or not HEX64_RE.match(zip_sha):
        failures.append("release-pins.json mihomo.zip_sha256 is invalid")
    if not isinstance(exe_sha, str) or not HEX64_RE.match(exe_sha):
        failures.append("release-pins.json mihomo.exe_sha256 is invalid")
    if zip_sha == exe_sha:
        failures.append("release-pins.json mihomo zip and exe hashes must differ")
    metrics["mihomo_version"] = mihomo_version if isinstance(mihomo_version, str) else ""

    tun_service = pins.get("tun_service") if isinstance(pins.get("tun_service"), dict) else {}
    tun_version = tun_service.get("version")
    tun_epoch = tun_service.get("protocol_epoch")
    if not isinstance(tun_version, str) or not tun_version:
        failures.append("release-pins.json tun_service.version is invalid")
    if not isinstance(tun_epoch, int):
        failures.append("release-pins.json tun_service.protocol_epoch is invalid")

    tun_rs = root / "crates" / "weir-core" / "src" / "tun.rs"
    tun_text = tun_rs.read_text(encoding="utf-8", errors="replace") if tun_rs.is_file() else ""
    service_match = re.search(r'BUNDLED_TUN_SERVICE_VERSION:\s*&str\s*=\s*"([^"]+)"', tun_text)
    epoch_match = re.search(r"PROTOCOL_EPOCH:\s*u16\s*=\s*(\d+)", tun_text)
    pin_match = re.search(r'PINNED_CORE_SHA256:\s*&str\s*=\s*"([0-9a-f]{64})"', tun_text)
    if not service_match or service_match.group(1) != tun_version:
        failures.append("release-pins.json tun_service.version does not match tun.rs")
    if not epoch_match or int(epoch_match.group(1)) != tun_epoch:
        failures.append("release-pins.json tun_service.protocol_epoch does not match tun.rs")
    mihomo_anchor_ok = bool(pin_match and isinstance(exe_sha, str) and pin_match.group(1) == exe_sha)
    if not mihomo_anchor_ok:
        failures.append("release-pins.json mihomo.exe_sha256 does not match tun.rs PINNED_CORE_SHA256")
    metrics["mihomo_anchor_ok"] = mihomo_anchor_ok
    metrics["tun_service_version"] = tun_version if isinstance(tun_version, str) else ""
    metrics["tun_protocol_epoch"] = tun_epoch if isinstance(tun_epoch, int) else 0

    runners = pins.get("runners") if isinstance(pins.get("runners"), dict) else {}
    ci_runner = runners.get("ci")
    release_runner = runners.get("release")
    rationale = runners.get("release_rationale")
    if not isinstance(ci_runner, str) or not ci_runner or not isinstance(release_runner, str) or not release_runner:
        failures.append("release-pins.json runners.ci/release are invalid")
    if not isinstance(rationale, str) or not rationale.strip() or CJK_RE.search(rationale):
        failures.append("release-pins.json runners.release_rationale must be English text")

    audit = pins.get("audit") if isinstance(pins.get("audit"), dict) else {}
    audit_version = audit.get("cargo_audit_version")
    lockfiles = audit.get("lockfiles")
    if not isinstance(audit_version, str) or not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", audit_version):
        failures.append("release-pins.json audit.cargo_audit_version is invalid")
    if not isinstance(lockfiles, list) or not lockfiles or not all(isinstance(item, str) and re.match(r"^[A-Za-z0-9._/-]+$", item) and ".." not in item.split("/") for item in lockfiles):
        failures.append("release-pins.json audit.lockfiles is invalid")
        lockfiles = []
    for lockfile in lockfiles:
        if not (root / lockfile).is_file():
            failures.append(f"release-pins.json audit lockfile is missing: {lockfile}")

    ci_path = root / ".github" / "workflows" / "ci.yml"
    release_path = root / ".github" / "workflows" / "release.yml"
    ci_text = ci_path.read_text(encoding="utf-8", errors="replace") if ci_path.is_file() else ""
    release_text = release_path.read_text(encoding="utf-8", errors="replace") if release_path.is_file() else ""
    if not ci_text:
        failures.append("ci.yml is missing")
    if not release_text:
        failures.append("release.yml is missing")
    ci_runs = re.findall(r"(?m)^\s+runs-on:\s*(\S+)\s*$", ci_text)
    if not ci_runs or any(value != ci_runner for value in ci_runs):
        failures.append("ci.yml runs-on values do not match release-pins.json runners.ci")
    release_runs = re.findall(r"(?m)^\s+runs-on:\s*(\S+)\s*$", release_text)
    if not release_runs or any(value != release_runner for value in release_runs):
        failures.append("release.yml runs-on values do not match release-pins.json runners.release")
    for name, text in (("ci.yml", ci_text), ("release.yml", release_text)):
        if 'verify-hygiene.py env >> "$GITHUB_ENV"' not in text:
            failures.append(f"{name} does not load release-pins.json into env")
        if "tool: cargo-audit@${{ env.CARGO_AUDIT_VERSION }}" not in text:
            failures.append(f"{name} does not install cargo-audit from release-pins.json")
        if "CARGO_AUDIT_LOCKFILES" not in text or "cargo audit -f" not in text:
            failures.append(f"{name} does not audit lockfiles from release-pins.json")
        if re.search(r"tool:\s*cargo-audit@[0-9]", text):
            failures.append(f"{name} still hardcodes the cargo-audit version")
        if re.search(r"MIHOMO_(ZIP|EXE)_SHA256:\s*[0-9a-f]{64}", text):
            failures.append(f"{name} still hardcodes mihomo hashes")
        if "./scripts/build_release.ps1 -Task tun-service" not in text:
            failures.append(f"{name} does not build the TUN service through the pinned release script")
    build_script_path = root / "scripts" / "build_release.ps1"
    build_script_text = (
        build_script_path.read_text(encoding="utf-8", errors="replace")
        if build_script_path.is_file()
        else ""
    )
    if "$env:WEIR_MIHOMO_SHA256 = $pinnedMihomoSha256" not in build_script_text:
        failures.append("build_release.ps1 does not inject the pinned core anchor into the TUN installer build")
    vendor_build_rs = root / "vendor" / "weir-tun-service" / "build.rs"
    installer_rs = root / "vendor" / "weir-tun-service" / "src" / "bin" / "install_service.rs"
    if not vendor_build_rs.is_file() or "WEIR_MIHOMO_SHA256" not in vendor_build_rs.read_text(encoding="utf-8", errors="replace"):
        failures.append("vendor TUN build.rs does not track the pinned core anchor")
    if not installer_rs.is_file() or 'option_env!("WEIR_MIHOMO_SHA256")' not in installer_rs.read_text(encoding="utf-8", errors="replace"):
        failures.append("TUN installer does not embed the compile-time core anchor")

    files_match = re.search(r"(?ms)^\s*files=\(\s*\n(.*?)\n\s*\)", release_text)
    asset_count = 0
    if files_match:
        asset_count = len(re.findall(r"(?m)^\s*dist/\S+\s*$", files_match.group(1)))
    metrics["release_asset_count"] = asset_count
    if asset_count != release_contract.get("asset_count"):
        failures.append("release.yml upload asset list count does not match release-pins.json")
    build_script_path = root / "scripts" / "build_release.ps1"
    build_script_text = (
        build_script_path.read_text(encoding="utf-8", errors="replace")
        if build_script_path.is_file()
        else ""
    )
    manifest_script_path = root / "scripts" / "release_manifest.py"
    manifest_text = (
        manifest_script_path.read_text(encoding="utf-8", errors="replace")
        if manifest_script_path.is_file()
        else ""
    )
    if not manifest_text:
        failures.append("scripts/release_manifest.py is missing")
    if "release_channel" not in build_script_text or "$env:WEIR_BUILD_CHANNEL = $releaseChannel" not in build_script_text:
        failures.append("build_release.ps1 does not pin workspace builds to the Dev channel")
    if "WEIR_BUILD_FEED_DEV" not in build_script_text or "update-manifest-$feedLang.json" not in build_script_text:
        failures.append("build_release.ps1 does not compile the rolling Dev feed into release binaries")
    if "release_manifest.py" not in build_script_text or '"manifest"' not in build_script_text:
        failures.append("build_release.ps1 lacks the manifest build/sign task")
    if 'SCHEMA = 2' not in manifest_text or 'MIN_CONTRACT = 2' not in manifest_text:
        failures.append("release_manifest.py must emit schema 2 and min_contract 2")
    if 'MANIFEST_CHANNEL = "dev"' not in manifest_text or '"channels": {MANIFEST_CHANNEL: release}' not in manifest_text:
        failures.append("release_manifest.py must emit the single Dev manifest channel")
    if '"release_notes": notes_by_lang[lang]' not in manifest_text or "extract_release_notes(" not in manifest_text:
        failures.append("release_manifest.py must extract structured release_notes from release notes Markdown")
    if '"package": package' not in manifest_text or 'f"Weir-{lang}-portable.zip"' not in manifest_text:
        failures.append("release_manifest.py must declare the portable package payload")
    if 'pins["mihomo"]["version"]' not in manifest_text:
        failures.append("release_manifest.py does not read mihomo version from release-pins.json")
    if 'hashlib.sha256(package_data).hexdigest()' not in manifest_text:
        failures.append("release_manifest.py package digest must be computed from the portable zip")
    if "-Task manifest" not in release_text or "-SignKey" not in release_text:
        failures.append("release.yml must build and Minisign-sign Dev manifests through build_release.ps1")
    if 'export WEIR_FEED_TAG="${WEIR_PIN_TAG:' not in release_text:
        failures.append("release.yml does not derive the rolling feed tag from release-pins.json")

    for key in RELEASE_LATEST_KEYS:
        if f'"{key}"' not in release_text and f"'{key}'" not in release_text:
            failures.append(f"release.yml gh-pages manifest generator is missing schema key: {key}")
    if "release-latest.json" not in release_text:
        failures.append("release.yml does not write release-latest.json")
    if "gh-pages" not in release_text or "clone --depth 1" not in release_text or "mktemp -d" not in release_text:
        failures.append("release.yml does not update an isolated gh-pages clone")
    if "41898282+github-actions[bot]@users.noreply.github.com" not in release_text:
        failures.append("release.yml gh-pages publisher identity is missing")
    if "steps.meta.outputs.channel == 'dev'" not in release_text:
        failures.append("release.yml Dev release steps are not gated to the Dev channel")

    # Single rolling Dev channel resolution: tag pushes require vX.Y.Z-dev.N and
    # manual dispatch stays branch-scoped, always producing channel=dev.
    if not re.search(r"(?m)^[ \t]*workflow_dispatch:[ \t]*$", release_text):
        failures.append("release.yml must expose branch-scoped workflow_dispatch")
    if "github.event.inputs.channel" in release_text or re.search(r"(?m)^[ \t]+options:", release_text):
        failures.append("release.yml must not expose per-run channel selection")
    if "EVENT_NAME: ${{ github.event_name }}" not in release_text:
        failures.append("release.yml channel resolution must read github.event_name through env")
    if 'channel="${WEIR_PIN_CHANNEL:-dev}"' not in release_text or 'rolling_tag="${WEIR_PIN_TAG:-}"' not in release_text:
        failures.append("release.yml must read channel and rolling tag from release-pins.json env")
    push_branch = release_text.find('if [[ "$EVENT_NAME" == "push" ]]')
    first_dev_echo = release_text.find('echo "channel=dev"')
    dispatch_branch = release_text.find('elif [[ "$EVENT_NAME" == "workflow_dispatch" ]]')
    branch_guard = release_text.find('if [[ "${GITHUB_REF}" != refs/heads/* ]]')
    second_dev_echo = release_text.find('echo "channel=dev"', first_dev_echo + 1)
    if release_text.count('echo "channel=dev"') != 2:
        failures.append("release.yml must emit the Dev channel once per push and dispatch branch")
    if not (0 <= push_branch < first_dev_echo < dispatch_branch < branch_guard < second_dev_echo):
        failures.append("release.yml must gate Dev tags, require a branch for dispatch, and pin both to channel=dev")
    if "unsupported Dev release tag" not in release_text or "v[0-9]+\\.[0-9]+\\.[0-9]+-dev\\.[0-9]+" not in release_text:
        failures.append("release.yml must reject non-Dev tag formats")

    # Repository-level concurrency serializes every feed/website writer.
    concurrency_match = re.search(
        r"(?m)^concurrency:[ \t]*\n[ \t]+group:[ \t]*(\S+)[ \t]*\n[ \t]+cancel-in-progress:[ \t]*false[ \t]*$",
        release_text,
    )
    if not concurrency_match:
        failures.append("release.yml must serialize releases with a shared top-level concurrency group and cancel-in-progress false")
    else:
        group_name = concurrency_match.group(1)
        if group_name != "weir-release-feed" or "${{" in group_name:
            failures.append("release.yml concurrency group must be the shared repository-level weir-release-feed group")
        jobs_idx = release_text.find("\njobs:")
        if jobs_idx >= 0 and release_text.find("concurrency:") > jobs_idx:
            failures.append("release.yml concurrency must be declared at the top level")

    # Dev feed refresh uploads signatures first and guards downgrades before Publish.
    guard_invocation = (
        'python .github/scripts/verify-hygiene.py dev-guard --new-dir dist '
        '--current-dir "$guard_dir" --expected-version "$WEIR_VERSION"'
    )
    publish_marker = "- name: Publish GitHub Release"
    publish_idx = release_text.find(publish_marker)
    if publish_idx < 0:
        failures.append("release.yml is missing the Publish GitHub Release step")
    else:
        before_publish = release_text[:publish_idx]
        guard_marker = "- name: Guard rolling Dev feed against version regression"
        guard_idx = before_publish.find(guard_marker)
        if guard_idx < 0 or guard_invocation not in before_publish:
            failures.append("release.yml Dev publish path is missing the rolling Dev downgrade guard")
        if "gh release download \"$WEIR_FEED_TAG\"" not in before_publish:
            failures.append("release.yml Dev downgrade guard does not download the published rolling manifests")
        if "steps.meta.outputs.channel == 'dev'" not in before_publish[guard_idx:]:
            failures.append("release.yml Dev downgrade guard is not gated to the Dev channel")

    feed_marker = "- name: Point Dev feed at this release"
    feed_idx = release_text.find(feed_marker)
    feed_tail = release_text[feed_idx:] if feed_idx >= 0 else ""
    if feed_idx < 0:
        failures.append("release.yml is missing the Dev feed refresh step")
    else:
        sig_block = re.search(r"(?ms)feed_signatures=\([ \t]*\n(.*?)\n[ \t]*\)", feed_tail)
        manifest_block = re.search(r"(?ms)feed_manifests=\([ \t]*\n(.*?)\n[ \t]*\)", feed_tail)
        if not sig_block or not manifest_block:
            failures.append("release.yml Dev feed refresh must group signature and manifest uploads explicitly")
        else:
            sig_lines = [line.strip() for line in sig_block.group(1).splitlines() if line.strip()]
            manifest_lines = [line.strip() for line in manifest_block.group(1).splitlines() if line.strip()]
            if not sig_lines or not all(line.endswith(".json.minisig") for line in sig_lines):
                failures.append("release.yml Dev feed signature group must contain only .minisig files")
            if not manifest_lines or not all(line.endswith(".json") for line in manifest_lines):
                failures.append("release.yml Dev feed manifest group must contain only manifest JSON files")
        sig_upload = 'gh release upload "$WEIR_FEED_TAG" --repo "$GH_REPO" --clobber "${feed_signatures[@]}"'
        manifest_upload = 'gh release upload "$WEIR_FEED_TAG" --repo "$GH_REPO" --clobber "${feed_manifests[@]}"'
        if sig_upload not in feed_tail or manifest_upload not in feed_tail:
            failures.append("release.yml Dev feed refresh must upload .minisig files before manifests")
        elif feed_tail.find(sig_upload) > feed_tail.find(manifest_upload):
            failures.append("release.yml Dev feed refresh uploads manifests before signatures")
        if 'gh release upload "$WEIR_FEED_TAG" --repo "$GH_REPO" --clobber "${feed_files[@]}"' in feed_tail:
            failures.append("release.yml Dev feed refresh still uploads signatures and manifests in one combined call")
        if '--title "Weir Dev Feed"' not in feed_tail or '--target "$GITHUB_SHA"' not in feed_tail:
            failures.append("release.yml Dev feed bootstrap does not create a pinned Weir Dev Feed prerelease")
        if "--prerelease" not in feed_tail:
            failures.append("release.yml must keep the rolling Dev feed as a prerelease")
        if "--latest" in feed_tail:
            failures.append("release.yml must not mark the rolling Dev feed as latest")
        if 'if [[ "$WEIR_TAG" != "$WEIR_FEED_TAG" ]]' not in feed_tail:
            failures.append("release.yml Dev feed refresh must avoid re-uploading when publishing directly to the rolling tag")

    if publish_idx >= 0 and feed_idx >= 0:
        publish_block = release_text[publish_idx:feed_idx]
        if "--prerelease" in publish_block:
            failures.append("release.yml must publish versioned Dev releases as non-prereleases")
        if "--latest" not in publish_block:
            failures.append("release.yml must explicitly mark versioned Dev releases as latest")

    return {
        "mode": "pins",
        "ok": not failures,
        "failures": failures,
        "metrics": metrics,
    }


def emit_release_pins_env(root: Path):
    result = check_release_pins(root)
    if not result["ok"]:
        for failure in result["failures"]:
            print(f"release pins failure: {failure}", file=sys.stderr)
        return 1
    pins = json.loads((root / "release-pins.json").read_text(encoding="utf-8"))
    audit = pins["audit"]
    mihomo = pins["mihomo"]
    lines = [
        f"WEIR_PIN_VERSION={pins['version']}",
        f"WEIR_PIN_REPO={pins['repo']}",
        f"WEIR_PIN_CHANNEL={pins['release_channel']}",
        f"WEIR_PIN_TAG={pins['rolling_tag']}",
        f"CARGO_AUDIT_VERSION={audit['cargo_audit_version']}",
        f"CARGO_AUDIT_LOCKFILES={' '.join(audit['lockfiles'])}",
        f"MIHOMO_VERSION={mihomo['version']}",
        f"MIHOMO_URL={mihomo['url']}",
        f"MIHOMO_ZIP_SHA256={mihomo['zip_sha256']}",
        f"MIHOMO_EXE_SHA256={mihomo['exe_sha256']}",
    ]
    print("\n".join(lines))
    return 0


# User-facing bilingual issue forms and the gatekeeper reply strings are
# explicitly exempt from the pure-English .github scan. Every other file keeps
# the strict English-only rule.
BILINGUAL_ISSUE_WHITELIST = {
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/scripts/issue-gatekeeper.js",
}


def check_installer_contract(root: Path):
    failures = []
    details = {}
    build_script = root / "scripts" / "installer" / "build_installers.ps1"
    template = root / "scripts" / "installer" / "weir-installer.nsi"
    if not build_script.is_file():
        failures.append("installer build script is missing")
        return failures, details
    if not template.is_file():
        failures.append("installer template is missing")
        return failures, details
    build_text = build_script.read_text(encoding="utf-8", errors="replace")
    template_text = template.read_text(encoding="utf-8", errors="replace")
    required = ("Weir.exe", "bin\\weir.exe", "bin\\mihomo.exe", "bin\\weir-tun-service.exe")
    for rel in required:
        if f'"{rel}"' not in build_text:
            failures.append(f"installer required payload list is missing {rel}")
    if 'File "${STAGE_DIR}\\Weir.exe"' not in template_text:
        failures.append("installer template does not pack Weir.exe at the install root")
    if 'SetOutPath "$INSTDIR\\bin"' not in template_text or 'File "${STAGE_DIR}\\bin\\*"' not in template_text:
        failures.append("installer template does not pack bin payload into $INSTDIR\\bin")
    if ".portable" in template_text:
        failures.append("installer template must not install the portable marker")
    if "MUI_FINISHPAGE_RUN" not in template_text or "MUI_FINISHPAGE_RUN_FUNCTION LaunchWeirDeElevated" not in template_text:
        failures.append("installer template lacks a de-elevated finish-page launch hook")
    launcher = re.search(r"Function\s+LaunchWeirDeElevated\b(.*?)FunctionEnd", template_text, re.S)
    if not launcher:
        failures.append("installer template is missing LaunchWeirDeElevated")
    else:
        body = launcher.group(1)
        if '"$SYSDIR\\explorer.exe" "$INSTDIR\\Weir.exe"' not in body:
            failures.append("installer finish-page launch must start $INSTDIR\\Weir.exe through explorer.exe with quoting")
        if re.search(r"\b(?:ExecShell|runas)\b", body, re.I):
            failures.append("installer finish-page launch must not use ExecShell or runas")
    if "WorkingDirectory = $$WorkingDirectory" not in template_text:
        failures.append("installer shortcut helper must set WorkingDirectory")
    if 'StrCpy $ShortcutWorkDir "$INSTDIR"' not in template_text:
        failures.append("installer shortcuts must use $INSTDIR as working directory")
    if template_text.count("Call CreateShortcutWithWorkDir") < 2:
        failures.append("installer must create both shortcuts through the working-directory helper")
    if "WEIR_STR_RUN_WEIR" not in build_text:
        failures.append("installer build script is missing the bilingual run-now label")
    details["required_payload"] = list(required)
    return failures, details


def check_source(root: Path):
    failures = []
    details = {}

    # 1. Pure-English .github files, README, retained scripts.
    # Localized root README.zh-CN.md is exempt from the English-only scan but
    # remains covered by the fingerprint scan below.
    strict_english_roots = [root / ".github", root / "scripts"]
    strict_files = [root / "README.md", root / "SECURITY.md", root / "build.rs"]
    cjk_strict = []
    for base in strict_english_roots:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.suffix.lower() not in TEXT_SUFFIXES:
                continue
            if rel_posix(p, root) in BILINGUAL_ISSUE_WHITELIST:
                continue
            text = p.read_text(encoding="utf-8")
            for idx, line in enumerate(text.splitlines(), 1):
                if CJK_RE.search(line):
                    cjk_strict.append((rel_posix(p, root), idx, line))
    for p in strict_files:
        if not p.is_file():
            continue
        for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if CJK_RE.search(line):
                cjk_strict.append((rel_posix(p, root), idx, line))
    details["strict_english_cjk_hits"] = len(cjk_strict)
    if cjk_strict:
        failures.append("CJK text in pure-English files")
        details["strict_english_hits"] = format_hits(cjk_strict)
    details["bilingual_issue_whitelist"] = sorted(BILINGUAL_ISSUE_WHITELIST)

    # 2. Comments across first-party and vendored source.
    comment_hits = []
    scan_dirs = ["src", "crates", "vendor"]
    for d in scan_dirs:
        for p in iter_source_files(root, d):
            suffix = p.suffix.lower()
            if suffix not in {".rs", ".js", ".toml"}:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            if not CJK_RE.search(text):
                continue
            if suffix == ".rs":
                comments, _ = rust_scan(text)
            elif suffix == ".js":
                comments = js_comments(text)
            else:
                comments = hash_comments(text)
            for ln, cm in comments:
                if CJK_RE.search(cm):
                    comment_hits.append((rel_posix(p, root), ln, cm))
    if (root / "build.rs").is_file():
        comments, _ = rust_scan((root / "build.rs").read_text(encoding="utf-8"))
        for ln, cm in comments:
            if CJK_RE.search(cm):
                comment_hits.append(("build.rs", ln, cm))
    for p in sorted((root / "crates").rglob("build.rs")):
        comments, _ = rust_scan(p.read_text(encoding="utf-8"))
        for ln, cm in comments:
            if CJK_RE.search(cm):
                comment_hits.append((rel_posix(p, root), ln, cm))
    details["cjk_comment_lines"] = len(comment_hits)
    if comment_hits:
        failures.append("non-English source comments")
        details["cjk_comment_samples"] = format_hits(comment_hits)

    # 3. weir_text! pairs and raw CJK in non-test first-party Rust code.
    pair_count = 0
    pair_bad = []
    raw_bad = []
    for base in ["src", "crates"]:
        for p in iter_source_files(root, base):
            if p.suffix != ".rs":
                continue
            rel = rel_posix(p, root)
            text = p.read_text(encoding="utf-8", errors="replace")
            for m in PAIR_RE.finditer(text):
                pair_count += 1
                if CJK_RE.search(m.group(2)):
                    pair_bad.append((rel, m.group(2)[:100]))
            comments, code = rust_scan(text)
            if not CJK_RE.search(code):
                continue
            code = strip_test_module(code)
            if not CJK_RE.search(code):
                continue
            code = PAIR_RE.sub(lambda m: " " * len(m.group(0)), code)
            runs = []
            cur = []
            for ch in code:
                if is_cjk_char(ch):
                    cur.append(ch)
                else:
                    if cur:
                        runs.append("".join(cur))
                    cur = []
            if cur:
                runs.append("".join(cur))
            if not runs:
                continue
            if rel in PARSER_ALLOWED_FILES:
                for run in runs:
                    if not can_segment(run, ALLOWED_PARSER_TERMS):
                        raw_bad.append((rel, run))
            else:
                for run in runs:
                    raw_bad.append((rel, run))
    details["weir_text_pairs"] = pair_count
    details["weir_text_en_branch_cjk"] = len(pair_bad)
    details["unplanned_source_cjk"] = len(raw_bad)
    if pair_bad or raw_bad:
        failures.append("unplanned CJK in lang-en source paths")
        details["weir_text_en_samples"] = [ascii(x) for x in pair_bad[:20]]
        details["unplanned_source_samples"] = [ascii(x) for x in raw_bad[:20]]

    # 4. Local identity, path, and historical network fingerprints in first-party text.
    fingerprint_hits = []
    fp_roots = [
        root / "src", root / "crates", root / ".github", root / "scripts",
    ]
    fp_files = [root / "README.md", root / "README.zh-CN.md", root / "SECURITY.md", root / "build.rs", root / "Cargo.toml", root / "about.toml", root / "LICENSE"]
    for base in fp_roots:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.suffix.lower() not in TEXT_SUFFIXES and p.name not in {"build.rs", "Cargo.toml"}:
                continue
            fp_files.append(p)
    for p in fp_files:
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for name, needle in FORBIDDEN_SOURCE_PATTERNS:
            if needle and needle in text:
                fingerprint_hits.append((rel_posix(p, root) if root in p.parents else p.name, name))
    details["source_fingerprint_hits"] = len(fingerprint_hits)
    if fingerprint_hits:
        failures.append("local identity/path/test fingerprints in source")
        details["source_fingerprint_samples"] = [list(x) for x in fingerprint_hits[:30]]

    installer_failures, installer_details = check_installer_contract(root)
    details["installer_contract_ok"] = not installer_failures
    details["installer_contract"] = installer_details
    if installer_failures:
        failures.append("installer static contract failed")
        details["installer_contract_failures"] = installer_failures

    # 5. Release pins must stay aligned with Cargo.toml, tun.rs and both workflows.
    pin_result = check_release_pins(root)
    details["release_hash_anchors_consistent"] = bool(
        pin_result.get("metrics", {}).get("mihomo_anchor_ok", False)
    )
    details["release_pins_ok"] = pin_result["ok"]
    if not pin_result["ok"]:
        failures.append("release pins are inconsistent with code or workflows")
        details["release_pins_failures"] = pin_result["failures"]

    return {
        "mode": "source",
        "ok": not failures,
        "failures": failures,
        "metrics": details,
    }


def can_segment(run: str, terms):
    n = len(run)
    ok = [False] * (n + 1)
    ok[0] = True
    for i in range(n):
        if not ok[i]:
            continue
        for term in terms:
            if run.startswith(term, i):
                ok[i + len(term)] = True
    return ok[n]


def pe_sections(data: bytes):
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    table = pe + 24 + opt_size
    out = []
    for i in range(nsec):
        off = table + i * 40
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, off + 8)
        out.append((name, raddr, rsize))
    return out


def cjk_runs_in_data(data: bytes, min_len: int = 2):
    runs = []
    cur = []
    i = 0
    n = len(data)
    while i < n:
        matched = None
        b = data[i]
        if 0xE4 <= b <= 0xE9 and i + 3 <= n:
            try:
                s = data[i:i + 3].decode("utf-8")
                if len(s) == 1 and "\u4e00" <= s <= "\u9fff":
                    matched = (s, 3)
            except UnicodeDecodeError:
                pass
        if matched is None and 0xF0 <= b <= 0xF4 and i + 4 <= n:
            try:
                s = data[i:i + 4].decode("utf-8")
                cp = ord(s)
                if len(s) == 1 and 0x20000 <= cp <= 0x2FA1F:
                    matched = (s, 4)
            except (UnicodeDecodeError, TypeError):
                pass
        if matched:
            cur.append(matched[0])
            i += matched[1]
            continue
        if len(cur) >= min_len:
            runs.append("".join(cur))
        cur = []
        i += 1
    if len(cur) >= min_len:
        runs.append("".join(cur))
    return runs


def check_binary(root: Path, file_path: Path, kind: str, lang: str):
    data = file_path.read_bytes()
    failures = []
    metrics = {}

    root_text = str(root)
    root_posix = root_text.replace(BS, "/")
    home = Path.home()
    home_text = str(home)
    home_posix = home_text.replace(BS, "/")
    user_name = home.name
    tokens = [
        ("workspace_root", root_text.encode()),
        ("workspace_root_fwd", root_posix.encode()),
        ("home_dir", home_text.encode()),
        ("home_dir_fwd", home_posix.encode()),
        ("cleanroom_name", ("weir-release-" + "cleanroom").encode()),
        ("workspace_legacy", ("TR" + BS + "weir" + "-prototype").encode()),
        ("workspace_legacy_fwd", ("TR/weir" + "-prototype").encode()),
        ("deploy_path", ("Desktop" + BS + "Weir").encode()),
        ("deploy_path_fwd", ("Desktop" + "/" + "Weir").encode()),
        ("ci_workspace", ("D:" + BS + "a" + BS).encode()),
        ("ci_workspace_fwd", b"D:/a/"),
        ("ci_user", ("runner" + "admin").encode()),
        ("windows_users", ("C:" + BS + "Users" + BS).encode()),
        ("windows_users_fwd", ("C:" + "/" + "Users" + "/").encode()),
        ("mac_users", ("/Users/" + user_name + "/").encode()),
        ("unix_home", ("/home/" + user_name + "/").encode()),
    ]
    if len(user_name) >= 3:
        tokens.append(("user_profile_backslash", (BS + "Users" + BS + user_name + BS).encode()))
        tokens.append(("user_profile_slash", ("/Users/" + user_name + "/").encode()))
    token_hits = {}
    for name, needle in tokens:
        if not needle:
            continue
        count = data.count(needle)
        if count:
            token_hits[name] = count
    metrics["path_token_hits"] = token_hits
    metrics["path_hit_total"] = sum(token_hits.values())
    if token_hits:
        failures.append("local/CI user or workspace path embedded in binary")

    metrics["size"] = len(data)
    sections = pe_sections(data)
    if lang == "en" and kind in {"ui", "cli", "tun"}:
        run_counts = {}
        for name, raddr, rsize in sections:
            if name in {".rdata", ".data", ".rodata"}:
                for run in cjk_runs_in_data(data[raddr:raddr + rsize], 2):
                    run_counts[run] = run_counts.get(run, 0) + 1
        metrics["cjk_runs"] = {ascii(k): v for k, v in sorted(run_counts.items())}
        metrics["cjk_run_count"] = sum(run_counts.values())
        unplanned = {}
        if kind == "cli":
            for run, count in run_counts.items():
                if not can_segment(run, ALLOWED_PARSER_TERMS):
                    unplanned[run] = count
        elif kind == "tun":
            unplanned = dict(run_counts)
        else:
            # UI binaries link third-party font shaping data (skrifa autohint
            # character groups) that embeds CJK glyph tables. English UI text is
            # enforced by the source/vocabulary gate and the runtime locale lock,
            # so this count is informational for the ui kind.
            metrics["cjk_ui_third_party_data"] = True
        metrics["unplanned_cjk"] = {ascii(k): v for k, v in sorted(unplanned.items())}
        if unplanned:
            failures.append("unplanned CJK string literals in lang-en binary")
    return {
        "mode": "binary",
        "file": file_path.name,
        "kind": kind,
        "lang": lang,
        "ok": not failures,
        "failures": failures,
        "metrics": metrics,
    }


def main():
    parser = argparse.ArgumentParser(description="Weir source and release-binary hygiene checks")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_source = sub.add_parser("source")
    p_source.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    p_source.add_argument("--json", action="store_true")

    p_pins = sub.add_parser("pins")
    p_pins.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    p_pins.add_argument("--json", action="store_true")

    p_env = sub.add_parser("env")
    p_env.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))

    p_guard = sub.add_parser("dev-guard")
    p_guard.add_argument("--new-dir", default="dist")
    p_guard.add_argument("--current-dir", required=True)
    p_guard.add_argument("--expected-version", default="")
    p_guard.add_argument("--json", action="store_true")

    p_binary = sub.add_parser("binary")
    p_binary.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    p_binary.add_argument("--file", required=True)
    p_binary.add_argument("--kind", choices=["ui", "cli", "tun", "core"], required=True)
    p_binary.add_argument("--lang", choices=["zh", "en"], required=True)
    p_binary.add_argument("--json", action="store_true")

    args = parser.parse_args()
    if args.mode == "env":
        sys.exit(emit_release_pins_env(Path(args.root).resolve()))
    if args.mode == "dev-guard":
        result = check_dev_guard(
            Path(args.new_dir).resolve(),
            Path(args.current_dir).resolve(),
            args.expected_version,
        )
    elif args.mode == "source":
        result = check_source(Path(args.root).resolve())
    elif args.mode == "pins":
        result = check_release_pins(Path(args.root).resolve())
    else:
        result = check_binary(
            Path(args.root).resolve(),
            Path(args.file).resolve(),
            args.kind,
            args.lang,
        )

    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2))
    else:
        print(f"hygiene {args.mode}: {'PASS' if result['ok'] else 'FAIL'}")
        for key, value in result.get("metrics", {}).items():
            if isinstance(value, dict):
                print(f"  {key}: {json.dumps(value, ensure_ascii=True)}")
            else:
                print(f"  {key}: {value}")
        for failure in result.get("failures", []):
            print(f"  FAILURE: {failure}")
        if result["mode"] == "source":
            for key in ("strict_english_hits", "cjk_comment_samples", "weir_text_en_samples", "unplanned_source_samples", "source_fingerprint_samples"):
                if key in result["metrics"]:
                    print(f"  {key}: {json.dumps(result['metrics'][key], ensure_ascii=True)}")
    sys.exit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()
