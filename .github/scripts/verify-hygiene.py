#!/usr/bin/env python3
"""Repository and release-binary hygiene checks for Weir.

Modes:
  source  Scan tracked source text for non-English comments/templates, unplanned
          CJK in lang-en code paths, and local identity/path/test fingerprints.
  binary  Scan a release PE for local user/workspace path leaks and, for lang-en,
          unplanned CJK string literals in read-only data sections.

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

ALLOWED_PARSER_TERMS = [
    "\u9999\u6e2f",        # HK
    "\u4e1c\u4eac",        # Tokyo
    "\u5927\u962a",        # Osaka
    "\u65e5\u672c",        # Japan
    "\u65b0\u52a0\u5761",  # Singapore
    "\u53f0\u6e7e",        # Taiwan
    "\u53f0\u5317",        # Taipei
    "\u82f1\u56fd",        # United Kingdom
    "\u4f26\u6566",        # London
    "\u7f8e\u56fd",        # United States
    "\u6d1b\u6749\u77f6",  # Los Angeles
    "\u97e9\u56fd",        # South Korea
    "\u9996\u5c14",        # Seoul
    "\u5fb7\u56fd",        # Germany
    "\u6cd5\u5170\u514b\u798f",  # Frankfurt
    "\u8282\u70b9\u9009\u62e9",  # primary selector group
    "\u4ee3\u7406",        # proxy alias
]
PARSER_ALLOWED_FILES = {
    "crates/weir-contract/src/lib.rs",
    "crates/weir-core/src/data_plane.rs",
}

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


def check_source(root: Path):
    failures = []
    details = {}

    # 1. Pure-English .github files, README, retained scripts.
    strict_english_roots = [root / ".github", root / "scripts"]
    strict_files = [root / "README.md", root / "build.rs"]
    cjk_strict = []
    for base in strict_english_roots:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.suffix.lower() not in TEXT_SUFFIXES:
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
    fp_files = [root / "README.md", root / "build.rs", root / "Cargo.toml", root / "about.toml", root / "LICENSE"]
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

    # 5. Release workflow mihomo hash anchors must match the compiled core pin.
    release_yml = root / ".github" / "workflows" / "release.yml"
    tun_rs = root / "crates" / "weir-core" / "src" / "tun.rs"
    anchors_ok = False
    if release_yml.is_file() and tun_rs.is_file():
        workflow_text = release_yml.read_text(encoding="utf-8", errors="replace")
        tun_text = tun_rs.read_text(encoding="utf-8", errors="replace")
        zip_match = re.search(r"MIHOMO_ZIP_SHA256:\s*([0-9a-f]{64})", workflow_text)
        exe_match = re.search(r"MIHOMO_EXE_SHA256:\s*([0-9a-f]{64})", workflow_text)
        pin_match = re.search(r'PINNED_CORE_SHA256:\s*&str\s*=\s*"([0-9a-f]{64})"', tun_text)
        anchors_ok = bool(
            zip_match
            and exe_match
            and pin_match
            and exe_match.group(1) == pin_match.group(1)
            and zip_match.group(1) != exe_match.group(1)
        )
    details["release_hash_anchors_consistent"] = anchors_ok
    if not anchors_ok:
        failures.append("release workflow mihomo hash anchors are inconsistent with tun.rs")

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

    p_binary = sub.add_parser("binary")
    p_binary.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    p_binary.add_argument("--file", required=True)
    p_binary.add_argument("--kind", choices=["ui", "cli", "tun", "core"], required=True)
    p_binary.add_argument("--lang", choices=["zh", "en"], required=True)
    p_binary.add_argument("--json", action="store_true")

    args = parser.parse_args()
    root = Path(args.root).resolve()
    if args.mode == "source":
        result = check_source(root)
    else:
        result = check_binary(root, Path(args.file).resolve(), args.kind, args.lang)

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
