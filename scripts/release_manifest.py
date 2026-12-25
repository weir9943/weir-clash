#!/usr/bin/env python3
"""Build signed-input Dev update manifests and extract structured release notes.

The release pipeline and scripts/build_release.ps1 both call this helper so the
rolling Dev manifest, its package payload URL, and the website release manifest
always describe the same release.
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import sys

SCHEMA = 2
MIN_CONTRACT = 2
MANIFEST_CHANNEL = "dev"
SUPPORTED_LANGS = ("zh", "en")
HEADING_RE = re.compile(r"^##\s+(.+?)\s*$")
BULLET_RE = re.compile(r"^\s*[-*]\s+(.+?)\s*$")
MARKER_RE = re.compile(r"^\*\*(.+?):?\*\*:?\s*$")
LANG_NAMES = {
    "english": "en",
    "\u7b80\u4f53\u4e2d\u6587": "zh",
    "\u4e2d\u6587": "zh",
    "chinese": "zh",
}


class ManifestError(RuntimeError):
    pass


def split_bilingual_title(raw_title):
    parts = re.split(r"\s+/\s+", raw_title.strip(), maxsplit=1)
    if len(parts) == 2:
        return {"en": parts[0].strip(), "zh": parts[1].strip()}
    title = raw_title.strip()
    return {"en": title, "zh": title}


def normalize_bullet(raw_item):
    item = raw_item.strip().replace("**", "").replace("`", "")
    if not item:
        return ""
    return item


def parse_release_notes(markdown_text):
    sections = []
    current = None
    current_lang = None

    def finish_section():
        if current is None:
            return
        for lang in SUPPORTED_LANGS:
            items = current["items"][lang]
            if items:
                sections.append(
                    {
                        "lang": lang,
                        "title": current["titles"][lang],
                        "items": list(items),
                    }
                )

    for raw_line in markdown_text.splitlines():
        line = raw_line.strip()
        heading = HEADING_RE.match(line)
        if heading:
            finish_section()
            current = {
                "titles": split_bilingual_title(heading.group(1)),
                "items": {"en": [], "zh": []},
                "has_markers": False,
            }
            current_lang = None
            continue
        if current is None or not line:
            continue
        marker = MARKER_RE.match(line)
        if marker:
            key = marker.group(1).strip().rstrip(":").strip().lower()
            mapped = LANG_NAMES.get(key)
            if mapped:
                current["has_markers"] = True
                current_lang = mapped
            continue
        bullet = BULLET_RE.match(line)
        if bullet:
            item = normalize_bullet(bullet.group(1))
            if not item:
                continue
            if current_lang:
                current["items"][current_lang].append(item)
            else:
                current["items"]["en"].append(item)
                current["items"]["zh"].append(item)
    finish_section()

    by_lang = {"zh": [], "en": []}
    for section in sections:
        lang = section["lang"]
        by_lang[lang].append({"title": section["title"], "items": section["items"]})
    return by_lang


def version_base(version):
    trimmed = version.strip().lstrip("v")
    return re.split(r"[-+]", trimmed, maxsplit=1)[0]


def find_notes_file(notes_root, version):
    root = pathlib.Path(notes_root)
    base = version_base(version)
    trimmed = version.strip()
    candidates = [
        root / f"RELEASE_NOTES_v{trimmed}.md",
        root / f"RELEASE_NOTES_v{base}.md",
        root / f"RELEASE_NOTES_v{base}-dev.md",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise ManifestError(
        "release notes Markdown not found for version "
        + trimmed
        + " (looked for "
        + ", ".join(str(item) for item in candidates)
        + ")"
    )


def extract_release_notes(notes_root, version):
    notes_path = find_notes_file(notes_root, version)
    parsed = parse_release_notes(notes_path.read_text(encoding="utf-8"))
    for lang in SUPPORTED_LANGS:
        if not parsed[lang]:
            raise ManifestError(
                f"release notes {notes_path.name} has no {lang} sections with bullet items"
            )
    return parsed, notes_path


def read_asset(dist_dir, rel_path, signature_path=None):
    path = pathlib.Path(dist_dir) / rel_path
    data = path.read_bytes()
    asset = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    if signature_path is not None:
        sig_path = pathlib.Path(dist_dir) / signature_path
        asset["signature"] = sig_path.read_text(encoding="utf-8")
    return asset, data


def build_manifests(version, tag, channel, dist_dir, base_url, notes_root, out_dir, pins_path="release-pins.json"):
    pins = json.loads(pathlib.Path(pins_path).read_text(encoding="utf-8"))
    expected_channel = pins.get("release_channel")
    if expected_channel != MANIFEST_CHANNEL:
        raise ManifestError(
            f"release-pins.json release_channel must be {MANIFEST_CHANNEL}, got {expected_channel!r}"
        )
    if channel != expected_channel:
        raise ManifestError(
            f"manifest channel {channel!r} does not match release-pins.json {expected_channel!r}"
        )
    if version_base(version) != str(pins.get("version", "")):
        raise ManifestError(
            f"build version {version!r} does not match release-pins.json base version {pins.get('version')!r}"
        )
    if not tag or not re.match(r"^[A-Za-z0-9._-]+$", tag):
        raise ManifestError(f"invalid release tag: {tag!r}")

    notes_by_lang, notes_path = extract_release_notes(notes_root, version)
    release_base = f"{base_url.rstrip('/')}/releases/download/{tag}"
    published = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = []
    for lang in SUPPORTED_LANGS:
        ui_name = f"Weir-{lang}.exe"
        package_name = f"Weir-{lang}-portable.zip"
        ui_asset, _ = read_asset(
            dist_dir,
            pathlib.Path("raw") / ui_name,
            pathlib.Path("raw") / (ui_name + ".minisig"),
        )
        core_asset, _ = read_asset(
            dist_dir,
            pathlib.Path("raw") / "mihomo.exe",
            pathlib.Path("raw") / "mihomo.exe.minisig",
        )
        package_data = (pathlib.Path(dist_dir) / package_name).read_bytes()
        package = {
            "url": f"{release_base}/{package_name}",
            "sha256": hashlib.sha256(package_data).hexdigest(),
            "size": len(package_data),
        }
        release = {
            "version": version,
            "published_at": published,
            "notes": f"Weir {version} (dev, {lang})",
            "lang": lang,
            "ui": {
                "url": f"{release_base}/{ui_name}",
                "sha256": ui_asset["sha256"],
                "size": ui_asset["size"],
                "signature": ui_asset["signature"],
            },
            "core": {
                "url": f"{release_base}/mihomo.exe",
                "sha256": core_asset["sha256"],
                "size": core_asset["size"],
                "signature": core_asset["signature"],
            },
            "package": package,
        }
        manifest = {
            "schema": SCHEMA,
            "min_contract": MIN_CONTRACT,
            "core_recommended": pins["mihomo"]["version"],
            "release_notes": notes_by_lang[lang],
            "channels": {MANIFEST_CHANNEL: release},
        }
        manifest_path = out / f"update-manifest-{lang}.json"
        manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        manifest_path.write_bytes(manifest_bytes)
        outputs.append(
            {
                "lang": lang,
                "manifest": str(manifest_path),
                "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "sections": len(notes_by_lang[lang]),
            }
        )
    return {
        "version": version,
        "tag": tag,
        "channel": MANIFEST_CHANNEL,
        "notes_source": str(notes_path),
        "base_url": release_base,
        "manifests": outputs,
    }


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    build = subparsers.add_parser("build", help="Build Dev update manifests from notes Markdown")
    build.add_argument("--version", required=True)
    build.add_argument("--tag", required=True)
    build.add_argument("--channel", default=MANIFEST_CHANNEL)
    build.add_argument("--dist-dir", default="dist")
    build.add_argument("--base-url", required=True)
    build.add_argument("--notes-root", default="release-notes")
    build.add_argument("--out-dir", default=None)
    build.add_argument("--pins", default="release-pins.json")
    extract = subparsers.add_parser("extract-notes", help="Print structured release notes JSON")
    extract.add_argument("--version", required=True)
    extract.add_argument("--lang", choices=SUPPORTED_LANGS, default=None)
    extract.add_argument("--notes-root", default="release-notes")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            result = build_manifests(
                args.version,
                args.tag,
                args.channel,
                args.dist_dir,
                args.base_url,
                args.notes_root,
                args.out_dir or args.dist_dir,
                args.pins,
            )
            print(json.dumps(result, indent=2, ensure_ascii=True))
            return 0
        notes_path = find_notes_file(args.notes_root, args.version)
        parsed = parse_release_notes(notes_path.read_text(encoding="utf-8"))
        if args.lang:
            print(json.dumps(parsed[args.lang], indent=2, ensure_ascii=False))
        else:
            print(json.dumps(parsed, indent=2, ensure_ascii=False))
        return 0
    except (ManifestError, OSError, ValueError, KeyError) as exc:
        print(f"release manifest error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
