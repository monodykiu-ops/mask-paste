#!/usr/bin/env python3
"""
Validates MaskPaste Manifest V3 structure and packages a clean distribution zip
for GitHub Releases / Chrome Web Store / Microsoft Edge Add-ons.
"""
import json
import os
import struct
import sys
import zipfile

INCLUDE_PATHS = [
    "manifest.json",
    "LICENSE",
    "CHANGELOG.md",
    "README.md",
    "icons/icon16.png",
    "icons/icon32.png",
    "icons/icon48.png",
    "icons/icon128.png",
    "icons/logo.svg",
    "src/core/redactor.js",
    "src/background/service-worker.js",
    "src/content/content.js",
    "src/popup/popup.html",
    "src/popup/popup.css",
    "src/popup/popup.js",
]


def verify_png(path: str, expected_size: int) -> None:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Missing icon file: {path}")
    with open(path, "rb") as f:
        header = f.read(24)
    if header[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Invalid PNG signature in {path}")
    width, height = struct.unpack(">II", header[16:24])
    if width != expected_size or height != expected_size:
        raise ValueError(f"Expected {expected_size}x{expected_size} in {path}, got {width}x{height}")


def main() -> int:
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    manifest_path = os.path.join(root_dir, "manifest.json")

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    assert manifest.get("manifest_version") == 3, "manifest_version must be 3"
    version = manifest.get("version", "1.0.0")

    # Verify all icons declared in manifest
    for size_str, rel_icon in manifest.get("icons", {}).items():
        verify_png(os.path.join(root_dir, rel_icon), int(size_str))

    # Verify service worker, popup, and content scripts exist
    sw_rel = manifest["background"]["service_worker"]
    assert os.path.isfile(os.path.join(root_dir, sw_rel)), f"Missing service worker: {sw_rel}"

    popup_rel = manifest["action"]["default_popup"]
    assert os.path.isfile(os.path.join(root_dir, popup_rel)), f"Missing popup HTML: {popup_rel}"

    for cs in manifest.get("content_scripts", []):
        for js_rel in cs.get("js", []):
            assert os.path.isfile(os.path.join(root_dir, js_rel)), f"Missing content script: {js_rel}"

    print(f"[OK] Manifest V3 validation passed (version {version})")

    # Build release zip if all included files exist
    dist_dir = os.path.join(root_dir, "dist")
    os.makedirs(dist_dir, exist_ok=True)
    zip_path = os.path.join(dist_dir, f"mask-paste-v{version}.zip")

    packed_count = 0
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in INCLUDE_PATHS:
            abs_p = os.path.join(root_dir, rel)
            if os.path.isfile(abs_p):
                zf.write(abs_p, arcname=rel)
                packed_count += 1

    print(f"[OK] Packaged {packed_count} files -> {zip_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
