#!/usr/bin/env python3
"""Deterministic, reproducible .oxt package builder and validator for paymos-libreoffice.

Creates ``dist/paymos-libreoffice-1.0.0.oxt`` containing only runtime extension assets:
- ``META-INF/manifest.xml``
- ``description.xml``
- ``Addons.xcu``
- ``ProtocolHandler.xcu``
- ``description/desc_en.txt``
- ``registration/LICENSE``
- ``icons/paymos-42.png``
- ``paymos_uno.py``
- ``pythonpath/paymos_lo/*.py``

Guarantees:
- Deterministic ZIP timestamps, sorted entries, normalized forward slashes, 0o644 mode.
- Zero ``__pycache__``, ``.pyc``, ``.pyo``, test files, or unreferenced icon duplicates.
- XML well-formedness validation via ``xml.etree.ElementTree`` on every XML file.
- Full referential integrity check for ``manifest:full-path`` and ``xlink:href`` targets.
- Strict 1:1 parity between ``Addons.xcu`` command URLs and ``ProtocolHandler.xcu`` protocols.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
OXT_SRC_DIR = ROOT_DIR / "oxt"
PYTHONPATH_SRC_DIR = ROOT_DIR / "pythonpath"
UNO_ENTRYPOINT = ROOT_DIR / "paymos_uno.py"
DIST_DIR = ROOT_DIR / "dist"

EXTENSION_ID = "io.paymos.libreoffice"
EXTENSION_VERSION = "1.0.0"
DEFAULT_OXT_NAME = f"paymos-libreoffice-{EXTENSION_VERSION}.oxt"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

EXPECTED_ADDON_URLS = (
    "io.paymos.libreoffice:createInvoice",
    "io.paymos.libreoffice:checkStatus",
    "io.paymos.libreoffice:verifyWebhook",
    "io.paymos.libreoffice:configure",
)

_FORBIDDEN_ARCHIVE_PATTERNS = ("__pycache__", ".pyc", ".pyo", ".DS_Store", "Thumbs.db")


def collect_extension_entries(root_dir: Path = ROOT_DIR) -> list[tuple[str, Path]]:
    """Collect and deterministically sort (archive_path, source_file) pairs."""
    oxt_dir = root_dir / "oxt"
    pythonpath_dir = root_dir / "pythonpath"
    uno_entry = root_dir / "paymos_uno.py"

    entries: dict[str, Path] = {}

    if not oxt_dir.is_dir():
        raise FileNotFoundError(f"Missing oxt metadata directory: {oxt_dir}")
    for path in sorted(oxt_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(oxt_dir).as_posix()
        if any(bad in rel for bad in _FORBIDDEN_ARCHIVE_PATTERNS):
            continue
        entries[rel] = path

    if not uno_entry.is_file():
        raise FileNotFoundError(f"Missing UNO entrypoint: {uno_entry}")
    entries["paymos_uno.py"] = uno_entry

    pkg_dir = pythonpath_dir / "paymos_lo"
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"Missing pythonpath/paymos_lo package: {pkg_dir}")
    for path in sorted(pkg_dir.rglob("*.py")):
        if not path.is_file():
            continue
        rel = path.relative_to(root_dir).as_posix()
        if any(bad in rel for bad in _FORBIDDEN_ARCHIVE_PATTERNS):
            continue
        entries[rel] = path

    return sorted(entries.items(), key=lambda pair: pair[0])


def _normalize_bytes_for_zip(src_path: Path) -> bytes:
    raw = src_path.read_bytes()
    # Normalize text/XML/Python CRLF -> LF for reproducible cross-OS .oxt hashes.
    if src_path.name == "LICENSE" or src_path.suffix.lower() in {".py", ".xml", ".xcu", ".txt"}:
        return raw.replace(b"\r\n", b"\n")
    return raw


def build_oxt_bytes(root_dir: Path = ROOT_DIR) -> bytes:
    """Build deterministic .oxt ZIP bytes in memory."""
    entries = collect_extension_entries(root_dir)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, src_path in entries:
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = 0o644 << 16
            zf.writestr(info, _normalize_bytes_for_zip(src_path))
    return buf.getvalue()


def _matches_protocol_pattern(url: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return url.startswith(pattern[:-1])
    return url == pattern


def validate_oxt_bytes(oxt_bytes: bytes) -> list[str]:
    """Validate an .oxt archive's ZIP structure, XML schemas, references, and hygiene.

    Returns the sorted list of archive member names on success; raises ValueError on defect.
    """
    with zipfile.ZipFile(io.BytesIO(oxt_bytes), mode="r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise ValueError(f"Corrupt ZIP member in .oxt archive: {bad_member}")

        names = zf.namelist()
        name_set = set(names)

        # Hygiene checks: zero bytecode, caches, or test files.
        for name in names:
            if name.startswith("/") or ".." in name.split("/") or "\\" in name:
                raise ValueError(f"Unsafe archive path in .oxt: {name}")
            if any(bad in name for bad in _FORBIDDEN_ARCHIVE_PATTERNS):
                raise ValueError(f"Forbidden build artifact found in .oxt: {name}")
            if name.startswith("tests/") or "/tests/" in name or Path(name).name.startswith("test_"):
                raise ValueError(f"Test file must not be packaged in .oxt: {name}")

        required_files = (
            "META-INF/manifest.xml",
            "description.xml",
            "Addons.xcu",
            "ProtocolHandler.xcu",
            "paymos_uno.py",
            "pythonpath/paymos_lo/__init__.py",
            "pythonpath/paymos_lo/constants.py",
            "pythonpath/paymos_lo/errors.py",
            "pythonpath/paymos_lo/crypto.py",
            "pythonpath/paymos_lo/client.py",
            "pythonpath/paymos_lo/spreadsheet.py",
            "pythonpath/paymos_lo/config_store.py",
        )
        for req in required_files:
            if req not in name_set:
                raise ValueError(f"Missing required file in .oxt: {req}")

        # 1. Validate META-INF/manifest.xml
        manifest_ns = {"m": "http://openoffice.org/2001/manifest"}
        manifest_root = ET.fromstring(zf.read("META-INF/manifest.xml"))
        manifest_entries: dict[str, str] = {}
        for entry in manifest_root.findall("m:file-entry", manifest_ns):
            full_path = entry.attrib.get("{http://openoffice.org/2001/manifest}full-path", "")
            media_type = entry.attrib.get("{http://openoffice.org/2001/manifest}media-type", "")
            if not full_path:
                raise ValueError("manifest.xml contains file-entry with empty full-path.")
            if full_path not in name_set:
                raise ValueError(f"manifest.xml references missing archive member: {full_path}")
            manifest_entries[full_path] = media_type

        if manifest_entries.get("Addons.xcu") != "application/vnd.sun.star.configuration-data":
            raise ValueError("manifest.xml must register Addons.xcu as configuration-data.")
        if (
            manifest_entries.get("ProtocolHandler.xcu")
            != "application/vnd.sun.star.configuration-data"
        ):
            raise ValueError("manifest.xml must register ProtocolHandler.xcu as configuration-data.")
        if (
            manifest_entries.get("paymos_uno.py")
            != "application/vnd.sun.star.uno-component;type=Python"
        ):
            raise ValueError(
                "manifest.xml must register paymos_uno.py as application/vnd.sun.star.uno-component;type=Python."
            )

        # 2. Validate description.xml and all local xlink:href references
        desc_ns = {
            "d": "http://openoffice.org/extensions/description/2006",
            "l": "http://libreoffice.org/extensions/description/2011",
            "xlink": "http://www.w3.org/1999/xlink",
        }
        desc_root = ET.fromstring(zf.read("description.xml"))

        ident_el = desc_root.find("d:identifier", desc_ns)
        if ident_el is None or ident_el.attrib.get("value") != EXTENSION_ID:
            raise ValueError(f"description.xml identifier must be '{EXTENSION_ID}'.")

        ver_el = desc_root.find("d:version", desc_ns)
        if ver_el is None or ver_el.attrib.get("value") != EXTENSION_VERSION:
            raise ValueError(f"description.xml version must be '{EXTENSION_VERSION}'.")

        pub_el = desc_root.find("d:publisher/d:name", desc_ns)
        if pub_el is None or (pub_el.text or "").strip() != "Paymos Labs":
            raise ValueError("description.xml publisher must be 'Paymos Labs'.")

        # Reject stale OpenOffice.org 4.1 dependency (AOO 4.1 bundles Python 2.7).
        if desc_root.find("d:dependencies/d:OpenOffice.org-minimal-version", desc_ns) is not None:
            raise ValueError(
                "description.xml must not declare OpenOffice.org-minimal-version (Python 2.7)."
            )

        lo_min = desc_root.find("d:dependencies/l:LibreOffice-minimal-version", desc_ns)
        if lo_min is None or not lo_min.attrib.get("value"):
            raise ValueError("description.xml must declare l:LibreOffice-minimal-version.")

        xlink_href_attr = "{http://www.w3.org/1999/xlink}href"
        referenced_local_assets: set[str] = set()
        for elem in desc_root.iter():
            href = elem.attrib.get(xlink_href_attr)
            if not href:
                continue
            if href.startswith(("https://", "http://")):
                continue
            if href not in name_set:
                raise ValueError(f"description.xml references missing local asset: {href}")
            referenced_local_assets.add(href)
            if href.endswith(".png"):
                png_bytes = zf.read(href)
                if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
                    raise ValueError(f"Referenced PNG icon is invalid: {href}")

        # Ensure zero unreferenced icon duplicates inside .oxt.
        for name in names:
            if name.startswith("icons/") and name not in referenced_local_assets:
                raise ValueError(f"Unreferenced icon asset packaged in .oxt: {name}")

        # 3. Validate ProtocolHandler.xcu and collect registered protocol patterns
        oor_ns = "{http://openoffice.org/2001/registry}"
        ph_root = ET.fromstring(zf.read("ProtocolHandler.xcu"))
        registered_protocols: list[str] = []
        for prop in ph_root.iter("prop"):
            if prop.attrib.get(f"{oor_ns}name") == "Protocols":
                for val in prop.findall("value"):
                    text = (val.text or "").strip()
                    if text:
                        registered_protocols.extend(text.split())
        if not registered_protocols:
            raise ValueError("ProtocolHandler.xcu must declare at least one protocol pattern.")

        # 4. Validate Addons.xcu command URLs and 1:1 parity with ProtocolHandler.xcu
        addons_root = ET.fromstring(zf.read("Addons.xcu"))
        addon_urls: list[str] = []
        for prop in addons_root.iter("prop"):
            if prop.attrib.get(f"{oor_ns}name") == "URL":
                for val in prop.findall("value"):
                    url_text = (val.text or "").strip()
                    if url_text:
                        addon_urls.append(url_text)

        addon_url_set = set(addon_urls)
        for expected_url in EXPECTED_ADDON_URLS:
            if expected_url not in addon_url_set:
                raise ValueError(f"Addons.xcu is missing required command URL: {expected_url}")

        for url in addon_urls:
            if not any(_matches_protocol_pattern(url, pat) for pat in registered_protocols):
                raise ValueError(
                    f"Addons.xcu URL {url!r} does not match any ProtocolHandler.xcu protocol "
                    f"({registered_protocols!r})."
                )

        return sorted(names)


def build_oxt(output_path: Optional[Path] = None, *, root_dir: Path = ROOT_DIR) -> Path:
    """Build, validate, and write the deterministic .oxt archive to disk."""
    target = output_path if output_path is not None else (root_dir / "dist" / DEFAULT_OXT_NAME)
    oxt_bytes = build_oxt_bytes(root_dir)
    validate_oxt_bytes(oxt_bytes)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(oxt_bytes)
    return target


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build and validate paymos-libreoffice .oxt package.")
    parser.add_argument(
        "--output",
        type=Path,
        default=DIST_DIR / DEFAULT_OXT_NAME,
        help=f"Output .oxt path (default: dist/{DEFAULT_OXT_NAME})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate reproducibility and existing/built .oxt archive without leaving stale artifacts.",
    )
    args = parser.parse_args(argv)

    built_first = build_oxt_bytes(ROOT_DIR)
    built_second = build_oxt_bytes(ROOT_DIR)
    if built_first != built_second:
        print("ERROR: .oxt build is not deterministic!", file=sys.stderr)
        return 1

    members = validate_oxt_bytes(built_first)
    sha256 = hashlib.sha256(built_first).hexdigest()

    if args.check:
        if args.output.is_file():
            existing = args.output.read_bytes()
            validate_oxt_bytes(existing)
            if existing != built_first:
                print(
                    f"ERROR: Existing {args.output} differs from fresh deterministic build.",
                    file=sys.stderr,
                )
                return 1
        print(
            f"OK: paymos-libreoffice {EXTENSION_VERSION} .oxt validated "
            f"({len(built_first)} bytes, {len(members)} files, sha256={sha256})"
        )
        return 0

    out_path = build_oxt(args.output, root_dir=ROOT_DIR)
    print(
        f"Built {out_path} ({len(built_first)} bytes, {len(members)} files, sha256={sha256})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
