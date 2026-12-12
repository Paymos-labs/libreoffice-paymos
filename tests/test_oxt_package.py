"""End-to-end packaging, XML validation, hygiene, and Python 3.8+ zipimport tests for the .oxt archive."""

from __future__ import annotations

import importlib
import io
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
import zipimport
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "scripts"))

import build_oxt  # noqa: E402


def _is_under(child: Path, parent: Path) -> bool:
    """Python 3.8-compatible Path containment check."""
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def test_build_and_verify_oxt_package(tmp_path: Path) -> None:
    # MEDIUM-5: Build into tmp_path so pytest never overwrites dist/.
    oxt_path = build_oxt.build_oxt(tmp_path / build_oxt.DEFAULT_OXT_NAME, root_dir=ROOT_DIR)
    assert oxt_path.is_file()

    # Deterministic reproducibility: two builds produce byte-identical archives.
    first_bytes = oxt_path.read_bytes()
    second_bytes = build_oxt.build_oxt_bytes(ROOT_DIR)
    assert first_bytes == second_bytes

    # Built-in validator passes cleanly.
    members = build_oxt.validate_oxt_bytes(first_bytes)
    assert len(members) == 15

    # Repo-level 128px icon exists for extensions.libreoffice.org web upload (not duplicated inside .oxt).
    web_icon = ROOT_DIR / "assets" / "paymos-128.png"
    assert web_icon.is_file()
    raw_128 = web_icon.read_bytes()
    assert raw_128[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", raw_128[16:24]) == (128, 128)

    with zipfile.ZipFile(oxt_path, "r") as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())

        # Hygiene: zero __pycache__, .pyc, test files, or unreferenced icon duplicates.
        for name in names:
            assert "__pycache__" not in name
            assert not name.endswith((".pyc", ".pyo"))
            assert not name.startswith("tests/")
            assert not Path(name).name.startswith("test_")
        assert "icons/paymos-128.png" not in names

        # Parse META-INF/manifest.xml and verify all referenced paths exist.
        manifest_ns = {"m": "http://openoffice.org/2001/manifest"}
        manifest_root = ET.fromstring(zf.read("META-INF/manifest.xml"))
        manifest_map: dict[str, str] = {}
        for entry in manifest_root.findall("m:file-entry", manifest_ns):
            fp = entry.attrib["{http://openoffice.org/2001/manifest}full-path"]
            mt = entry.attrib["{http://openoffice.org/2001/manifest}media-type"]
            assert fp in names, f"Manifest path missing from .oxt: {fp}"
            manifest_map[fp] = mt

        assert manifest_map["Addons.xcu"] == "application/vnd.sun.star.configuration-data"
        assert manifest_map["ProtocolHandler.xcu"] == "application/vnd.sun.star.configuration-data"
        assert manifest_map["paymos_uno.py"] == "application/vnd.sun.star.uno-component;type=Python"

        # Parse description.xml: NO OpenOffice 4.1 (Python 2.7), LibreOffice >= 7.4, valid local refs.
        desc_ns = {
            "d": "http://openoffice.org/extensions/description/2006",
            "l": "http://libreoffice.org/extensions/description/2011",
        }
        desc_root = ET.fromstring(zf.read("description.xml"))
        assert desc_root.find("d:identifier", desc_ns).attrib["value"] == "io.paymos.libreoffice"
        assert desc_root.find("d:version", desc_ns).attrib["value"] == "1.0.0"
        assert desc_root.find("d:dependencies/d:OpenOffice.org-minimal-version", desc_ns) is None
        assert desc_root.find("d:dependencies/l:LibreOffice-minimal-version", desc_ns).attrib["value"] == "7.4"

        pub = desc_root.find("d:publisher/d:name", desc_ns)
        assert pub.text.strip() == "Paymos Labs"
        assert pub.attrib["{http://www.w3.org/1999/xlink}href"] == "https://paymos.io"

        for el in desc_root.iter():
            href = el.attrib.get("{http://www.w3.org/1999/xlink}href")
            if href and not href.startswith(("https://", "http://")):
                assert href in names, f"description.xml href missing from .oxt: {href}"

        # Verify 42x42 PNG icon inside .oxt.
        png = zf.read("icons/paymos-42.png")
        assert png[:8] == b"\x89PNG\r\n\x1a\n"
        assert struct.unpack(">II", png[16:24]) == (42, 42)

        # HIGH-2: Verify Addons.xcu URLs match ProtocolHandler.xcu 1:1.
        addons_root = ET.fromstring(zf.read("Addons.xcu"))
        values = {(el.text or "").strip() for el in addons_root.iter() if el.tag == "value"}
        for expected_cmd in build_oxt.EXPECTED_ADDON_URLS:
            assert expected_cmd in values
            assert expected_cmd.startswith("io.paymos.libreoffice:")

        ph_root = ET.fromstring(zf.read("ProtocolHandler.xcu"))
        ph_values = {(el.text or "").strip() for el in ph_root.iter() if el.tag == "value"}
        assert "io.paymos.libreoffice:*" in ph_values

        extract_dir = tmp_path / "extracted_oxt"
        zf.extractall(extract_dir)

    # 1. Python 3.8+ compatible zipimport check directly from .oxt archive.
    archive_pythonpath = f"{oxt_path}/pythonpath"
    importer = zipimport.zipimporter(archive_pythonpath)
    if hasattr(importer, "find_spec"):
        assert importer.find_spec("paymos_lo") is not None
    else:  # pragma: no cover - Python 3.8/3.9 fallback
        assert importer.find_module("paymos_lo") is not None

    # 2. Import paymos_lo from extracted .oxt pythonpath in clean isolated sys.modules.
    extracted_pypath = str(extract_dir / "pythonpath")
    saved_modules = {k: v for k, v in sys.modules.items() if k == "paymos_lo" or k.startswith("paymos_lo.")}
    saved_path = list(sys.path)
    try:
        for k in list(saved_modules):
            del sys.modules[k]
        sys.path = [extracted_pypath] + [p for p in saved_path if "libreoffice-paymos" not in p]
        imported_pkg = importlib.import_module("paymos_lo")
        assert _is_under(Path(imported_pkg.__file__), extract_dir / "pythonpath")
        signed = imported_pkg.sign_request_headers(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            timestamp="1700000000",
            method="POST",
            path="/v1/invoices",
            body='{"amount":"10.00"}',
        )
        assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    finally:
        sys.path = saved_path
        for k in list(sys.modules):
            if k == "paymos_lo" or k.startswith("paymos_lo."):
                del sys.modules[k]
        sys.modules.update(saved_modules)

    # HIGH-2 validator negative test: mismatched Addons.xcu URL vs ProtocolHandler.xcu must fail!
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(first_bytes), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "ProtocolHandler.xcu":
                data = data.replace(b"io.paymos.libreoffice:*", b"other.scheme:*")
            zout.writestr(item, data)
    with pytest.raises(ValueError, match="does not match any ProtocolHandler.xcu protocol"):
        build_oxt.validate_oxt_bytes(buf.getvalue())

    # CLI --check mode exits 0.
    assert build_oxt.main(["--check", "--output", str(oxt_path)]) == 0
