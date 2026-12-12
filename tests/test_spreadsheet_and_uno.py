"""Tests for Calc formula-injection safety, Writer formatting, ConfigStore, AWT dialogs, and UNO dispatch."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import paymos_uno
from paymos_lo.config_store import (
    MAX_CONFIG_FILE_BYTES,
    ConfigStore,
    PaymosExtensionConfig,
    SessionSecretStore,
    resolve_runtime_credentials,
    validate_project_id,
)
from paymos_lo.crypto import build_webhook_signature_header
from paymos_lo.errors import PaymosConfigurationError
from paymos_lo.spreadsheet import (
    MAX_CALC_CELL_LENGTH,
    extract_invoice_ids_from_rows,
    format_invoice_for_calc_row,
    insert_invoice_into_writer,
    normalize_decimal_amount,
    parse_calc_invoice_rows,
    refresh_calc_invoice_statuses,
    sanitize_calc_cell_value,
    validate_safe_payment_url,
    write_invoice_to_calc_row,
)


class _MockCalcCell:
    def __init__(self, initial: str = "") -> None:
        self.value = initial
        self.formula_called = False

    def setString(self, text: str) -> None:
        self.value = text

    def getString(self) -> str:
        return self.value

    def setFormula(self, _formula: str) -> None:
        self.formula_called = True
        raise AssertionError("setFormula must NEVER be called for untrusted API strings!")


class _MockCalcSheet:
    def __init__(self) -> None:
        self.cells: dict[tuple[int, int], _MockCalcCell] = {}

    def getCellByPosition(self, col: int, row: int) -> _MockCalcCell:
        key = (col, row)
        if key not in self.cells:
            self.cells[key] = _MockCalcCell()
        return self.cells[key]


class _MockCalcSelection:
    def __init__(self, rows: list[list[Any]], start_row: int = 0, start_col: int = 0) -> None:
        self._rows = rows
        self._start_row = start_row
        self._start_col = start_col

    def getRangeAddress(self) -> Any:
        end_col = self._start_col + (max(len(r) for r in self._rows) - 1 if self._rows else 0)
        end_row = self._start_row + len(self._rows) - 1
        return SimpleNamespace(
            Sheet=0,
            StartRow=self._start_row,
            StartColumn=self._start_col,
            EndRow=end_row,
            EndColumn=end_col,
        )

    def getDataArray(self) -> tuple[tuple[Any, ...], ...]:
        return tuple(tuple(r) for r in self._rows)


class _MockCalcDoc:
    def __init__(self, sheet: _MockCalcSheet, selection: _MockCalcSelection) -> None:
        self._sheet = sheet
        self._selection = selection
        self.doc_properties: dict[str, Any] = {}

    def supportsService(self, service: str) -> bool:
        return service == "com.sun.star.sheet.SpreadsheetDocument"

    def getSheets(self) -> Any:
        sheet = self._sheet
        return SimpleNamespace(getByIndex=lambda _i: sheet)

    def getCurrentSelection(self) -> Any:
        return self._selection

    def getDocumentProperties(self) -> dict[str, Any]:
        return self.doc_properties


class _MockWriterDoc:
    def __init__(self, selected_text: str = "") -> None:
        self.inserted: list[str] = []
        self._selected = selected_text
        self.doc_properties: dict[str, Any] = {}

    def supportsService(self, service: str) -> bool:
        return service == "com.sun.star.text.TextDocument"

    def getCurrentController(self) -> Any:
        cursor = SimpleNamespace(getString=lambda: self._selected)
        return SimpleNamespace(getViewCursor=lambda: cursor)

    def getText(self) -> Any:
        def _insert(_cursor: Any, text: str, _absorb: bool) -> None:
            self.inserted.append(text)

        return SimpleNamespace(insertString=_insert)

    def getDocumentProperties(self) -> dict[str, Any]:
        return self.doc_properties


def _make_mock_ctx(doc: Any, *, toolkit: Any = None) -> Any:
    desktop = SimpleNamespace(getCurrentComponent=lambda: doc)

    def _create(name: str, _ctx: Any) -> Any:
        if "Desktop" in name:
            return desktop
        if name == "com.sun.star.awt.Toolkit":
            return toolkit
        return None

    smgr = SimpleNamespace(createInstanceWithContext=_create)
    return SimpleNamespace(getServiceManager=lambda: smgr)


class _FakePaymosClient:
    def __init__(
        self,
        api_key: str,
        api_secret: str,
        base_url: str = "https://api.paymos.io",
        *,
        invoice_override: dict[str, Any] | None = None,
    ) -> None:
        self.api_key = api_key
        self.api_secret = api_secret
        self.base_url = base_url
        self.is_sandbox = api_key.startswith("pk_test_")
        self.created_calls: list[dict[str, Any]] = []
        self.get_calls: list[str] = []
        self._invoice_override = invoice_override

    def create_invoice(self, **kwargs: Any) -> dict[str, Any]:
        self.created_calls.append(kwargs)
        idx = len(self.created_calls)
        base = {
            "invoice_id": f"inv_mock_{idx}",
            "status": "awaiting_client",
            "is_final": False,
            "is_test": self.is_sandbox,
            "payment_url": f"https://pay.paymos.io/i/inv_mock_{idx}",
            "order": {
                "external_id": kwargs["external_order_id"],
                "amount": kwargs["amount"],
                "currency": kwargs["currency"],
                "network": kwargs.get("network") or "",
            },
            "expires_at": 1700003600,
        }
        if self._invoice_override:
            base.update(self._invoice_override)
        return base

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        self.get_calls.append(invoice_id)
        base = {
            "invoice_id": invoice_id,
            "status": "paid",
            "is_final": True,
            "payment_url": f"https://pay.paymos.io/i/{invoice_id}",
        }
        if self._invoice_override:
            base.update(self._invoice_override)
        return base


def test_calc_formula_injection_hardening_and_payment_url_validation() -> None:
    # HIGH-3: Standard triggers, Unicode whitespace, Cf invisibles, fullwidth NFKC, and length cap.
    payloads = [
        "=CMD|' /C calc'!A0",
        '=WEBSERVICE("https://evil.example")',
        "+1+1",
        "-1",
        "@SUM(A1:A10)",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
        '   =HYPERLINK("http://evil")',
        "  +2+2",
        "\ufeff=1+1",
        "\u200b=CMD()",
        "\u202e=CMD()",
        "\u00a0=1+1",
        "\u3000+1+1",
        "\u2028-1",
        "＝1+1",
        "＋2+2",
        "－3",
        "＠SUM(A1)",
    ]
    for payload in payloads:
        sanitized = sanitize_calc_cell_value(payload)
        assert sanitized.startswith("'"), f"Failed to neutralize {payload!r} -> {sanitized!r}"
        assert "\u200b" not in sanitized
        assert "\u202e" not in sanitized

    # Output capped at 32,767 characters.
    assert len(sanitize_calc_cell_value("A" * 50_000)) == MAX_CALC_CELL_LENGTH

    # Safe values remain untouched.
    assert sanitize_calc_cell_value("inv_74BPZFhr9qy9Uz2fbRkdJX") == "inv_74BPZFhr9qy9Uz2fbRkdJX"
    assert sanitize_calc_cell_value("https://pay.paymos.io/i/inv_1") == "https://pay.paymos.io/i/inv_1"
    assert sanitize_calc_cell_value("47.00") == "47.00"
    assert sanitize_calc_cell_value("paid") == "paid"
    assert sanitize_calc_cell_value(None) == ""

    # HIGH-3: Secret scrubbing on Calc cell values.
    sec = "sk_live_CalcSecretLeak99"
    assert sec not in sanitize_calc_cell_value(f"ok {sec}", secrets=[sec])
    assert "[REDACTED]" in sanitize_calc_cell_value(f"ok {sec}", secrets=[sec])

    # HIGH-3: Payment URL anti-spoofing, anti-SSRF, anti-HYPERLINK injection.
    assert validate_safe_payment_url("https://pay.paymos.io/i/inv_1") == "https://pay.paymos.io/i/inv_1"
    for bad_url in (
        "javascript:alert(1)",
        "vnd.sun.star.script:evil",
        "http://evil.example/i/1",
        "https://pay.paymos.io@evil.example/i/1",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/i/1",
        "https://localhost/i/1",
        "https://[::1]/i/1",
        "https://10.0.0.1/i/1",
        'https://pay.paymos.io/i/1",HYPERLINK("http://evil")',
        "https://pay.paymos.io/i/1\\evil",
        "https://pay.paymos.io/i/\u202eevil",
    ):
        assert validate_safe_payment_url(bad_url, allow_loopback_http=False) == "", f"Should reject {bad_url!r}"


def test_calc_row_parsing_decimal_dos_and_non_clobbering_refresh() -> None:
    # MEDIUM-1: Calc floats for customer_fee_percent (50.0) & external_order_id (1001.0), reject bool.
    rows = [
        ["amount", "currency", "network", "external_order_id", "description", "customer_fee_percent"],
        [47.5, "USD", "", 1001.0, "Design Sprint", 50.0],
        ["125.00", "USDT", "TRC20", "ORD-002", "Hosting Retainer", 100],
    ]
    parsed = parse_calc_invoice_rows(rows, default_project_id="prj_default")
    assert len(parsed) == 2
    assert parsed[0].amount == "47.50"
    assert parsed[0].external_order_id == "1001"
    assert parsed[0].customer_fee_percent == 50
    assert parsed[1].network == "TRC20"
    assert parsed[1].customer_fee_percent == 100

    with pytest.raises(PaymosConfigurationError, match="boolean"):
        parse_calc_invoice_rows(
            [["amount", "currency", "customer_fee_percent"], ["10.00", "USD", True]]
        )
    with pytest.raises(PaymosConfigurationError, match="boolean"):
        parse_calc_invoice_rows(
            [["amount", "currency", "external_order_id"], ["10.00", "USD", False]]
        )

    # MEDIUM-2: Scientific-notation / long-string memory bomb fails fast (< 50ms).
    t0 = time.perf_counter()
    for bomb in ("1e50000000", "1e-50000000", "9" * 65, "1e25", "1e-25"):
        with pytest.raises(PaymosConfigurationError):
            normalize_decimal_amount(bomb)
    assert (time.perf_counter() - t0) < 0.05

    # HIGH-3: Malicious API response fields + secrets neutralized before writing into Calc.
    sec = "sk_test_SecretInResponse77"
    evil_invoice = {
        "invoice_id": f"=CMD({sec})",
        "payment_url": "https://pay.paymos.io@evil.example/i/1",
        "status": "+paid",
        "order": {"amount": "-10.00", "currency": "@USD"},
        "expires_at": 1700003600,
    }
    sheet = _MockCalcSheet()
    written = write_invoice_to_calc_row(
        sheet, row_index=1, start_col=5, invoice=evil_invoice, secrets=[sec]
    )
    assert written[0] == "'=CMD([REDACTED])"
    assert written[1] == ""  # spoofed URL rejected
    assert written[2] == "'+paid"
    assert written[3] == "'-10.00"
    assert written[4] == "'@USD"
    assert sec not in sheet.cells[(5, 1)].value

    # MEDIUM-3: refresh_calc_invoice_statuses must NOT clobber user data or status_col_offset==1!
    sheet2 = _MockCalcSheet()
    sheet2.getCellByPosition(6, 2).setString("Acme Corp Notes")
    ids = extract_invoice_ids_from_rows([["inv_abc1"]], start_row_index=2, start_col_index=5)
    fake_client = _FakePaymosClient("pk_test_1", "sk_test_1")
    refresh_calc_invoice_statuses(sheet2, fake_client, ids, status_col_offset=2)
    assert sheet2.cells[(7, 2)].value == "paid"
    assert sheet2.cells[(6, 2)].value == "Acme Corp Notes"  # NOT clobbered!

    # When status_col_offset == 1, status column (6) must NOT be overwritten by payment_url!
    sheet3 = _MockCalcSheet()
    refresh_calc_invoice_statuses(sheet3, fake_client, ids, status_col_offset=1)
    assert sheet3.cells[(6, 2)].value == "paid"

    # Negative status column or bool offset rejected.
    with pytest.raises(PaymosConfigurationError):
        refresh_calc_invoice_statuses(sheet3, fake_client, [(0, 0, "inv_1")], status_col_offset=-1)
    with pytest.raises(PaymosConfigurationError):
        refresh_calc_invoice_statuses(sheet3, fake_client, [(0, 0, "inv_1")], status_col_offset=True)  # type: ignore[arg-type]


def test_writer_invoice_block_formatting_and_insertion() -> None:
    doc = _MockWriterDoc()
    secret = "sk_test_NeverPrintThisSecret"
    invoice = {
        "invoice_id": "inv_writer_1",
        "status": "awaiting_client",
        "is_test": True,
        "payment_url": "https://pay.paymos.io/i/inv_writer_1",
        "order": {
            "external_id": f"ORD-1\x00\x07 {secret}",
            "amount": "99.00",
            "currency": "EUR",
        },
        "expires_at": 1700003600,
    }
    block = insert_invoice_into_writer(doc, invoice, secrets=[secret])
    assert len(doc.inserted) == 1
    assert block == doc.inserted[0]
    assert "Paymos Crypto Invoice [SANDBOX]" in block
    assert "inv_writer_1" in block
    assert secret not in block
    assert "\x00" not in block


def test_config_store_security_symlinks_project_id_and_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ConfigStore(config_dir=tmp_path / "paymos-cfg")
    session = SessionSecretStore()

    # CRITICAL-3: Reject secrets or invalid strings in project_id on save AND load.
    for bad_prj in (
        "sk_live_secret123",
        "pk_test_123",
        "rk_live_123",
        "whsec_123",
        "rs_live_123",
        "not_a_project",
        "prj_bad space",
        "prj_bad\nline",
    ):
        with pytest.raises(PaymosConfigurationError):
            validate_project_id(bad_prj)
        with pytest.raises(PaymosConfigurationError):
            store.save(PaymosExtensionConfig(project_id=bad_prj))

    cfg = PaymosExtensionConfig(
        api_key="pk_test_profile123",
        project_id="prj_99",
        base_url="https://api.paymos.io",
        default_currency="USD",
        default_network="TRC20",
    )
    saved_path = store.save(cfg)
    raw = saved_path.read_text(encoding="utf-8")
    assert json.loads(raw)["project_id"] == "prj_99"
    assert "sk_" not in raw and "whsec_" not in raw

    if os.name == "posix":
        assert stat.S_IMODE(saved_path.stat().st_mode) == 0o600

    # Tampered config.json with sk_live_ in project_id fails closed on load!
    tampered_dir = tmp_path / "tampered-cfg"
    tampered_dir.mkdir()
    (tampered_dir / "config.json").write_text(
        json.dumps({"project_id": "sk_live_stolen"}), encoding="utf-8"
    )
    with pytest.raises(PaymosConfigurationError):
        ConfigStore(config_dir=tampered_dir).load()

    # HIGH-4: Oversized config file (> 65_536 bytes) fails closed on load.
    big_dir = tmp_path / "big-cfg"
    big_dir.mkdir()
    (big_dir / "config.json").write_text("{" + " " * (MAX_CONFIG_FILE_BYTES + 10) + "}", encoding="utf-8")
    with pytest.raises(PaymosConfigurationError, match="maximum size"):
        ConfigStore(config_dir=big_dir).load()

    # HIGH-4: Symlink rejection on load and save (simulated via os.lstat for cross-OS determinism).
    real_lstat = os.lstat

    def _fake_lstat_symlink(path_str: str) -> Any:
        if str(path_str).endswith("config.json"):
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_size=10)
        return real_lstat(path_str)

    monkeypatch.setattr(os, "lstat", _fake_lstat_symlink)
    with pytest.raises(PaymosConfigurationError, match="symlink"):
        store.load()
    with pytest.raises(PaymosConfigurationError, match="symlink"):
        store.save(cfg)
    monkeypatch.setattr(os, "lstat", real_lstat)

    # Refuses explicit secret fields and Payout rk_* keys.
    with pytest.raises(PaymosConfigurationError, match="Refusing to persist"):
        store.save(cfg, extra_fields={"api_secret": "sk_test_nope"})
    with pytest.raises(PaymosConfigurationError, match="rk_"):
        store.save(PaymosExtensionConfig(api_key="rk_live_forbidden"))

    # Runtime credentials resolve secret from RAM-only SessionSecretStore.
    session.set_api_secret("sk_test_ram_only_secret", expected_env="test")
    key, sec, loaded_cfg = resolve_runtime_credentials(
        config_store=store, session_secrets=session, env={}
    )
    assert key == "pk_test_profile123"
    assert sec == "sk_test_ram_only_secret"
    assert loaded_cfg.project_id == "prj_99"


def test_uno_void_returns_xinitialization_configure_atomicity_and_all_commands(tmp_path: Path) -> None:
    store = ConfigStore(config_dir=tmp_path / "uno-cfg")
    session = SessionSecretStore()
    notifications: list[tuple[str, str, bool]] = []

    def fake_factory(api_key: str, api_secret: str, base_url: str = "https://api.paymos.io") -> Any:
        return _FakePaymosClient(api_key, api_secret, base_url)

    sheet = _MockCalcSheet()
    selection = _MockCalcSelection(
        [
            ["amount", "currency", "network", "external_order_id", "description"],
            ["47.00", "USDT", "TRC20", "CALC-1", "Consulting"],
        ]
    )
    frame_calc_doc = _MockCalcDoc(sheet, selection)
    other_desktop_doc = _MockWriterDoc()

    handler = paymos_uno.PaymosProtocolHandler(
        _make_mock_ctx(other_desktop_doc),
        config_store=store,
        session_secrets=session,
        client_factory=fake_factory,
        env={},
        notifier=lambda t, m, err: notifications.append((t, m, err)),
    )

    # HIGH-2: Exact UNO ProtocolHandler services (no bogus com.sun.star.task.Job!).
    assert handler.getImplementationName() == "io.paymos.libreoffice.ProtocolHandler"
    assert handler.supportsService("com.sun.star.frame.ProtocolHandler")
    assert handler.supportsService("io.paymos.libreoffice.ProtocolHandler")
    assert not handler.supportsService("com.sun.star.task.Job")

    # HIGH-2 + CRITICAL-1: XInitialization captures frame and prefers frame model over Desktop!
    mock_frame = SimpleNamespace(
        getController=lambda: SimpleNamespace(getModel=lambda: frame_calc_doc),
        getContainerWindow=lambda: None,
    )
    assert handler.initialize((mock_frame,)) is None
    assert handler._get_current_document() is frame_calc_doc

    # Test queryDispatch for io.paymos.libreoffice:* URLs.
    for cmd in ("createInvoice", "checkStatus", "verifyWebhook", "configure"):
        url_obj = SimpleNamespace(Complete=f"io.paymos.libreoffice:{cmd}")
        assert handler.queryDispatch(url_obj, "_self", 0) is handler
    assert handler.queryDispatch(SimpleNamespace(Complete="io.paymos.libreoffice:unknown"), "_self", 0) is None

    # LOW-2: Trailing '?' and blank URL values parsed cleanly.
    assert paymos_uno._parse_command_and_params("io.paymos.libreoffice:createInvoice?") == ("createInvoice", {})
    assert paymos_uno._parse_command_and_params("io.paymos.libreoffice:configure?default_network=") == (
        "configure",
        {"default_network": ""},
    )

    # CRITICAL-1: dispatch() and trigger() MUST return None (PyUNO IDL void!).
    ret_cfg = handler.dispatch(
        SimpleNamespace(Complete="io.paymos.libreoffice:configure"),
        [
            SimpleNamespace(Name="api_key", Value="pk_test_uno_key"),
            SimpleNamespace(Name="api_secret", Value="sk_test_uno_secret"),
            SimpleNamespace(Name="webhook_secret", Value="whsec_ram_configured"),
            SimpleNamespace(Name="project_id", Value="prj_uno"),
            SimpleNamespace(Name="default_currency", Value="USD"),
            SimpleNamespace(Name="default_network", Value="TRC20"),
        ],
    )
    assert ret_cfg is None
    assert handler._last_result is not None and handler._last_result["ok"] is True
    assert handler._last_result["session_secret_set"] is True
    assert handler._last_result["session_webhook_secret_set"] is True
    assert session.get_webhook_secret() == "whsec_ram_configured"
    disk_before = store.config_path.read_text(encoding="utf-8")
    assert "sk_test_uno_secret" not in disk_before
    assert "whsec_ram_configured" not in disk_before

    # CRITICAL-3: Mismatched live api_key + test api_secret MUST fail BEFORE modifying config.json!
    mismatch = handler.execute_command(
        "configure",
        {
            "api_key": "pk_live_new_key",
            "api_secret": "sk_test_wrong_env",
            "project_id": "prj_should_not_save",
        },
    )
    assert mismatch["ok"] is False
    assert store.config_path.read_text(encoding="utf-8") == disk_before

    # CRITICAL-3: project_id=None MUST clear to "" (NEVER "None"!) and never fail.
    cleared_prj = handler.execute_command("configure", {"project_id": None})
    assert cleared_prj["ok"] is True
    assert cleared_prj["project_id"] == ""
    assert json.loads(store.config_path.read_text(encoding="utf-8"))["project_id"] == ""
    # Restore prj_uno for invoice creation.
    assert handler.execute_command("configure", {"project_id": "prj_uno"})["ok"] is True

    # CRITICAL-1: trigger() returns None and writes Calc cells.
    assert handler.trigger("createInvoice") is None
    assert handler._last_result is not None and handler._last_result["ok"] is True
    assert sheet.cells[(5, 1)].value == "inv_mock_1"

    frame_calc_doc._selection = _MockCalcSelection([["inv_mock_1"]], start_row=1, start_col=5)
    assert handler.trigger("checkStatus") is None
    assert handler._last_result is not None and handler._last_result["refreshed"][0]["status"] == "paid"

    # MEDIUM-7: verifyWebhook rejects bool tolerance/now, snapshots clock ONCE, uses RAM webhook_secret!
    wh_ts = 1700000000
    wh_body = json.dumps(
        {
            "event_id": "evt_snap_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": wh_ts,
            "data": {"invoice_id": "inv_mock_1"},
        },
        separators=(",", ":"),
    )
    wh_hdr = build_webhook_signature_header("whsec_ram_configured", wh_ts, wh_body)

    # Advancing clock: 1st call returns exact boundary ts+300, 2nd call would be ts+301 (out of window)!
    ticks = iter([float(wh_ts + 300), float(wh_ts + 301)])
    snap_handler = paymos_uno.PaymosProtocolHandler(
        None,
        config_store=store,
        session_secrets=session,
        env={},
        notifier=lambda t, m, err: notifications.append((t, m, err)),
        clock=lambda: next(ticks),
    )
    res_snap = snap_handler.execute_command(
        "verifyWebhook",
        {"raw_body": wh_body, "signature_header": wh_hdr},
    )
    assert res_snap["ok"] is True
    assert res_snap["skew_seconds"] == 300

    # Bool tolerance_seconds / now_seconds rejected.
    bad_bool_tol = snap_handler.execute_command(
        "verifyWebhook",
        {"raw_body": wh_body, "signature_header": wh_hdr, "tolerance_seconds": True},
    )
    assert bad_bool_tol["ok"] is False
    bad_bool_now = snap_handler.execute_command(
        "verifyWebhook",
        {"raw_body": wh_body, "signature_header": wh_hdr, "now_seconds": False},
    )
    assert bad_bool_now["ok"] is False

    # MEDIUM-7: Writer createInvoice returns sanitized payment_url (empty if API returned malicious URL).
    writer_doc = _MockWriterDoc()
    evil_writer_handler = paymos_uno.PaymosProtocolHandler(
        _make_mock_ctx(writer_doc),
        config_store=store,
        session_secrets=session,
        client_factory=lambda api_key, api_secret, base_url="https://api.paymos.io": _FakePaymosClient(
            api_key, api_secret, base_url, invoice_override={"payment_url": "javascript:alert(1)"}
        ),
        env={},
        notifier=lambda t, m, err: notifications.append((t, m, err)),
    )
    w_res = evil_writer_handler.execute_command(
        "createInvoice",
        {"amount": "25.00", "currency": "USD", "external_order_id": "WR-1"},
    )
    assert w_res["ok"] is True
    assert w_res["payment_url"] == ""
    assert "javascript:" not in writer_doc.inserted[0]


def test_interactive_gui_dialogs_all_4_commands_cancel_and_awt_cleanup(tmp_path: Path) -> None:
    """CRITICAL-2 + MEDIUM-4: Exercise all 4 GUI dialogs, cancel flows, AWT EchoChar/clearing/dispose, and _notify fallback."""
    store = ConfigStore(config_dir=tmp_path / "gui-cfg")
    session = SessionSecretStore()
    api_calls: list[str] = []

    class _TrackingClient(_FakePaymosClient):
        def create_invoice(self, **kwargs: Any) -> dict[str, Any]:
            api_calls.append("create")
            return super().create_invoice(**kwargs)

        def get_invoice(self, invoice_id: str) -> dict[str, Any]:
            api_calls.append("get")
            return super().get_invoice(invoice_id)

    # 1. Test real UnoDialogProvider with mocked UNO AWT service manager:
    #    verifies EchoChar == ord('*'), secret .Text cleared to '', and dialog.dispose() in finally!
    created_models: dict[str, Any] = {}
    created_controls: dict[str, Any] = {}
    disposed = {"dialog": False, "msgbox": False}
    msgbox_args: list[tuple[Any, ...]] = []

    class _FakeControlModel:
        def __init__(self, kind: str) -> None:
            self.kind = kind
            self.Name = ""
            self.Text = ""
            self.EchoChar = 0

    class _FakeControl:
        def __init__(self, model: _FakeControlModel, typed_value: str) -> None:
            self._model = model
            self.text = typed_value
            self.cleared_to: list[str] = []

        def getText(self) -> str:
            return self.text

        def setText(self, val: str) -> None:
            self.text = val
            self.cleared_to.append(val)

    class _FakeDialogModel:
        def __init__(self) -> None:
            self.Title = ""
            self.Width = 0
            self.Height = 0

        def createInstance(self, kind: str) -> _FakeControlModel:
            return _FakeControlModel(kind)

        def insertByName(self, name: str, model: _FakeControlModel) -> None:
            created_models[name] = model

    class _FakeDialog:
        def __init__(self, execute_rc: int, typed: dict[str, str]) -> None:
            self._rc = execute_rc
            self._typed = typed

        def setModel(self, _m: Any) -> None:
            return None

        def createPeer(self, _tk: Any, _parent: Any) -> None:
            for name, m in created_models.items():
                if m.kind.endswith("EditModel"):
                    created_controls[name] = _FakeControl(m, self._typed.get(name, m.Text))

        def execute(self) -> int:
            return self._rc

        def getControl(self, name: str) -> Any:
            return created_controls.get(name)

        def dispose(self) -> None:
            disposed["dialog"] = True

    class _FakeMsgBox:
        def execute(self) -> int:
            return 1

        def dispose(self) -> None:
            disposed["msgbox"] = True

    class _FakeToolkit:
        def getDesktopWindow(self) -> str:
            return "DESKTOP_PEER"

        def createMessageBox(self, parent: Any, box_type: Any, buttons: int, title: str, msg: str) -> Any:
            msgbox_args.append((parent, box_type, buttons, title, msg))
            return _FakeMsgBox()

    typed_cfg = {
        "api_key": "pk_test_awt_key",
        "project_id": "prj_awt_1",
        "default_currency": "USD",
        "default_network": "TRC20",
        "base_url": "https://api.paymos.io",
        "api_secret": "sk_test_awt_secret",
        "webhook_secret": "whsec_awt_secret",
    }

    def _awt_create(name: str, _ctx: Any) -> Any:
        if name == "com.sun.star.awt.UnoControlDialogModel":
            return _FakeDialogModel()
        if name == "com.sun.star.awt.UnoControlDialog":
            return _FakeDialog(1, typed_cfg)
        if name == "com.sun.star.awt.Toolkit":
            return _FakeToolkit()
        return None

    awt_ctx = SimpleNamespace(
        getServiceManager=lambda: SimpleNamespace(createInstanceWithContext=_awt_create)
    )
    provider = paymos_uno.UnoDialogProvider(awt_ctx)
    prompted = provider.prompt_configure(
        PaymosExtensionConfig(), has_api_secret=False, has_webhook_secret=False
    )
    assert prompted is not None
    assert prompted["api_secret"] == "sk_test_awt_secret"
    assert created_models["api_secret"].EchoChar == ord("*")
    assert created_models["webhook_secret"].EchoChar == ord("*")
    assert created_controls["api_secret"].text == ""
    assert created_controls["webhook_secret"].text == ""
    assert created_models["api_secret"].Text == ""
    assert created_models["webhook_secret"].Text == ""
    assert disposed["dialog"] is True

    # MEDIUM-4: _notify when doc is None falls back to toolkit.getDesktopWindow() and disposes box!
    notify_handler = paymos_uno.PaymosProtocolHandler(awt_ctx, config_store=store, session_secrets=session, env={})
    notify_handler._notify("Paymos Info", "Open a document first.", is_error=True)
    assert disposed["msgbox"] is True
    assert msgbox_args[0][0] == "DESKTOP_PEER"
    assert msgbox_args[0][2] == 1

    # 2. Test all 4 GUI menu flows + cancel flows via injectable dialog_provider!
    class _CancelDialogProvider:
        def prompt_configure(self, *_a: Any, **_kw: Any) -> None:
            return None

        def prompt_session_secret(self, *_a: Any, **_kw: Any) -> None:
            return None

        def prompt_writer_invoice(self, *_a: Any, **_kw: Any) -> None:
            return None

        def prompt_verify_webhook(self, *_a: Any, **_kw: Any) -> None:
            return None

    sheet = _MockCalcSheet()
    calc_doc = _MockCalcDoc(
        sheet,
        _MockCalcSelection([["amount", "currency"], ["15.00", "USD"]]),
    )
    cancel_handler = paymos_uno.PaymosProtocolHandler(
        _make_mock_ctx(calc_doc),
        config_store=store,
        session_secrets=session,
        client_factory=_TrackingClient,
        env={},
        notifier=lambda *_a: None,
        dialog_provider=_CancelDialogProvider(),
    )
    assert cancel_handler.execute_command("configure") == {"ok": False, "command": "configure", "cancelled": True}
    assert not store.config_path.exists()
    assert cancel_handler.execute_command("createInvoice") == {"ok": False, "command": "createInvoice", "cancelled": True}
    assert cancel_handler.execute_command("checkStatus") == {"ok": False, "command": "checkStatus", "cancelled": True}
    assert cancel_handler.execute_command("verifyWebhook") == {"ok": False, "command": "verifyWebhook", "cancelled": True}
    assert api_calls == []  # Zero network calls when cancelled!

    # Now test interactive OK flows for all 4 commands!
    wh_ts = 1700000000
    wh_body = json.dumps(
        {
            "event_id": "evt_gui_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": wh_ts,
            "data": {"invoice_id": "inv_1"},
        },
        separators=(",", ":"),
    )
    wh_hdr = build_webhook_signature_header("whsec_gui_ram", wh_ts, wh_body)

    class _AcceptDialogProvider:
        def prompt_configure(self, *_a: Any, **_kw: Any) -> dict[str, str]:
            return {
                "api_key": "pk_test_gui",
                "project_id": "prj_gui",
                "default_currency": "USD",
                "default_network": "TRC20",
                "base_url": "https://api.paymos.io",
                "api_secret": "",
                "webhook_secret": "whsec_gui_ram",
            }

        def prompt_session_secret(self, _api_key: str) -> str:
            return "sk_test_gui_prompted"

        def prompt_writer_invoice(self, *_a: Any, **_kw: Any) -> dict[str, str]:
            return {
                "project_id": "prj_gui",
                "amount": "33.00",
                "currency": "USD",
                "network": "",
                "external_order_id": "GUI-WR-1",
                "description": "GUI Consulting",
            }

        def prompt_verify_webhook(self, *_a: Any, **_kw: Any) -> dict[str, str]:
            return {
                "signature_header": wh_hdr,
                "raw_body": wh_body,
                "webhook_secret": "",  # blank -> uses session RAM secret!
            }

    gui_handler = paymos_uno.PaymosProtocolHandler(
        _make_mock_ctx(calc_doc),
        config_store=store,
        session_secrets=session,
        client_factory=_TrackingClient,
        env={},
        notifier=lambda *_a: None,
        dialog_provider=_AcceptDialogProvider(),
        clock=lambda: float(wh_ts),
    )

    # Interactive configure (no params) -> opens dialog, saves non-secret config + RAM webhook_secret.
    assert gui_handler.execute_command("configure")["ok"] is True
    assert session.get_api_secret() is None
    assert session.get_webhook_secret() == "whsec_gui_ram"

    # Interactive Calc createInvoice (missing api_secret) -> prompts masked secret, then creates invoice!
    res_calc = gui_handler.execute_command("createInvoice")
    assert res_calc["ok"] is True
    assert session.get_api_secret() == "sk_test_gui_prompted"

    # Clear session api_secret -> interactive checkStatus prompts secret, then refreshes!
    session._api_secret = None
    calc_doc._selection = _MockCalcSelection([["inv_mock_1"]], start_row=1, start_col=2)
    res_chk = gui_handler.execute_command("checkStatus")
    assert res_chk["ok"] is True
    assert session.get_api_secret() == "sk_test_gui_prompted"

    # Interactive Writer createInvoice -> prompts full Writer invoice dialog!
    w_doc = _MockWriterDoc()
    writer_gui_handler = paymos_uno.PaymosProtocolHandler(
        _make_mock_ctx(w_doc),
        config_store=store,
        session_secrets=session,
        client_factory=_TrackingClient,
        env={},
        notifier=lambda *_a: None,
        dialog_provider=_AcceptDialogProvider(),
        clock=lambda: float(wh_ts),
    )
    res_w = writer_gui_handler.execute_command("createInvoice")
    assert res_w["ok"] is True
    assert "GUI-WR-1" in w_doc.inserted[0]

    # Interactive verifyWebhook -> prompts dialog, leaves secret blank -> uses session RAM secret!
    res_wh = gui_handler.execute_command("verifyWebhook")
    assert res_wh["ok"] is True
    assert res_wh["event_id"] == "evt_gui_1"
