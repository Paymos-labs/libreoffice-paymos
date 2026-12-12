"""LibreOffice UNO component entrypoint for Paymos Crypto Payments (Calc & Writer).

Registers the UNO ProtocolHandler ``io.paymos.libreoffice.ProtocolHandler`` implementing:
- ``com.sun.star.frame.XDispatchProvider`` and ``com.sun.star.frame.XDispatch``
  (invoked by ``Addons.xcu`` + ``ProtocolHandler.xcu`` ``io.paymos.libreoffice:*`` URLs)
- ``com.sun.star.lang.XInitialization`` (captures the parent ``XFrame``)
- ``com.sun.star.task.XJobExecutor`` (optional service trigger compatibility)
- ``com.sun.star.lang.XServiceInfo``

Supported commands:
- ``createInvoice``: Create Paymos crypto invoice(s) from Calc rows or into Writer.
- ``checkStatus``: Refresh Paymos invoice statuses (``inv_*``) in Calc or Writer.
- ``verifyWebhook``: Verify a Paymos ``X-Webhook-Signature`` header offline.
- ``configure``: Save non-secret profile settings (``pk_*``, ``prj_*``) and optional RAM-only secrets.

Security & PyUNO invariants:
- UNO ``void`` methods (``dispatch``, ``trigger``, ``initialize``) strictly return ``None``.
- ``api_secret`` and ``webhook_secret`` are NEVER written to disk, ``.ods``, ``.odt``,
  or LibreOffice document properties; interactive AWT secret inputs use ``EchoChar = ord('*')``,
  clear ``.Text = ""``, and call ``dialog.dispose()`` in ``finally``.
- All Calc cell writes scrub secrets and neutralize formula injection via ``setString``.
- All error messages surfaced to the UI are scrubbed via ``redact_secrets``.
"""

from __future__ import annotations

import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.parse import parse_qs

# Ensure bundled pythonpath/ inside the .oxt directory is importable regardless of loader.
_EXT_DIR = os.path.dirname(os.path.abspath(__file__))
_PYTHONPATH_DIR = os.path.join(_EXT_DIR, "pythonpath")
if os.path.isdir(_PYTHONPATH_DIR) and _PYTHONPATH_DIR not in sys.path:
    sys.path.insert(0, _PYTHONPATH_DIR)

from paymos_lo.client import PaymosClient, validate_payment_api_secret  # noqa: E402
from paymos_lo.config_store import (  # noqa: E402
    ConfigStore,
    PaymosExtensionConfig,
    SessionSecretStore,
    resolve_runtime_credentials,
    validate_webhook_secret,
)
from paymos_lo.constants import (  # noqa: E402
    EXTENSION_ID,
    EXTENSION_VERSION,
    PAYMOS_API_BASE_URL,
    is_webhook_event_type,
)
from paymos_lo.crypto import (  # noqa: E402
    parse_webhook_event,
    verify_webhook_signature_detailed,
)
from paymos_lo.errors import (  # noqa: E402
    PaymosConfigurationError,
    PaymosError,
    redact_secrets,
)
from paymos_lo.spreadsheet import (  # noqa: E402
    extract_invoice_ids_from_rows,
    insert_invoice_into_writer,
    parse_calc_invoice_rows,
    refresh_calc_invoice_statuses,
    validate_safe_payment_url,
    write_invoice_to_calc_row,
)

# Graceful UNO import so tests can run cleanly without a GUI LibreOffice install.
try:  # pragma: no cover - exercised inside live LibreOffice runtime
    import uno  # type: ignore[import-not-found]
    import unohelper  # type: ignore[import-not-found]
    from com.sun.star.frame import XDispatch, XDispatchProvider  # type: ignore[import-not-found]
    from com.sun.star.lang import XInitialization, XServiceInfo  # type: ignore[import-not-found]
    from com.sun.star.task import XJobExecutor  # type: ignore[import-not-found]

    HAS_UNO = True
    _UnoBase = unohelper.Base
except ImportError:
    uno = None  # type: ignore[assignment]
    unohelper = None  # type: ignore[assignment]
    HAS_UNO = False

    class _UnoBase:  # type: ignore[no-redef]
        pass

    class XJobExecutor:  # type: ignore[no-redef]
        pass

    class XDispatchProvider:  # type: ignore[no-redef]
        pass

    class XDispatch:  # type: ignore[no-redef]
        pass

    class XInitialization:  # type: ignore[no-redef]
        pass

    class XServiceInfo:  # type: ignore[no-redef]
        pass


IMPLEMENTATION_NAME = "io.paymos.libreoffice.ProtocolHandler"
SERVICE_NAMES: tuple[str, ...] = (
    "com.sun.star.frame.ProtocolHandler",
    "io.paymos.libreoffice.ProtocolHandler",
)
SUPPORTED_COMMANDS = frozenset({"createInvoice", "checkStatus", "verifyWebhook", "configure"})
_INVOICE_ID_SEARCH_RE = re.compile(r"\binv_[A-Za-z0-9_-]{1,96}\b", re.ASCII)
_MESSAGE_BOX_OK_BUTTON = 1  # com.sun.star.awt.MessageBoxButtons.BUTTONS_OK

# Process-memory-only secret store shared across menu invocations in one LibreOffice session.
_SESSION_SECRETS = SessionSecretStore()


@dataclass(frozen=True)
class _DialogFieldSpec:
    name: str
    label: str
    default: str = ""
    secret: bool = False
    multiline: bool = False


class UnoDialogProvider:
    """Zero-dependency UNO AWT interactive dialog provider for LibreOffice GUI menu actions."""

    def __init__(
        self,
        ctx: Any,
        *,
        parent_window_getter: Optional[Callable[[], Any]] = None,
    ) -> None:
        self._ctx = ctx
        self._parent_window_getter = parent_window_getter

    def _run_form_dialog(
        self,
        title: str,
        fields: Sequence[_DialogFieldSpec],
        *,
        subtitle: str = "",
    ) -> Optional[dict[str, str]]:
        if self._ctx is None:
            return None
        smgr = self._ctx.getServiceManager()
        if smgr is None:
            return None

        dialog_model = smgr.createInstanceWithContext(
            "com.sun.star.awt.UnoControlDialogModel", self._ctx
        )
        dialog = smgr.createInstanceWithContext(
            "com.sun.star.awt.UnoControlDialog", self._ctx
        )
        toolkit = smgr.createInstanceWithContext(
            "com.sun.star.awt.Toolkit", self._ctx
        )
        if dialog_model is None or dialog is None or toolkit is None:
            return None

        secret_field_names: list[str] = []
        created_models: dict[str, Any] = {}

        try:
            dialog_width = 270
            y = 8

            dialog_model.Title = title
            dialog_model.Width = dialog_width

            if subtitle:
                sub_model = dialog_model.createInstance(
                    "com.sun.star.awt.UnoControlFixedTextModel"
                )
                sub_model.Name = "lbl_subtitle"
                sub_model.PositionX = 8
                sub_model.PositionY = y
                sub_model.Width = dialog_width - 16
                sub_model.Height = 14
                sub_model.Label = subtitle
                dialog_model.insertByName(sub_model.Name, sub_model)
                y += 16

            for idx, spec in enumerate(fields):
                lbl_model = dialog_model.createInstance(
                    "com.sun.star.awt.UnoControlFixedTextModel"
                )
                lbl_model.Name = f"lbl_{idx}_{spec.name}"
                lbl_model.PositionX = 8
                lbl_model.PositionY = y
                lbl_model.Width = dialog_width - 16
                lbl_model.Height = 10
                lbl_model.Label = spec.label
                dialog_model.insertByName(lbl_model.Name, lbl_model)
                y += 11

                edit_height = 42 if spec.multiline else 14
                edit_model = dialog_model.createInstance(
                    "com.sun.star.awt.UnoControlEditModel"
                )
                edit_model.Name = spec.name
                edit_model.PositionX = 8
                edit_model.PositionY = y
                edit_model.Width = dialog_width - 16
                edit_model.Height = edit_height
                edit_model.Text = "" if spec.secret else spec.default
                if spec.secret:
                    edit_model.EchoChar = ord("*")
                    secret_field_names.append(spec.name)
                if spec.multiline:
                    edit_model.MultiLine = True
                    edit_model.VScroll = True
                dialog_model.insertByName(edit_model.Name, edit_model)
                created_models[spec.name] = edit_model
                y += edit_height + 6

            y += 4
            ok_model = dialog_model.createInstance("com.sun.star.awt.UnoControlButtonModel")
            ok_model.Name = "btn_ok"
            ok_model.PositionX = dialog_width - 110
            ok_model.PositionY = y
            ok_model.Width = 48
            ok_model.Height = 15
            ok_model.Label = "OK"
            ok_model.PushButtonType = 1
            dialog_model.insertByName(ok_model.Name, ok_model)

            cancel_model = dialog_model.createInstance("com.sun.star.awt.UnoControlButtonModel")
            cancel_model.Name = "btn_cancel"
            cancel_model.PositionX = dialog_width - 56
            cancel_model.PositionY = y
            cancel_model.Width = 48
            cancel_model.Height = 15
            cancel_model.Label = "Cancel"
            cancel_model.PushButtonType = 2
            dialog_model.insertByName(cancel_model.Name, cancel_model)

            dialog_model.Height = y + 24

            dialog.setModel(dialog_model)
            parent_win = (
                self._parent_window_getter()
                if self._parent_window_getter is not None
                else None
            )
            if parent_win is None and hasattr(toolkit, "getDesktopWindow"):
                parent_win = toolkit.getDesktopWindow()
            dialog.createPeer(toolkit, parent_win)

            accepted = dialog.execute() == 1
            if not accepted:
                return None

            values: dict[str, str] = {}
            for spec in fields:
                ctrl = dialog.getControl(spec.name) if hasattr(dialog, "getControl") else None
                if ctrl is not None and hasattr(ctrl, "getText"):
                    values[spec.name] = str(ctrl.getText() or "")
                else:
                    values[spec.name] = str(getattr(created_models[spec.name], "Text", "") or "")
            return values
        finally:
            # Always clear masked secret text buffers and dispose the UNO dialog peer.
            for secret_name in secret_field_names:
                try:
                    ctrl = dialog.getControl(secret_name) if hasattr(dialog, "getControl") else None
                    if ctrl is not None and hasattr(ctrl, "setText"):
                        ctrl.setText("")
                except Exception:
                    pass
                try:
                    if secret_name in created_models:
                        created_models[secret_name].Text = ""
                except Exception:
                    pass
            try:
                if hasattr(dialog, "dispose"):
                    dialog.dispose()
            except Exception:
                pass

    def prompt_configure(
        self,
        existing: PaymosExtensionConfig,
        *,
        has_api_secret: bool,
        has_webhook_secret: bool,
    ) -> Optional[dict[str, str]]:
        api_sec_hint = (
            "API Secret (sk_test_* / sk_live_*, Session RAM only — set; leave blank to keep)"
            if has_api_secret
            else "API Secret (sk_test_* / sk_live_*, Session RAM only — never saved to disk)"
        )
        wh_sec_hint = (
            "Webhook Secret (whsec_*, Session RAM only — set; leave blank to keep)"
            if has_webhook_secret
            else "Webhook Secret (whsec_*, Session RAM only — never saved to disk)"
        )
        return self._run_form_dialog(
            "Configure Paymos API",
            [
                _DialogFieldSpec("api_key", "Payment API Key (pk_test_* or pk_live_*)", existing.api_key),
                _DialogFieldSpec("project_id", "Default Project ID (prj_*)", existing.project_id),
                _DialogFieldSpec("default_currency", "Default Currency (e.g. USD, USDT, EUR)", existing.default_currency),
                _DialogFieldSpec("default_network", "Default Deposit Network (optional, e.g. TRC20)", existing.default_network),
                _DialogFieldSpec("base_url", "API Base URL", existing.base_url or PAYMOS_API_BASE_URL),
                _DialogFieldSpec("api_secret", api_sec_hint, secret=True),
                _DialogFieldSpec("webhook_secret", wh_sec_hint, secret=True),
            ],
            subtitle="Only non-secret profile settings are saved. Secrets stay in session RAM only.",
        )

    def prompt_session_secret(self, api_key: str) -> Optional[str]:
        hint_env = "live (sk_live_*)" if api_key.startswith("pk_live_") else "test (sk_test_*)"
        result = self._run_form_dialog(
            "Paymos Session API Secret",
            [
                _DialogFieldSpec(
                    "api_secret",
                    f"API Secret ({hint_env}, Session RAM only — never saved to disk)",
                    secret=True,
                ),
            ],
            subtitle="Held in LibreOffice session memory only and cleared on exit.",
        )
        if result is None:
            return None
        return result.get("api_secret", "")

    def prompt_writer_invoice(
        self,
        config: PaymosExtensionConfig,
        *,
        needs_api_secret: bool,
    ) -> Optional[dict[str, str]]:
        fields: list[_DialogFieldSpec] = [
            _DialogFieldSpec("project_id", "Project ID (prj_*)", config.project_id),
            _DialogFieldSpec("amount", "Amount (e.g. 47.00)", ""),
            _DialogFieldSpec("currency", "Currency (e.g. USD, USDT, EUR)", config.default_currency or "USD"),
            _DialogFieldSpec("network", "Deposit Network (optional for crypto, e.g. TRC20)", config.default_network),
            _DialogFieldSpec("external_order_id", "External Order ID", ""),
            _DialogFieldSpec("description", "Item Description (optional)", ""),
        ]
        if needs_api_secret:
            fields.append(
                _DialogFieldSpec(
                    "api_secret",
                    "API Secret (sk_test_* / sk_live_*, Session RAM only — never saved to disk)",
                    secret=True,
                )
            )
        return self._run_form_dialog(
            "Create Paymos Crypto Invoice",
            fields,
            subtitle="Inserts a formatted Paymos invoice summary at the current Writer cursor.",
        )

    def prompt_verify_webhook(
        self,
        *,
        has_session_webhook_secret: bool,
    ) -> Optional[dict[str, str]]:
        wh_label = (
            "Webhook Secret (whsec_*, Session RAM only — leave blank to use session secret)"
            if has_session_webhook_secret
            else "Webhook Secret (whsec_*, Session RAM only — never saved to disk)"
        )
        return self._run_form_dialog(
            "Verify Paymos Webhook Signature",
            [
                _DialogFieldSpec("signature_header", "X-Webhook-Signature Header (t=...,v1=...)"),
                _DialogFieldSpec("raw_body", "Raw Webhook JSON Body", multiline=True),
                _DialogFieldSpec("webhook_secret", wh_label, secret=True),
            ],
            subtitle="Offline HMAC-SHA256 verification with dual-v1 rotation and 300s replay check.",
        )


def _parse_command_and_params(raw_command: str) -> tuple[str, dict[str, str]]:
    """Parse UNO trigger args or dispatch URL path into (command_name, query_params)."""
    cleaned = (raw_command or "").strip()
    if cleaned.startswith("service:"):
        _, _, remainder = cleaned.partition("?")
        cleaned = remainder
    elif cleaned.startswith(f"{EXTENSION_ID}:"):
        cleaned = cleaned[len(EXTENSION_ID) + 1 :]
    if cleaned.startswith("?"):
        cleaned = cleaned[1:]

    if "?" in cleaned:
        cmd, _, qs = cleaned.partition("?")
        if not qs:
            return cmd.strip(), {}
        parsed_qs = {
            k: vals[-1] for k, vals in parse_qs(qs, keep_blank_values=True).items() if vals is not None
        }
        return cmd.strip(), parsed_qs

    if "&" in cleaned or "=" in cleaned:
        if "=" in cleaned.split("&", 1)[0]:
            cmd, qs = "", cleaned
        else:
            cmd, _, qs = cleaned.partition("&")
        parsed_qs = {
            k: vals[-1] for k, vals in parse_qs(qs, keep_blank_values=True).items() if vals is not None
        }
        return cmd.strip(), parsed_qs

    return cleaned.strip(), {}


def _props_to_dict(arguments: Optional[Sequence[Any]]) -> dict[str, Any]:
    """Convert UNO PropertyValue sequence (or dict) into a plain dict."""
    if arguments is None:
        return {}
    if isinstance(arguments, Mapping):
        return dict(arguments)
    result: dict[str, Any] = {}
    for item in arguments:
        name = getattr(item, "Name", None)
        if isinstance(name, str) and name:
            result[name] = getattr(item, "Value", None)
    return result


def _coerce_optional_str_param(value: Any, field_name: str) -> str:
    """Coerce an optional string param safely (None -> '', rejecting non-strings)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a string or None.")
    return value.strip()


def _parse_strict_int_param(value: Any, field_name: str, *, allow_negative: bool = False) -> int:
    """Parse an integer parameter strictly, rejecting booleans and invalid strings."""
    if isinstance(value, bool):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be an integer, not bool.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise PaymosConfigurationError(f"Parameter '{field_name}' must be an integer.")
        try:
            parsed = int(stripped)
        except ValueError as exc:
            raise PaymosConfigurationError(f"Parameter '{field_name}' must be an integer.") from exc
    else:
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be an integer.")
    if not allow_negative and parsed < 0:
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a non-negative integer.")
    return parsed


def _is_calc_document(doc: Any) -> bool:
    if doc is None:
        return False
    supports = getattr(doc, "supportsService", None)
    if callable(supports):
        try:
            return bool(supports("com.sun.star.sheet.SpreadsheetDocument"))
        except Exception:
            return False
    return hasattr(doc, "getSheets")


def _is_writer_document(doc: Any) -> bool:
    if doc is None:
        return False
    supports = getattr(doc, "supportsService", None)
    if callable(supports):
        try:
            return bool(supports("com.sun.star.text.TextDocument"))
        except Exception:
            return False
    return hasattr(doc, "getText")


def _extract_calc_selection(doc: Any) -> tuple[Any, list[list[Any]], int, int, int]:
    """Return (sheet, rows_2d, start_row, start_col, end_col) for the active Calc selection."""
    selection = doc.getCurrentSelection()
    if selection is None:
        raise PaymosError("No Calc cells selected.")

    if hasattr(selection, "getRangeAddress") and hasattr(selection, "getDataArray"):
        addr = selection.getRangeAddress()
        sheet = doc.getSheets().getByIndex(addr.Sheet)
        raw_rows = selection.getDataArray()
        rows = [list(r) for r in raw_rows]
        return sheet, rows, int(addr.StartRow), int(addr.StartColumn), int(addr.EndColumn)

    if hasattr(selection, "getCellAddress"):
        addr = selection.getCellAddress()
        sheet = doc.getSheets().getByIndex(addr.Sheet)
        val = selection.getString() if hasattr(selection, "getString") else ""
        return sheet, [[val]], int(addr.Row), int(addr.Column), int(addr.Column)

    raise PaymosError("Select one or more Calc cells or rows before running this Paymos command.")


def _make_message_box_type(is_error: bool) -> Any:
    enum_name = "ERRORBOX" if is_error else "INFOBOX"
    if uno is not None and hasattr(uno, "Enum"):
        try:
            return uno.Enum("com.sun.star.awt.MessageBoxType", enum_name)
        except Exception:
            pass
    return enum_name


class PaymosProtocolHandler(
    _UnoBase, XDispatchProvider, XDispatch, XInitialization, XJobExecutor, XServiceInfo
):
    """Official Paymos UNO ProtocolHandler for LibreOffice Calc & Writer."""

    def __init__(
        self,
        ctx: Any,
        *,
        config_store: Optional[ConfigStore] = None,
        session_secrets: Optional[SessionSecretStore] = None,
        client_factory: Optional[Callable[..., PaymosClient]] = None,
        env: Optional[Mapping[str, str]] = None,
        notifier: Optional[Callable[[str, str, bool], None]] = None,
        dialog_provider: Optional[Any] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.ctx = ctx
        self._frame: Any = None
        self._config_store = config_store if config_store is not None else ConfigStore()
        self._session_secrets = session_secrets if session_secrets is not None else _SESSION_SECRETS
        self._client_factory = client_factory if client_factory is not None else PaymosClient
        self._env = env
        self._notifier = notifier
        self._dialog_provider = dialog_provider
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._last_result: Optional[dict[str, Any]] = None

    # ------------------------------------------------------------------
    # XInitialization (UNO void)
    # ------------------------------------------------------------------

    def initialize(self, args: Sequence[Any]) -> None:
        if args:
            self._frame = args[0]
        return None

    # ------------------------------------------------------------------
    # XServiceInfo
    # ------------------------------------------------------------------

    def getImplementationName(self) -> str:
        return IMPLEMENTATION_NAME

    def supportsService(self, service_name: str) -> bool:
        return service_name in SERVICE_NAMES

    def getSupportedServiceNames(self) -> tuple[str, ...]:
        return SERVICE_NAMES

    # ------------------------------------------------------------------
    # XDispatchProvider & XDispatch (dispatch is UNO void -> returns None)
    # ------------------------------------------------------------------

    def queryDispatch(self, url: Any, target_frame_name: str, search_flags: int) -> Any:
        complete = getattr(url, "Complete", None) or getattr(url, "Path", None) or str(url or "")
        command, _ = _parse_command_and_params(complete)
        if command in SUPPORTED_COMMANDS:
            return self
        return None

    def queryDispatches(self, requests: Sequence[Any]) -> tuple[Any, ...]:
        return tuple(
            self.queryDispatch(
                getattr(req, "FeatureURL", None),
                getattr(req, "FrameName", ""),
                getattr(req, "SearchFlags", 0),
            )
            for req in requests
        )

    def dispatch(self, url: Any, arguments: Sequence[Any] = ()) -> None:
        complete = getattr(url, "Complete", None) or getattr(url, "Path", None) or str(url or "")
        command, url_params = _parse_command_and_params(complete)
        merged: dict[str, Any] = dict(url_params)
        merged.update(_props_to_dict(arguments))
        self.execute_command(command, merged)
        return None

    def addStatusListener(self, control: Any, url: Any) -> None:
        return None

    def removeStatusListener(self, control: Any, url: Any) -> None:
        return None

    # ------------------------------------------------------------------
    # XJobExecutor (trigger is UNO void -> returns None)
    # ------------------------------------------------------------------

    def trigger(self, args: str) -> None:
        command, params = _parse_command_and_params(args)
        self.execute_command(command, params)
        return None

    # ------------------------------------------------------------------
    # Internal LibreOffice helpers
    # ------------------------------------------------------------------

    def _get_current_document(self) -> Any:
        if self._frame is not None:
            try:
                controller = self._frame.getController()
                if controller is not None:
                    model = controller.getModel()
                    if model is not None:
                        return model
            except Exception:
                pass
        if self.ctx is None:
            return None
        smgr = self.ctx.getServiceManager()
        if smgr is None:
            return None
        desktop = smgr.createInstanceWithContext("com.sun.star.frame.Desktop", self.ctx)
        if desktop is None:
            return None
        return desktop.getCurrentComponent()

    def _get_parent_window(self) -> Any:
        if self._frame is not None:
            try:
                win = self._frame.getContainerWindow()
                if win is not None:
                    return win
            except Exception:
                pass
        doc = self._get_current_document()
        if doc is not None:
            try:
                controller = doc.getCurrentController()
                if controller is not None:
                    frame = controller.getFrame()
                    if frame is not None:
                        win = frame.getContainerWindow()
                        if win is not None:
                            return win
            except Exception:
                pass
        return None

    def _get_dialog_provider(self) -> Optional[Any]:
        if self._dialog_provider is not None:
            return self._dialog_provider
        if self.ctx is None:
            return None
        return UnoDialogProvider(self.ctx, parent_window_getter=self._get_parent_window)

    def _notify(self, title: str, message: str, *, is_error: bool = False) -> None:
        secrets = self._collect_known_secrets()
        safe_title = redact_secrets(title, secrets)
        safe_message = redact_secrets(message, secrets)
        if self._notifier is not None:
            self._notifier(safe_title, safe_message, is_error)
            return
        if self.ctx is None:
            return
        box = None
        try:
            smgr = self.ctx.getServiceManager()
            if smgr is None:
                return
            toolkit = smgr.createInstanceWithContext("com.sun.star.awt.Toolkit", self.ctx)
            if toolkit is None:
                return
            parent_win = self._get_parent_window()
            if parent_win is None and hasattr(toolkit, "getDesktopWindow"):
                parent_win = toolkit.getDesktopWindow()
            box_type = _make_message_box_type(is_error)
            box = toolkit.createMessageBox(
                parent_win,
                box_type,
                _MESSAGE_BOX_OK_BUTTON,
                safe_title,
                safe_message,
            )
            if box is not None:
                box.execute()
        except Exception:
            pass
        finally:
            if box is not None and hasattr(box, "dispose"):
                try:
                    box.dispose()
                except Exception:
                    pass

    def _collect_known_secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        api_sec = self._session_secrets.get_api_secret()
        if api_sec:
            secrets.append(api_sec)
        wh_sec = self._session_secrets.get_webhook_secret()
        if wh_sec:
            secrets.append(wh_sec)
        environ = os.environ if self._env is None else self._env
        for env_key in ("PAYMOS_API_SECRET", "PAYMOS_WEBHOOK_SECRET"):
            val = environ.get(env_key, "").strip()
            if val:
                secrets.append(val)
        return tuple(secrets)

    def _has_runtime_api_secret(self, params: Mapping[str, Any]) -> bool:
        override = params.get("api_secret")
        if isinstance(override, str) and override.strip():
            return True
        if self._session_secrets.get_api_secret():
            return True
        environ = os.environ if self._env is None else self._env
        return bool(environ.get("PAYMOS_API_SECRET", "").strip())

    def _ensure_session_api_secret(self, params: dict[str, Any]) -> bool:
        """Prompt via masked dialog if no api_secret is available; returns False if cancelled."""
        if self._has_runtime_api_secret(params):
            return True
        provider = self._get_dialog_provider()
        if provider is None:
            return True
        cfg = self._config_store.load()
        environ = os.environ if self._env is None else self._env
        api_key = (
            _coerce_optional_str_param(params.get("api_key"), "api_key")
            or environ.get("PAYMOS_API_KEY", "").strip()
            or cfg.api_key
        )
        entered = provider.prompt_session_secret(api_key)
        if entered is None:
            return False
        secret_clean = _coerce_optional_str_param(entered, "api_secret")
        key_env = (
            "live"
            if api_key.startswith("pk_live_")
            else ("test" if api_key.startswith("pk_test_") else None)
        )
        self._session_secrets.set_api_secret(secret_clean, expected_env=key_env)
        return True

    def _build_client(
        self,
        params: Mapping[str, Any],
    ) -> tuple[PaymosClient, PaymosExtensionConfig]:
        api_key, api_secret, cfg = resolve_runtime_credentials(
            config_store=self._config_store,
            session_secrets=self._session_secrets,
            env=self._env,
            override_api_key=_coerce_optional_str_param(params.get("api_key"), "api_key") or None,
            override_api_secret=(
                _coerce_optional_str_param(params.get("api_secret"), "api_secret") or None
            ),
        )
        override_base = _coerce_optional_str_param(params.get("base_url"), "base_url")
        client = self._client_factory(
            api_key=api_key,
            api_secret=api_secret,
            base_url=override_base or cfg.base_url,
        )
        return client, cfg

    # ------------------------------------------------------------------
    # Command dispatcher
    # ------------------------------------------------------------------

    def execute_command(
        self,
        command: str,
        params: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """Dispatch one of the 4 Paymos commands and return a sanitized result dict."""
        call_params = dict(params or {})
        extra_secrets: list[str] = list(self._collect_known_secrets())
        for secret_field in ("api_secret", "webhook_secret", "secret"):
            val = call_params.get(secret_field)
            if isinstance(val, str) and val.strip():
                extra_secrets.append(val.strip())

        try:
            if command == "createInvoice":
                result = self._handle_create_invoice(call_params)
            elif command == "checkStatus":
                result = self._handle_check_status(call_params)
            elif command == "verifyWebhook":
                result = self._handle_verify_webhook(call_params)
            elif command == "configure":
                result = self._handle_configure(call_params)
            else:
                raise PaymosError(f"Unsupported Paymos command: {command!r}.")
            self._last_result = result
            return result
        except Exception as exc:
            safe_err = redact_secrets(str(exc), extra_secrets)
            error_result = {
                "ok": False,
                "command": command,
                "error": safe_err,
            }
            self._last_result = error_result
            self._notify("Paymos Error", safe_err, is_error=True)
            return error_result

    def _handle_create_invoice(self, params: dict[str, Any]) -> dict[str, Any]:
        doc = self._get_current_document()

        if _is_calc_document(doc):
            if not self._ensure_session_api_secret(params):
                return {"ok": False, "command": "createInvoice", "cancelled": True}

            client, cfg = self._build_client(params)
            allow_loopback = client.is_sandbox
            secrets = self._collect_known_secrets()
            sheet, rows, start_row, _start_col, end_col = _extract_calc_selection(doc)
            parsed = parse_calc_invoice_rows(
                rows,
                default_currency=cfg.default_currency,
                default_network=cfg.default_network or None,
                default_project_id=(
                    _coerce_optional_str_param(params.get("project_id"), "project_id")
                    or cfg.project_id
                    or None
                ),
                start_row_index=start_row,
            )
            if not parsed:
                raise PaymosError("Selected Calc range contains no invoice rows.")

            raw_out_col = params.get("output_col", end_col + 1)
            out_start_col = _parse_strict_int_param(raw_out_col, "output_col", allow_negative=False)

            created: list[dict[str, Any]] = []
            for row_input in parsed:
                project_id = row_input.project_id or cfg.project_id
                if not project_id:
                    raise PaymosError(
                        "Paymos project_id is required. Configure default project_id or include a 'project_id' column."
                    )
                products = None
                if row_input.description:
                    products = [
                        {
                            "title": row_input.description[:120],
                            "quantity": 1,
                            "unit_amount": row_input.amount,
                        }
                    ]
                invoice = client.create_invoice(
                    project_id=project_id,
                    amount=row_input.amount,
                    currency=row_input.currency,
                    external_order_id=row_input.external_order_id,
                    network=row_input.network,
                    customer_fee_percent=row_input.customer_fee_percent,
                    products=products,
                )
                written = write_invoice_to_calc_row(
                    sheet,
                    row_input.row_index,
                    out_start_col,
                    invoice,
                    allow_loopback_http=allow_loopback,
                    secrets=secrets,
                )
                created.append(
                    {
                        "row": row_input.row_index,
                        "invoice_id": written[0],
                        "payment_url": written[1],
                        "status": written[2],
                    }
                )

            summary = f"Created {len(created)} Paymos invoice(s) in Calc."
            self._notify("Paymos Invoices Created", summary)
            return {"ok": True, "command": "createInvoice", "surface": "calc", "invoices": created}

        if _is_writer_document(doc):
            cfg_existing = self._config_store.load()
            amount = _coerce_optional_str_param(params.get("amount"), "amount")
            external_order_id = _coerce_optional_str_param(
                params.get("external_order_id"), "external_order_id"
            )
            project_id = (
                _coerce_optional_str_param(params.get("project_id"), "project_id")
                or cfg_existing.project_id
            )

            needs_prompt = (
                not amount
                or not external_order_id
                or not project_id
                or not self._has_runtime_api_secret(params)
            )
            if needs_prompt:
                provider = self._get_dialog_provider()
                if provider is not None:
                    entered = provider.prompt_writer_invoice(
                        cfg_existing,
                        needs_api_secret=not self._has_runtime_api_secret(params),
                    )
                    if entered is None:
                        return {"ok": False, "command": "createInvoice", "cancelled": True}
                    for key in (
                        "project_id",
                        "amount",
                        "currency",
                        "network",
                        "external_order_id",
                        "description",
                        "api_secret",
                    ):
                        if key in entered and entered[key] is not None:
                            val = str(entered[key]).strip()
                            if val or key not in params:
                                params[key] = val
                    if params.get("api_secret"):
                        environ = os.environ if self._env is None else self._env
                        active_key = (
                            _coerce_optional_str_param(params.get("api_key"), "api_key")
                            or environ.get("PAYMOS_API_KEY", "").strip()
                            or cfg_existing.api_key
                        )
                        key_env = (
                            "live"
                            if active_key.startswith("pk_live_")
                            else ("test" if active_key.startswith("pk_test_") else None)
                        )
                        self._session_secrets.set_api_secret(
                            str(params["api_secret"]).strip(),
                            expected_env=key_env,
                        )

            client, cfg = self._build_client(params)
            allow_loopback = client.is_sandbox
            project_id = (
                _coerce_optional_str_param(params.get("project_id"), "project_id")
                or cfg.project_id
            )
            amount = _coerce_optional_str_param(params.get("amount"), "amount")
            currency = (
                _coerce_optional_str_param(params.get("currency"), "currency")
                or cfg.default_currency
                or "USD"
            ).upper()
            external_order_id = _coerce_optional_str_param(
                params.get("external_order_id"), "external_order_id"
            )
            network = (
                _coerce_optional_str_param(params.get("network"), "network")
                or cfg.default_network
                or None
            )
            description = _coerce_optional_str_param(params.get("description"), "description")

            if not project_id or not amount or not external_order_id:
                raise PaymosError(
                    "Writer createInvoice requires 'project_id', 'amount', and 'external_order_id'."
                )
            products = None
            if description:
                products = [
                    {
                        "title": description[:120],
                        "quantity": 1,
                        "unit_amount": amount,
                    }
                ]
            invoice = client.create_invoice(
                project_id=project_id,
                amount=amount,
                currency=currency,
                external_order_id=external_order_id,
                network=network,
                products=products,
            )
            block = insert_invoice_into_writer(
                doc,
                invoice,
                secrets=self._collect_known_secrets(),
                allow_loopback_http=allow_loopback,
            )
            safe_url = validate_safe_payment_url(
                invoice.get("payment_url", ""),
                allow_loopback_http=allow_loopback,
            )
            self._notify(
                "Paymos Invoice Inserted",
                f"Inserted invoice {invoice.get('invoice_id', '')}.",
            )
            return {
                "ok": True,
                "command": "createInvoice",
                "surface": "writer",
                "invoice_id": str(invoice.get("invoice_id", "")),
                "payment_url": safe_url,
                "inserted_text": block,
            }

        raise PaymosError("Open a LibreOffice Calc spreadsheet or Writer document first.")

    def _handle_check_status(self, params: dict[str, Any]) -> dict[str, Any]:
        doc = self._get_current_document()
        if not _is_calc_document(doc) and not _is_writer_document(doc):
            raise PaymosError("Open a LibreOffice Calc spreadsheet or Writer document first.")

        if not self._ensure_session_api_secret(params):
            return {"ok": False, "command": "checkStatus", "cancelled": True}

        client, _cfg = self._build_client(params)
        allow_loopback = client.is_sandbox
        secrets = self._collect_known_secrets()

        if _is_calc_document(doc):
            sheet, rows, start_row, start_col, _end_col = _extract_calc_selection(doc)
            invoice_cells = extract_invoice_ids_from_rows(
                rows,
                start_row_index=start_row,
                start_col_index=start_col,
            )
            if not invoice_cells:
                raise PaymosError("No Paymos invoice IDs (inv_*) found in the selected Calc range.")
            status_offset = _parse_strict_int_param(
                params.get("status_col_offset", 2),
                "status_col_offset",
                allow_negative=True,
            )
            for _row_idx, id_col, _inv_id in invoice_cells:
                if id_col < 0 or id_col + status_offset < 0:
                    raise PaymosConfigurationError(
                        "status_col_offset produces a negative column index."
                    )
            refreshed = refresh_calc_invoice_statuses(
                sheet,
                client,
                invoice_cells,
                status_col_offset=status_offset,
                allow_loopback_http=allow_loopback,
                secrets=secrets,
            )
            self._notify("Paymos Status Refreshed", f"Refreshed {len(refreshed)} invoice(s).")
            return {"ok": True, "command": "checkStatus", "surface": "calc", "refreshed": refreshed}

        # Writer document
        invoice_id = _coerce_optional_str_param(params.get("invoice_id"), "invoice_id")
        if not invoice_id:
            try:
                view_cursor = doc.getCurrentController().getViewCursor()
                selected = str(view_cursor.getString() or "")
                match = _INVOICE_ID_SEARCH_RE.search(selected)
                if match:
                    invoice_id = match.group(0)
            except Exception:
                invoice_id = ""
        if not invoice_id:
            raise PaymosError("Select a Paymos invoice ID (inv_*) in Writer or pass invoice_id.")
        invoice = client.get_invoice(invoice_id)
        status = str(invoice.get("status", ""))
        self._notify("Paymos Invoice Status", f"{invoice_id}: {status}")
        return {
            "ok": True,
            "command": "checkStatus",
            "surface": "writer",
            "invoice_id": invoice_id,
            "status": status,
            "is_final": bool(invoice.get("is_final", False)),
        }

    def _handle_verify_webhook(self, params: dict[str, Any]) -> dict[str, Any]:
        environ = os.environ if self._env is None else self._env
        has_raw_body = params.get("raw_body") is not None and str(params.get("raw_body")) != ""
        has_sig = (
            params.get("signature_header") is not None
            and str(params.get("signature_header")).strip() != ""
        )

        if not has_raw_body and not has_sig:
            provider = self._get_dialog_provider()
            if provider is not None:
                entered = provider.prompt_verify_webhook(
                    has_session_webhook_secret=bool(
                        self._session_secrets.get_webhook_secret()
                        or environ.get("PAYMOS_WEBHOOK_SECRET", "").strip()
                    )
                )
                if entered is None:
                    return {"ok": False, "command": "verifyWebhook", "cancelled": True}
                params["signature_header"] = entered.get("signature_header", "")
                params["raw_body"] = entered.get("raw_body", "")
                if entered.get("webhook_secret", "").strip():
                    params["webhook_secret"] = entered["webhook_secret"].strip()

        raw_body = params.get("raw_body")
        signature_header = params.get("signature_header")
        secret = (
            _coerce_optional_str_param(params.get("webhook_secret"), "webhook_secret")
            or _coerce_optional_str_param(params.get("secret"), "secret")
            or self._session_secrets.get_webhook_secret()
            or environ.get("PAYMOS_WEBHOOK_SECRET", "").strip()
        )

        tolerance = _parse_strict_int_param(
            params.get("tolerance_seconds", 300),
            "tolerance_seconds",
            allow_negative=False,
        )
        raw_now = params.get("now_seconds")
        if raw_now is None:
            effective_now = int(self._clock())
        else:
            effective_now = _parse_strict_int_param(raw_now, "now_seconds", allow_negative=False)

        verification = verify_webhook_signature_detailed(
            raw_body=raw_body if raw_body is not None else "",
            signature_header=signature_header,
            secret=secret,
            tolerance_seconds=tolerance,
            now_seconds=effective_now,
        )
        if not verification.valid:
            msg = f"Webhook verification failed ({verification.reason}): {verification.message}"
            self._notify("Paymos Webhook Invalid", msg, is_error=True)
            return {
                "ok": False,
                "command": "verifyWebhook",
                "valid": False,
                "reason": verification.reason,
                "message": verification.message,
            }

        event = parse_webhook_event(
            raw_body=raw_body if raw_body is not None else "",
            signature_header=signature_header,
            secret=secret,
            tolerance_seconds=tolerance,
            now_seconds=effective_now,
        )
        event_type = str(event["event_type"])
        known_type = is_webhook_event_type(event_type)
        summary = f"Verified {event_type} ({event['event_id']}), skew={verification.skew_seconds}s."
        self._notify("Paymos Webhook Verified", summary)
        return {
            "ok": True,
            "command": "verifyWebhook",
            "valid": True,
            "event_id": event["event_id"],
            "event_type": event_type,
            "known_event_type": known_type,
            "timestamp": verification.timestamp,
            "skew_seconds": verification.skew_seconds,
            "matched_index": verification.matched_index,
        }

    def _handle_configure(self, params: dict[str, Any]) -> dict[str, Any]:
        existing = self._config_store.load()

        if not params:
            provider = self._get_dialog_provider()
            if provider is not None:
                entered = provider.prompt_configure(
                    existing,
                    has_api_secret=self._session_secrets.get_api_secret() is not None,
                    has_webhook_secret=self._session_secrets.get_webhook_secret() is not None,
                )
                if entered is None:
                    return {"ok": False, "command": "configure", "cancelled": True}
                params = dict(entered)

        new_api_key = (
            _coerce_optional_str_param(params["api_key"], "api_key")
            if "api_key" in params
            else existing.api_key
        )
        new_project_id = (
            _coerce_optional_str_param(params["project_id"], "project_id")
            if "project_id" in params
            else existing.project_id
        )
        if "base_url" in params:
            raw_base = _coerce_optional_str_param(params["base_url"], "base_url")
            new_base_url = raw_base or PAYMOS_API_BASE_URL
        else:
            new_base_url = existing.base_url or PAYMOS_API_BASE_URL

        if "default_currency" in params:
            raw_curr = _coerce_optional_str_param(params["default_currency"], "default_currency")
            new_currency = (raw_curr or "USD").upper()
        else:
            new_currency = existing.default_currency

        new_network = (
            _coerce_optional_str_param(params["default_network"], "default_network").upper()
            if "default_network" in params
            else existing.default_network
        )

        updated = PaymosExtensionConfig(
            api_key=new_api_key,
            project_id=new_project_id,
            base_url=new_base_url,
            default_currency=new_currency,
            default_network=new_network,
        )

        # Validate non-secret config AND all session secrets BEFORE touching disk!
        validated_cfg = self._config_store.validate_config(updated)

        validated_api_secret: Optional[str] = None
        if "api_secret" in params and params["api_secret"] is not None:
            raw_secret = _coerce_optional_str_param(params["api_secret"], "api_secret")
            if raw_secret:
                key_env = (
                    "live"
                    if validated_cfg.api_key.startswith("pk_live_")
                    else ("test" if validated_cfg.api_key.startswith("pk_test_") else None)
                )
                if key_env is not None:
                    validated_api_secret = validate_payment_api_secret(raw_secret, key_env)
                elif raw_secret.startswith("sk_live_"):
                    validated_api_secret = validate_payment_api_secret(raw_secret, "live")
                elif raw_secret.startswith("sk_test_"):
                    validated_api_secret = validate_payment_api_secret(raw_secret, "test")
                else:
                    raise PaymosConfigurationError(
                        "api_secret must start with 'sk_test_' or 'sk_live_'."
                    )

        validated_webhook_secret: Optional[str] = None
        if "webhook_secret" in params and params["webhook_secret"] is not None:
            raw_wh = _coerce_optional_str_param(params["webhook_secret"], "webhook_secret")
            if raw_wh:
                validated_webhook_secret = validate_webhook_secret(raw_wh)

        # Atomic persistence of non-secret fields only, AFTER all validations succeed.
        saved_path: Path = self._config_store.save(validated_cfg)

        session_secret_set = False
        if validated_api_secret is not None:
            key_env = (
                "live"
                if validated_cfg.api_key.startswith("pk_live_")
                else ("test" if validated_cfg.api_key.startswith("pk_test_") else None)
            )
            self._session_secrets.set_api_secret(validated_api_secret, expected_env=key_env)
            session_secret_set = True

        session_webhook_secret_set = False
        if validated_webhook_secret is not None:
            self._session_secrets.set_webhook_secret(validated_webhook_secret)
            session_webhook_secret_set = True

        self._notify(
            "Paymos Configuration Saved",
            f"Saved non-secret settings for Paymos LibreOffice {EXTENSION_VERSION}. "
            "API and webhook secrets stay in session RAM only and are never written to disk.",
        )
        return {
            "ok": True,
            "command": "configure",
            "config_path": str(saved_path),
            "api_key": validated_cfg.api_key,
            "project_id": validated_cfg.project_id,
            "base_url": validated_cfg.base_url,
            "default_currency": validated_cfg.default_currency,
            "default_network": validated_cfg.default_network,
            "session_secret_set": session_secret_set,
            "session_webhook_secret_set": session_webhook_secret_set,
        }


if HAS_UNO and unohelper is not None:  # pragma: no cover - registered inside LibreOffice
    g_ImplementationHelper = unohelper.ImplementationHelper()
    g_ImplementationHelper.addImplementation(
        PaymosProtocolHandler,
        IMPLEMENTATION_NAME,
        SERVICE_NAMES,
    )
