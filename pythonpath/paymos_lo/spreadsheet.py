"""Formula-injection-safe LibreOffice Calc & Writer helpers for Paymos invoices.

Security invariants:
- Every untrusted string written to LibreOffice Calc is scrubbed via
  :func:`redact_secrets` and passed through :func:`sanitize_calc_cell_value` which strips
  C0/DEL/C1 controls (preserving ``\\t``, ``\\r``, ``\\n`` as triggers) and Unicode ``Cf``
  invisible format characters, checks both raw Unicode ``lstrip()`` and NFKC-normalized
  leading formula/DDE operators (``=``, ``+``, ``-``, ``@``, fullwidth ``＝``/``＋``/``－``/``＠``),
  caps output at 32,767 characters, and writes strictly via ``setString`` (never ``setFormula``).
- Hosted checkout ``payment_url`` values are strictly validated (printable ASCII without
  quotes/backslashes/brackets/userinfo, valid port, public HTTPS origin via
  :func:`is_valid_base_url` — blocking spoofing, private/metadata/loopback IPs,
  ``javascript:``, ``vnd.sun.star.script:``, and bidi overrides).
- Writer invoice blocks are rendered as clean plain text with control characters stripped
  and any accidental secrets scrubbed via :func:`redact_secrets`.
"""

from __future__ import annotations

import datetime
import decimal
import math
import re
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from .client import is_valid_base_url
from .constants import (
    PAYMOS_DEPOSIT_NETWORKS,
    is_crypto_asset,
    is_deposit_network,
    is_supported_currency,
)
from .errors import PaymosConfigurationError, redact_secrets

# Formula / DDE trigger characters in Calc, Excel, and CSV exports.
_FORMULA_START_CHARS = frozenset("=+-@\t\r\n")
_FORMULA_AFTER_WS_CHARS = frozenset("=+-@")
_WRITER_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9_-]{1,96}$", re.ASCII)
_UNSAFE_PAYMENT_URL_CHAR_RE = re.compile(r'[^\x21-\x7e]|["\'<>\\`{}]')

MAX_CALC_CELL_LENGTH = 32_767
MAX_DECIMAL_STRING_LENGTH = 64

CALC_OUTPUT_HEADERS: tuple[str, ...] = (
    "invoice_id",
    "payment_url",
    "status",
    "amount",
    "currency",
    "network",
    "expires_at",
)


@dataclass(frozen=True)
class InvoiceRowInput:
    """Normalized invoice creation request parsed from a Calc spreadsheet row."""

    row_index: int
    amount: str
    currency: str
    external_order_id: str
    network: Optional[str] = None
    description: Optional[str] = None
    project_id: Optional[str] = None
    customer_fee_percent: Optional[int] = None


def _strip_calc_invisible_and_controls(text: str) -> str:
    """Strip C0/DEL/C1 controls (except \\t, \\r, \\n) and Unicode Cf invisible format chars."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code in (0x09, 0x0A, 0x0D):
            out.append(ch)
            continue
        if (0x00 <= code <= 0x1F) or code == 0x7F or (0x80 <= code <= 0x9F):
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out)


def sanitize_calc_cell_value(value: Any, *, secrets: Sequence[str] = ()) -> str:
    """Scrub secrets and neutralize spreadsheet formula injection before writing to a cell.

    - Runs :func:`redact_secrets` before formula neutralization.
    - Strips C0/DEL/C1 controls (except ``\\t``, ``\\r``, ``\\n``) and Unicode ``Cf`` format chars.
    - Prefixes values starting with ``=``, ``+``, ``-``, ``@``, ``\\t``, ``\\r``, ``\\n``,
      any Unicode whitespace followed by ``=``, ``+``, ``-``, ``@``, or NFKC-normalized
      equivalents (e.g. fullwidth ``＝``, ``＋``, ``－``, ``＠``) with a single apostrophe ``'``.
    - Caps final output at :data:`MAX_CALC_CELL_LENGTH` (32,767 characters).
    """
    if value is None:
        return ""
    redacted = redact_secrets(str(value), secrets)
    text = _strip_calc_invisible_and_controls(redacted)
    if not text:
        return ""

    needs_prefix = False
    if text[0] in _FORMULA_START_CHARS:
        needs_prefix = True
    else:
        stripped = text.lstrip()
        if stripped and stripped[0] in _FORMULA_AFTER_WS_CHARS:
            needs_prefix = True
        else:
            nfkc_stripped = unicodedata.normalize("NFKC", stripped).lstrip()
            if nfkc_stripped and nfkc_stripped[0] in _FORMULA_AFTER_WS_CHARS:
                needs_prefix = True

    result = ("'" + text) if needs_prefix else text
    if len(result) > MAX_CALC_CELL_LENGTH:
        result = result[:MAX_CALC_CELL_LENGTH]
    return result


def validate_safe_payment_url(url: Any, *, allow_loopback_http: bool = False) -> str:
    """Strictly validate a hosted checkout payment_url against spoofing, SSRF, and injection."""
    if not isinstance(url, str):
        return ""
    cleaned = url.strip()
    if not cleaned:
        return ""
    if _UNSAFE_PAYMENT_URL_CHAR_RE.search(cleaned):
        return ""

    try:
        parsed = urlsplit(cleaned)
        parsed_port = parsed.port
    except ValueError:
        return ""

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return ""

    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        return ""

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return ""

    # In production mode (allow_loopback_http=False), checkout URLs must NEVER target loopback
    # even over https://.
    if not allow_loopback_http and host in ("localhost", "127.0.0.1", "::1"):
        return ""

    host_repr = f"[{host}]" if ":" in host else host
    origin = f"{scheme}://{host_repr}:{parsed_port}" if parsed_port is not None else f"{scheme}://{host_repr}"
    if not is_valid_base_url(origin, allow_loopback_http=allow_loopback_http):
        return ""

    return cleaned


def format_unix_timestamp_utc(value: Any) -> str:
    """Format a Unix timestamp (seconds) as ISO-8601 UTC string, or empty string if absent."""
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return ""
        try:
            dt = datetime.datetime.fromtimestamp(int(value), tz=datetime.timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            return ""
    if isinstance(value, str) and value.strip().isdigit():
        return format_unix_timestamp_utc(int(value.strip()))
    return ""


def normalize_decimal_amount(value: Any) -> str:
    """Convert a Calc numeric or string cell value to a clean positive decimal string.

    Bounds raw string length (<= 64) and decimal exponent (-18..19) BEFORE formatting
    so scientific-notation memory bombs (e.g. ``'1e50000000'``) fail fast in microseconds.
    """
    if isinstance(value, bool) or value is None:
        raise PaymosConfigurationError("Invoice amount must be a positive number or decimal string.")
    if isinstance(value, int):
        dec = decimal.Decimal(value)
    elif isinstance(value, decimal.Decimal):
        dec = value
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise PaymosConfigurationError(f"Invoice amount must be finite: {value!r}.")
        dec = decimal.Decimal(str(value))
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            raise PaymosConfigurationError("Invoice amount cannot be empty.")
        if len(cleaned) > MAX_DECIMAL_STRING_LENGTH:
            raise PaymosConfigurationError(
                f"Invoice amount string exceeds maximum length ({MAX_DECIMAL_STRING_LENGTH})."
            )
        try:
            dec = decimal.Decimal(cleaned)
        except decimal.InvalidOperation as exc:
            raise PaymosConfigurationError(f"Invalid invoice amount: {value!r}.") from exc
    else:
        raise PaymosConfigurationError(f"Unsupported amount type: {type(value).__name__}.")

    if not dec.is_finite() or dec <= 0:
        raise PaymosConfigurationError(f"Invoice amount must be positive: {value!r}.")

    adjusted = dec.adjusted()
    if adjusted < -18 or adjusted > 19:
        raise PaymosConfigurationError(
            "Invoice amount magnitude is outside the supported Paymos decimal range."
        )

    normalized_dec = dec.normalize()
    exponent = normalized_dec.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -18:
        raise PaymosConfigurationError(
            "Invoice amount cannot have more than 18 fractional decimal digits."
        )

    normalized = format(normalized_dec, "f")
    if "." not in normalized:
        return f"{normalized}.00"
    int_part, frac_part = normalized.split(".", 1)
    if len(frac_part) == 1:
        return f"{int_part}.{frac_part}0"
    return f"{int_part}.{frac_part}"


def _clean_optional_cell(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise PaymosConfigurationError("Unexpected boolean cell value in Calc row.")
    text = str(value).strip()
    return text if text else None


def _clean_order_id_cell(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise PaymosConfigurationError("external_order_id cannot be a boolean value.")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PaymosConfigurationError("external_order_id cannot be NaN or Infinity.")
        if value.is_integer():
            return str(int(value))
        return str(value).strip()
    text = str(value).strip()
    return text if text else None


def _parse_fee_percent_cell(raw_fee_pct: Any, row_number: int) -> Optional[int]:
    if raw_fee_pct is None:
        return None
    if isinstance(raw_fee_pct, bool):
        raise PaymosConfigurationError(
            f"Row {row_number}: customer_fee_percent cannot be a boolean value."
        )
    if isinstance(raw_fee_pct, int):
        fee_pct = raw_fee_pct
    elif isinstance(raw_fee_pct, float):
        if not math.isfinite(raw_fee_pct) or not raw_fee_pct.is_integer():
            raise PaymosConfigurationError(
                f"Row {row_number}: customer_fee_percent must be an integer between 0 and 100."
            )
        fee_pct = int(raw_fee_pct)
    elif isinstance(raw_fee_pct, str):
        stripped = raw_fee_pct.strip()
        if not stripped:
            return None
        try:
            fee_pct = int(stripped)
        except ValueError as exc:
            raise PaymosConfigurationError(
                f"Row {row_number}: customer_fee_percent must be an integer between 0 and 100."
            ) from exc
    else:
        raise PaymosConfigurationError(
            f"Row {row_number}: customer_fee_percent must be an integer between 0 and 100."
        )

    if fee_pct < 0 or fee_pct > 100:
        raise PaymosConfigurationError(
            f"Row {row_number}: customer_fee_percent must be between 0 and 100."
        )
    return fee_pct


def _is_header_row(row: Sequence[Any]) -> bool:
    tokens = {str(cell).strip().lower() for cell in row if cell is not None}
    return "amount" in tokens and "currency" in tokens


def parse_calc_invoice_rows(
    rows: Sequence[Sequence[Any]],
    *,
    default_currency: str = "USD",
    default_network: Optional[str] = None,
    default_project_id: Optional[str] = None,
    start_row_index: int = 0,
) -> list[InvoiceRowInput]:
    """Parse selected LibreOffice Calc rows into validated InvoiceRowInput items.

    Accepts either:
    - Headered rows containing ``amount`` and ``currency`` columns (plus optional
      ``network``, ``external_order_id``, ``description``, ``project_id``, ``customer_fee_percent``).
    - Positional rows ``[amount, currency, network?, external_order_id?, description?]``.
    """
    if not rows:
        return []

    first_row = rows[0]
    header_map: Optional[dict[str, int]] = None
    data_rows: list[tuple[int, Sequence[Any]]] = []

    if _is_header_row(first_row):
        header_map = {
            str(cell).strip().lower(): idx
            for idx, cell in enumerate(first_row)
            if cell is not None and str(cell).strip()
        }
        for offset, row in enumerate(rows[1:], start=1):
            data_rows.append((start_row_index + offset, row))
    else:
        for offset, row in enumerate(rows):
            data_rows.append((start_row_index + offset, row))

    parsed_rows: list[InvoiceRowInput] = []
    for row_idx, row in data_rows:
        if not any(cell is not None and str(cell).strip() != "" for cell in row):
            continue

        def _get_col(name: str, pos: int) -> Any:
            if header_map is not None:
                col_idx = header_map.get(name)
                if col_idx is not None and col_idx < len(row):
                    return row[col_idx]
                return None
            return row[pos] if pos < len(row) else None

        raw_amount = _get_col("amount", 0)
        raw_currency = _get_col("currency", 1)
        raw_network = _get_col("network", 2)
        raw_order_id = _get_col("external_order_id", 3)
        raw_description = _get_col("description", 4)
        raw_project_id = _get_col("project_id", 5) if header_map is not None else None
        raw_fee_pct = _get_col("customer_fee_percent", 6) if header_map is not None else None

        amount_str = normalize_decimal_amount(raw_amount)
        currency_str = (_clean_optional_cell(raw_currency) or default_currency).upper()
        if not is_supported_currency(currency_str):
            raise PaymosConfigurationError(
                f"Row {row_idx + 1}: unsupported Paymos currency {currency_str!r}."
            )

        network_str = _clean_optional_cell(raw_network) or (
            default_network.strip().upper() if default_network and default_network.strip() else None
        )
        if network_str is not None:
            network_str = network_str.upper()
            if not is_deposit_network(network_str):
                hint = " Use 'TRC20' for Tron." if network_str == "TRON" else ""
                raise PaymosConfigurationError(
                    f"Row {row_idx + 1}: unsupported Paymos deposit network {network_str!r}.{hint} "
                    f"Allowed: {', '.join(PAYMOS_DEPOSIT_NETWORKS)}."
                )

        order_id = _clean_order_id_cell(raw_order_id)
        if not order_id:
            order_id = f"lo-row-{row_idx + 1}-{uuid.uuid4().hex[:8]}"

        description = _clean_optional_cell(raw_description)
        project_id = _clean_optional_cell(raw_project_id) or (
            default_project_id.strip() if default_project_id and default_project_id.strip() else None
        )
        fee_pct = _parse_fee_percent_cell(raw_fee_pct, row_idx + 1)

        parsed_rows.append(
            InvoiceRowInput(
                row_index=row_idx,
                amount=amount_str,
                currency=currency_str,
                external_order_id=order_id,
                network=network_str if is_crypto_asset(currency_str) else None,
                description=description,
                project_id=project_id,
                customer_fee_percent=fee_pct,
            )
        )

    return parsed_rows


def format_invoice_for_calc_row(
    invoice: Mapping[str, Any],
    *,
    allow_loopback_http: bool = False,
    secrets: Sequence[str] = (),
) -> tuple[str, str, str, str, str, str, str]:
    """Extract, scrub secrets, and formula-sanitize a Paymos invoice response into a 7-column tuple.

    Columns: ``(invoice_id, payment_url, status, amount, currency, network, expires_at)``.
    """
    order = invoice.get("order") if isinstance(invoice.get("order"), Mapping) else {}
    payment = invoice.get("payment") if isinstance(invoice.get("payment"), Mapping) else {}

    invoice_id = sanitize_calc_cell_value(invoice.get("invoice_id", ""), secrets=secrets)
    safe_url = validate_safe_payment_url(
        invoice.get("payment_url", ""),
        allow_loopback_http=allow_loopback_http,
    )
    payment_url = sanitize_calc_cell_value(safe_url, secrets=secrets)
    status = sanitize_calc_cell_value(invoice.get("status", ""), secrets=secrets)
    amount = sanitize_calc_cell_value(order.get("amount", invoice.get("amount", "")), secrets=secrets)
    currency = sanitize_calc_cell_value(
        order.get("currency", invoice.get("currency", "")), secrets=secrets
    )
    network = sanitize_calc_cell_value(
        payment.get("network") or order.get("network") or invoice.get("network") or "",
        secrets=secrets,
    )
    expires_at = sanitize_calc_cell_value(
        format_unix_timestamp_utc(invoice.get("expires_at")), secrets=secrets
    )
    return (invoice_id, payment_url, status, amount, currency, network, expires_at)


def write_invoice_to_calc_row(
    sheet: Any,
    row_index: int,
    start_col: int,
    invoice: Mapping[str, Any],
    *,
    allow_loopback_http: bool = False,
    secrets: Sequence[str] = (),
) -> tuple[str, str, str, str, str, str, str]:
    """Write sanitized Paymos invoice fields into Calc cells strictly via setString()."""
    if isinstance(row_index, bool) or not isinstance(row_index, int) or row_index < 0:
        raise PaymosConfigurationError("row_index must be a non-negative integer.")
    if isinstance(start_col, bool) or not isinstance(start_col, int) or start_col < 0:
        raise PaymosConfigurationError("start_col must be a non-negative integer.")

    values = format_invoice_for_calc_row(
        invoice,
        allow_loopback_http=allow_loopback_http,
        secrets=secrets,
    )
    for offset, cell_text in enumerate(values):
        cell = sheet.getCellByPosition(start_col + offset, row_index)
        cell.setString(cell_text)
    return values


def extract_invoice_ids_from_rows(
    rows: Sequence[Sequence[Any]],
    *,
    start_row_index: int = 0,
    start_col_index: int = 0,
) -> list[tuple[int, int, str]]:
    """Find valid Paymos invoice IDs (inv_*) in selected Calc cells -> [(row, col, inv_id)]."""
    found: list[tuple[int, int, str]] = []
    seen_rows: set[int] = set()
    for r_off, row in enumerate(rows):
        row_idx = start_row_index + r_off
        if row_idx in seen_rows:
            continue
        for c_off, raw_val in enumerate(row):
            if raw_val is None:
                continue
            candidate = str(raw_val).strip().lstrip("'")
            if _INVOICE_ID_RE.fullmatch(candidate):
                found.append((row_idx, start_col_index + c_off, candidate))
                seen_rows.add(row_idx)
                break
    return found


def _is_empty_or_url_cell(cell: Any) -> bool:
    getter = getattr(cell, "getString", None)
    if not callable(getter):
        return False
    existing = str(getter() or "").strip().lstrip("'")
    if not existing:
        return True
    lowered = existing.lower()
    return lowered.startswith("https://") or lowered.startswith("http://")


def refresh_calc_invoice_statuses(
    sheet: Any,
    client: Any,
    invoice_cells: Sequence[tuple[int, int, str]],
    *,
    status_col_offset: int = 2,
    allow_loopback_http: bool = False,
    secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Fetch fresh invoice statuses from Paymos and write sanitized status cells to Calc."""
    if isinstance(status_col_offset, bool) or not isinstance(status_col_offset, int):
        raise PaymosConfigurationError("status_col_offset must be an integer.")

    refreshed: list[dict[str, Any]] = []
    for row_idx, id_col, invoice_id in invoice_cells:
        if isinstance(row_idx, bool) or not isinstance(row_idx, int) or row_idx < 0:
            raise PaymosConfigurationError("row index must be a non-negative integer.")
        if isinstance(id_col, bool) or not isinstance(id_col, int) or id_col < 0:
            raise PaymosConfigurationError("invoice_id column index must be a non-negative integer.")
        status_col = id_col + status_col_offset
        if status_col < 0:
            raise PaymosConfigurationError("Target status column index cannot be negative.")

        invoice = client.get_invoice(invoice_id)
        safe_status = sanitize_calc_cell_value(invoice.get("status", ""), secrets=secrets)
        sheet.getCellByPosition(status_col, row_idx).setString(safe_status)

        # Only populate payment_url in id_col + 1 when it will not collide with the status
        # column and will not overwrite unrelated user data.
        if status_col_offset != 1:
            safe_url = validate_safe_payment_url(
                invoice.get("payment_url", ""),
                allow_loopback_http=allow_loopback_http,
            )
            if safe_url:
                url_cell = sheet.getCellByPosition(id_col + 1, row_idx)
                if _is_empty_or_url_cell(url_cell):
                    url_cell.setString(sanitize_calc_cell_value(safe_url, secrets=secrets))

        refreshed.append(
            {
                "row": row_idx,
                "invoice_id": invoice_id,
                "status": safe_status,
                "is_final": bool(invoice.get("is_final", False)),
            }
        )
    return refreshed


def _sanitize_writer_line(value: Any, secrets: Sequence[str] = ()) -> str:
    if value is None:
        return ""
    cleaned = _WRITER_CTRL_RE.sub(" ", str(value))
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    return redact_secrets(cleaned, secrets)


def format_writer_invoice_block(
    invoice: Mapping[str, Any],
    *,
    secrets: Sequence[str] = (),
    allow_loopback_http: bool = False,
) -> str:
    """Format a safe, readable plain-text Paymos invoice summary block for LibreOffice Writer."""
    order = invoice.get("order") if isinstance(invoice.get("order"), Mapping) else {}
    payment = invoice.get("payment") if isinstance(invoice.get("payment"), Mapping) else {}

    invoice_id = _sanitize_writer_line(invoice.get("invoice_id", ""), secrets)
    order_id = _sanitize_writer_line(
        order.get("external_id") or invoice.get("external_order_id") or "", secrets
    )
    amount = _sanitize_writer_line(order.get("amount", invoice.get("amount", "")), secrets)
    currency = _sanitize_writer_line(order.get("currency", invoice.get("currency", "")), secrets)
    network = _sanitize_writer_line(
        payment.get("network") or order.get("network") or invoice.get("network") or "",
        secrets,
    )
    status = _sanitize_writer_line(invoice.get("status", ""), secrets)
    safe_url = validate_safe_payment_url(
        invoice.get("payment_url", ""),
        allow_loopback_http=allow_loopback_http,
    )
    payment_url = _sanitize_writer_line(safe_url, secrets)
    expires_at = _sanitize_writer_line(format_unix_timestamp_utc(invoice.get("expires_at")), secrets)
    is_test = bool(invoice.get("is_test", False))

    header = "Paymos Crypto Invoice [SANDBOX]" if is_test else "Paymos Crypto Invoice"
    lines = [
        f"=== {header} ===",
        f"Invoice ID:   {invoice_id}",
    ]
    if order_id:
        lines.append(f"Order Ref:    {order_id}")
    if amount or currency:
        lines.append(f"Amount:       {amount} {currency}".rstrip())
    if network:
        lines.append(f"Network:      {network}")
    if status:
        lines.append(f"Status:       {status}")
    if payment_url:
        lines.append(f"Payment URL:  {payment_url}")
    if expires_at:
        lines.append(f"Expires (UTC): {expires_at}")
    lines.append("==============================")
    return "\n".join(lines) + "\n"


def insert_invoice_into_writer(
    document: Any,
    invoice: Mapping[str, Any],
    *,
    secrets: Sequence[str] = (),
    allow_loopback_http: bool = False,
) -> str:
    """Insert a formatted plain-text Paymos invoice summary at the current Writer view cursor."""
    block = format_writer_invoice_block(
        invoice,
        secrets=secrets,
        allow_loopback_http=allow_loopback_http,
    )
    controller = document.getCurrentController()
    view_cursor = controller.getViewCursor()
    text = document.getText()
    text.insertString(view_cursor, block, False)
    return block
