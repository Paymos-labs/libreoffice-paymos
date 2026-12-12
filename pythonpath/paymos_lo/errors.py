"""Error hierarchy, RFC 9457 Problem Details parser, Retry-After parser, and hardened
character-level source-span secret redaction for paymos-libreoffice.

Key security invariants:
- ``redact_secrets`` / ``redactSecrets`` operates in strictly linear O(N) time even on
  adversarial inputs such as 50,000 consecutive backslashes (zero ReDoS / backtracking).
- Detects explicit secrets and recognizable Paymos credential patterns (``pk_*``, ``rk_*``,
  ``sk_*``, ``whsec_*``, ``HMAC-SHA256 ...``) across raw, JSON-escaped, ``\\uXXXX``,
  ``\\u{...}``, ``\\xXX``, multi-level ``\\u005cu00XX`` / ``\\u005cxXX``, ``\\/``, and
  percent-encoded ``%XX`` forms.
- Uses length-preserving ASCII-only case folding so Unicode case-expansion characters such
  as ``'İ'`` (U+0130) never shift character offsets relative to source spans.
- Projects matched spans back onto the original string so unrelated JSON escapes
  (``\\u0022``, ``\\u005c``) remain untouched and valid JSON bodies stay parseable.
- Zero credential leakage across ``__str__``, ``__repr__``, ``to_dict``, headers, and causes.
"""

from __future__ import annotations

import json
import math
import re
import time
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Mapping, NoReturn, Optional, Sequence
from urllib.parse import quote

from .constants import MAX_PARSED_RETRY_AFTER_SECONDS, MAX_RETRY_DELAY_SECONDS

REDACTED = "[REDACTED]"
_MAX_DECODE_PASSES = 6

# ASCII-only regexes so re.IGNORECASE never performs multi-char Unicode folding.
_SECRET_TOKEN_RE = re.compile(
    r"(?:(?:pk|rk|sk)_(?:live|test)_|whsec_)[A-Za-z0-9_+/=.~!-]+",
    re.IGNORECASE | re.ASCII,
)
_AUTH_HEADER_TOKEN_RE = re.compile(
    r"(HMAC-SHA256\s+)([^\s,\"'}\];\\]+)",
    re.IGNORECASE | re.ASCII,
)
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature|x-.*(?:secret|token|key))$",
    re.IGNORECASE | re.ASCII,
)


@dataclass(frozen=True)
class _MappedDecodeState:
    text: str
    starts: list[int]
    ends: list[int]


def _is_hex_digit(code: int) -> bool:
    return (
        (0x30 <= code <= 0x39)
        or (0x41 <= code <= 0x46)
        or (0x61 <= code <= 0x66)
    )


def _is_ascii_word_char(code: int) -> bool:
    return (
        (0x30 <= code <= 0x39)
        or (0x41 <= code <= 0x5A)
        or (0x61 <= code <= 0x7A)
        or code == 0x5F
    )


def _is_printable_ascii(cp: int) -> bool:
    return 0x20 <= cp <= 0x7E


def _is_control_boundary_code_point(cp: int) -> bool:
    return (
        (0x00 <= cp <= 0x1F)
        or cp == 0x7F
        or (0x80 <= cp <= 0x9F)
        or cp == 0x2028
        or cp == 0x2029
    )


def _parse_hex_slice(text: str, start: int, length: int) -> int:
    end = start + length
    if start < 0 or end > len(text):
        return -1
    for idx in range(start, end):
        if not _is_hex_digit(ord(text[idx])):
            return -1
    return int(text[start:end], 16)


def _is_secret_start_boundary(text: str, idx: int) -> bool:
    """Return True in O(1) if idx is a valid left boundary for a Paymos credential token."""
    if idx <= 0:
        return True
    prev_code = ord(text[idx - 1])
    if not _is_ascii_word_char(prev_code):
        return True

    # Single-letter JSON / JS control escapes (\n, \r, \t, \b, \f, \v, \0).
    if (
        idx >= 2
        and ord(text[idx - 2]) == 0x5C
        and prev_code in (0x6E, 0x72, 0x74, 0x62, 0x66, 0x76, 0x30)
    ):
        return True

    # Percent-encoded C0/DEL/C1 control char (%00..%1F, %7F..%9F).
    if idx >= 3 and ord(text[idx - 3]) == 0x25:
        cp = _parse_hex_slice(text, idx - 2, 2)
        if cp >= 0 and _is_control_boundary_code_point(cp):
            return True

    # UTF-8 percent-encoded Unicode line/paragraph separator (%E2%80%A8 / %E2%80%A9).
    if (
        idx >= 9
        and ord(text[idx - 9]) == 0x25
        and ord(text[idx - 6]) == 0x25
        and ord(text[idx - 3]) == 0x25
        and _parse_hex_slice(text, idx - 8, 2) == 0xE2
        and _parse_hex_slice(text, idx - 5, 2) == 0x80
    ):
        b3 = _parse_hex_slice(text, idx - 2, 2)
        if b3 in (0xA8, 0xA9):
            return True

    # \xXX C0/DEL/C1 control char.
    if idx >= 4 and ord(text[idx - 4]) == 0x5C and ord(text[idx - 3]) == 0x78:
        cp = _parse_hex_slice(text, idx - 2, 2)
        if cp >= 0 and _is_control_boundary_code_point(cp):
            return True

    # \uXXXX C0/DEL/C1 control char or line/paragraph separator (\u2028, \u2029).
    if idx >= 6 and ord(text[idx - 6]) == 0x5C and ord(text[idx - 5]) == 0x75:
        cp = _parse_hex_slice(text, idx - 4, 4)
        if cp >= 0 and _is_control_boundary_code_point(cp):
            return True

    return False


def _is_secret_end_boundary(text: str, end_idx: int) -> bool:
    if end_idx >= len(text):
        return True
    ch = ord(text[end_idx])
    return not (_is_ascii_word_char(ch) or ch in (0x2B, 0x2F, 0x3D, 0x2D, 0x2E, 0x7E, 0x21))


def _decode_one_pass(state: _MappedDecodeState) -> tuple[_MappedDecodeState, bool]:
    """Single strictly linear O(N) decode pass tracking [orig_start, orig_end) per char."""
    text = state.text
    starts = state.starts
    ends = state.ends
    length = len(text)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    changed = False
    i = 0

    while i < length:
        ch = ord(text[i])

        if ch == 0x5C:  # backslash
            j = i
            while j < length and ord(text[j]) == 0x5C:
                j += 1

            if j < length:
                next_ch = ord(text[j])
                run_len = j - i
                decoded_char: Optional[str] = None
                escape_end_idx = -1

                if next_ch == 0x2F:  # \/ -> /
                    decoded_char = "/"
                    escape_end_idx = j
                elif next_ch == 0x78 and j + 2 < length:  # \xXX
                    cp = _parse_hex_slice(text, j + 1, 2)
                    if cp >= 0 and _is_printable_ascii(cp):
                        decoded_char = chr(cp)
                        escape_end_idx = j + 2
                elif next_ch == 0x75 and j + 2 < length and ord(text[j + 1]) == 0x7B:  # \u{...}
                    close_idx = -1
                    max_close = min(length - 1, j + 8)
                    for k in range(j + 2, max_close + 1):
                        if ord(text[k]) == 0x7D:
                            close_idx = k
                            break
                    hex_len = close_idx - (j + 2)
                    if close_idx != -1 and 1 <= hex_len <= 6:
                        cp = _parse_hex_slice(text, j + 2, hex_len)
                        if cp >= 0 and _is_printable_ascii(cp):
                            decoded_char = chr(cp)
                            escape_end_idx = close_idx
                elif next_ch == 0x75 and j + 4 < length:  # \uXXXX
                    cp = _parse_hex_slice(text, j + 1, 4)
                    if cp >= 0 and _is_printable_ascii(cp):
                        decoded_char = chr(cp)
                        escape_end_idx = j + 4

                if decoded_char is not None:
                    if run_len >= 3 and (run_len % 2) == 1:
                        # Odd run >= 3 (e.g. JSON \\\u0073 = literal \\ + \u0073):
                        # keep the literal backslash prefix so JSON stays valid.
                        out_chars.append("\\")
                        out_starts.append(starts[i])
                        out_ends.append(ends[j - 2])
                        out_chars.append(decoded_char)
                        out_starts.append(starts[j - 1])
                        out_ends.append(ends[escape_end_idx])
                    else:
                        out_chars.append(decoded_char)
                        out_starts.append(starts[i])
                        out_ends.append(ends[escape_end_idx])
                    changed = True
                    i = escape_end_idx + 1
                    continue

            # Emit entire backslash run untouched in O(j - i).
            out_chars.extend("\\" * (j - i))
            out_starts.extend(starts[i:j])
            out_ends.extend(ends[i:j])
            i = j
            continue

        if ch == 0x25 and i + 2 < length:  # %XX -> printable ASCII
            cp = _parse_hex_slice(text, i + 1, 2)
            if cp >= 0 and _is_printable_ascii(cp):
                out_chars.append(chr(cp))
                out_starts.append(starts[i])
                out_ends.append(ends[i + 2])
                changed = True
                i += 3
                continue

        out_chars.append(text[i])
        out_starts.append(starts[i])
        out_ends.append(ends[i])
        i += 1

    return (
        _MappedDecodeState(text="".join(out_chars), starts=out_starts, ends=out_ends),
        changed,
    )


def _build_decoded_states(text: str) -> list[_MappedDecodeState]:
    length = len(text)
    initial = _MappedDecodeState(
        text=text,
        starts=list(range(length)),
        ends=list(range(1, length + 1)),
    )
    states: list[_MappedDecodeState] = [initial]
    if "\\" not in text and "%" not in text:
        return states

    current = initial
    for _ in range(_MAX_DECODE_PASSES):
        next_state, changed = _decode_one_pass(current)
        if not changed:
            break
        current = next_state
        states.append(current)
    return states


def _to_ascii_lower(text: str) -> str:
    """Length-preserving ASCII-only lowercasing (safe for 'İ' U+0130)."""
    out: list[str] = []
    last = 0
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0x41 <= code <= 0x5A:
            if idx > last:
                out.append(text[last:idx])
            out.append(chr(code + 0x20))
            last = idx + 1
    if last == 0:
        return text
    if last < len(text):
        out.append(text[last:])
    return "".join(out)


def _sort_unique_secrets(secrets: Sequence[str]) -> list[str]:
    unique: set[str] = set()
    for secret in secrets:
        if isinstance(secret, str) and len(secret) > 0:
            unique.add(secret)
    return sorted(unique, key=len, reverse=True)


def _safe_url_encode(value: str) -> Optional[str]:
    try:
        return quote(value, safe="")
    except UnicodeEncodeError:
        return None


def _collect_substring_spans(
    haystack: str,
    needle: str,
    case_insensitive: bool,
    starts: list[int],
    ends: list[int],
    spans: list[tuple[int, int]],
) -> None:
    needle_len = len(needle)
    hay_len = len(haystack)
    if needle_len == 0 or needle_len > hay_len:
        return
    search_haystack = _to_ascii_lower(haystack) if case_insensitive else haystack
    search_needle = _to_ascii_lower(needle) if case_insensitive else needle
    pos = 0
    while pos <= hay_len - needle_len:
        idx = search_haystack.find(search_needle, pos)
        if idx == -1:
            break
        end_idx = idx + needle_len - 1
        if 0 <= idx <= end_idx < len(starts) and end_idx < len(ends):
            span_start = starts[idx]
            span_end = ends[end_idx]
            if span_end > span_start >= 0:
                spans.append((span_start, span_end))
        pos = idx + needle_len


def _collect_match_spans_on_state(
    state: _MappedDecodeState,
    original_input: str,
    sorted_secrets: list[str],
    spans: list[tuple[int, int]],
) -> None:
    text = state.text
    starts = state.starts
    ends = state.ends

    # 1. Explicit secrets (verbatim, JSON-escaped UTF-8 + ASCII, slash-escaped, percent-encoded).
    for secret in sorted_secrets:
        _collect_substring_spans(text, secret, False, starts, ends, spans)
        try:
            json_escaped_utf8 = json.dumps(secret, ensure_ascii=False)[1:-1]
        except (TypeError, ValueError):
            json_escaped_utf8 = secret
        if json_escaped_utf8 != secret:
            _collect_substring_spans(text, json_escaped_utf8, False, starts, ends, spans)
        try:
            json_escaped_ascii = json.dumps(secret, ensure_ascii=True)[1:-1]
        except (TypeError, ValueError):
            json_escaped_ascii = secret
        if json_escaped_ascii not in (secret, json_escaped_utf8):
            _collect_substring_spans(text, json_escaped_ascii, True, starts, ends, spans)
        if "/" in secret:
            _collect_substring_spans(text, secret.replace("/", "\\/"), False, starts, ends, spans)
        url_encoded = _safe_url_encode(secret)
        if url_encoded is not None and url_encoded != secret:
            _collect_substring_spans(text, url_encoded, True, starts, ends, spans)

    # 2. Authorization HMAC-SHA256 credential token (preserves "HMAC-SHA256 " prefix).
    for match in _AUTH_HEADER_TOKEN_RE.finditer(text):
        token = match.group(2)
        if token and token != REDACTED:
            token_start = match.start(2)
            token_end = match.end(2) - 1
            spans.append((starts[token_start], ends[token_end]))

    # 3. Recognizable Paymos credential prefixes (pk_*, rk_*, sk_*, whsec_*).
    orig_len = len(original_input)
    for match in _SECRET_TOKEN_RE.finditer(text):
        match_start = match.start()
        match_end_excl = match.end()
        orig_start = starts[match_start]
        has_escape_boundary = orig_start < orig_len and ord(original_input[orig_start]) in (
            0x5C,
            0x25,
        )
        if (
            _is_secret_start_boundary(text, match_start) or has_escape_boundary
        ) and _is_secret_end_boundary(text, match_end_excl):
            spans.append((orig_start, ends[match_end_excl - 1]))


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if s >= 0 and e > s]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact explicit secrets and Paymos credential patterns via character-level source-span projection.

    Runs in strictly linear O(N) time, preserves unrelated JSON/URL escapes (e.g. ``\\u0022``,
    ``\\u005c``), handles multi-level escapes, and uses length-preserving ASCII case folding.
    """
    if not isinstance(text, str) or len(text) == 0:
        return text if isinstance(text, str) else ""

    sorted_secrets = _sort_unique_secrets(secrets)
    states = _build_decoded_states(text)
    spans: list[tuple[int, int]] = []

    for state in states:
        _collect_match_spans_on_state(state, text, sorted_secrets, spans)

    if not spans:
        return text

    merged = _merge_spans(spans)
    if not merged:
        return text

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


# CamelCase alias for cross-SDK parity.
redactSecrets = redact_secrets


def reject_json_constant(token: str) -> NoReturn:
    """Reject non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def sanitize_headers(
    headers: Optional[Mapping[str, str]],
    secrets: Sequence[str] = (),
) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive headers and secret material redacted."""
    safe: dict[str, str] = {}
    if not headers:
        return safe
    for key, value in headers.items():
        key_str = str(key)
        lower_key = _to_ascii_lower(key_str)
        if _SENSITIVE_HEADER_RE.match(lower_key):
            safe[lower_key] = REDACTED
        else:
            safe[redact_secrets(lower_key, secrets)] = redact_secrets(str(value), secrets)
    return safe


def parse_retry_after_seconds(
    headers: Optional[Mapping[str, str]],
    *,
    now: Optional[float] = None,
    max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
) -> Optional[float]:
    """Parse HTTP Retry-After (delta-seconds or HTTP-date) into bounded non-negative seconds."""
    if not headers:
        return None
    raw_value: Optional[str] = None
    for key, val in headers.items():
        if _to_ascii_lower(str(key)) == "retry-after":
            raw_value = str(val).strip()
            break
    if not raw_value:
        return None

    cap = max(0.0, float(max_delay_seconds)) if math.isfinite(max_delay_seconds) else MAX_RETRY_DELAY_SECONDS

    if raw_value.isascii() and raw_value.isdigit():
        significant = raw_value.lstrip("0") or "0"
        if len(significant) > 10:
            return min(MAX_PARSED_RETRY_AFTER_SECONDS, cap)
        try:
            seconds = float(int(significant))
        except (ValueError, OverflowError):
            return None
        return min(max(0.0, seconds), cap)

    try:
        dt = parsedate_to_datetime(raw_value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            return None
        delta = max(0.0, dt.timestamp() - now_ts)
        return min(delta, cap)
    except (TypeError, ValueError, OverflowError):
        return None


@dataclass(frozen=True)
class ProblemDetails:
    """Parsed RFC 9457 / RFC 7807 Paymos Problem Details payload."""

    type: Optional[str] = None
    title: Optional[str] = None
    status: Optional[int] = None
    detail: Optional[str] = None
    code: Optional[str] = None
    field: Optional[str] = None
    trace_id: Optional[str] = None
    errors: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "code": self.code,
            "field": self.field,
            "errors": [dict(item) for item in self.errors],
        }
        if self.trace_id is not None:
            result["trace_id"] = self.trace_id
        return result


def parse_problem_details(
    raw_body: str,
    status: Optional[int] = None,
    *,
    secrets: Sequence[str] = (),
) -> Optional[ProblemDetails]:
    """Parse RFC 9457 Problem Details from a response body with secret redaction."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body, parse_constant=reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    parsed_status = parsed.get("status")
    if status is not None and parsed_status is not None:
        if (
            isinstance(parsed_status, bool)
            or not isinstance(parsed_status, int)
            or parsed_status != status
        ):
            return None

    has_marker = any(
        isinstance(parsed.get(k), str) for k in ("type", "title", "detail", "code")
    ) or isinstance(parsed.get("errors"), list)
    if not has_marker:
        return None

    safe_errors: list[dict[str, Any]] = []
    raw_errors = parsed.get("errors")
    if isinstance(raw_errors, list):
        for item in raw_errors:
            if not isinstance(item, dict):
                continue
            code = redact_secrets(item["code"], secrets) if isinstance(item.get("code"), str) else ""
            message = (
                redact_secrets(item["message"], secrets)
                if isinstance(item.get("message"), str)
                else ""
            )
            entry: dict[str, Any] = {"code": code, "message": message}
            if isinstance(item.get("field"), str):
                entry["field"] = redact_secrets(item["field"], secrets)
            elif item.get("field") is None and "field" in item:
                entry["field"] = None
            if code or message:
                safe_errors.append(entry)

    resolved_status = (
        parsed_status
        if isinstance(parsed_status, int) and not isinstance(parsed_status, bool)
        else status
    )

    return ProblemDetails(
        type=redact_secrets(parsed["type"], secrets) if isinstance(parsed.get("type"), str) else None,
        title=redact_secrets(parsed["title"], secrets) if isinstance(parsed.get("title"), str) else None,
        status=resolved_status,
        detail=redact_secrets(parsed["detail"], secrets) if isinstance(parsed.get("detail"), str) else None,
        code=redact_secrets(parsed["code"], secrets) if isinstance(parsed.get("code"), str) else None,
        field=redact_secrets(parsed["field"], secrets) if isinstance(parsed.get("field"), str) else None,
        trace_id=(
            redact_secrets(parsed["trace_id"], secrets)
            if isinstance(parsed.get("trace_id"), str)
            else None
        ),
        errors=tuple(safe_errors),
    )


class PaymosError(Exception):
    """Base exception for all paymos-libreoffice errors with automatic secret scrubbing."""

    def __init__(
        self,
        message: str,
        *,
        secrets: Sequence[str] = (),
        cause: Optional[BaseException] = None,
    ) -> None:
        self.message = redact_secrets(str(message), secrets)
        self.cause_message: Optional[str] = (
            redact_secrets(str(cause), secrets) if cause is not None else None
        )
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": type(self).__name__,
            "message": self.message,
        }
        if self.cause_message is not None:
            payload["cause"] = self.cause_message
        return payload

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}(message={self.message!r})"


class PaymosConfigurationError(PaymosError):
    """Raised when Paymos credentials, base_url, or request arguments are invalid."""


class PaymosApiError(PaymosError):
    """Raised when the Paymos Merchant API returns a non-2xx HTTP status."""

    def __init__(
        self,
        status: int,
        raw_body: str,
        headers: Optional[Mapping[str, str]] = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = int(status)
        self.headers = sanitize_headers(headers, secrets)
        raw_text = raw_body if isinstance(raw_body, str) else ""
        # Source-span redaction preserves valid JSON while redacting raw + escaped secrets.
        self.raw_body = redact_secrets(raw_text, secrets)
        self.problem = parse_problem_details(self.raw_body, status=self.status, secrets=secrets)

        self.problem_type = self.problem.type if self.problem else None
        self.title = self.problem.title if self.problem else None
        self.detail = self.problem.detail if self.problem else None
        self.code = self.problem.code if self.problem else None
        self.field = self.problem.field if self.problem else None
        self.trace_id = self.problem.trace_id if self.problem else None
        self.errors = self.problem.errors if self.problem else ()

        summary = self.detail or self.title or self.code or f"HTTP {self.status}"
        msg = f"Paymos API {self.status}"
        if self.code:
            msg += f" ({self.code})"
        msg += f": {summary}"
        super().__init__(msg, secrets=secrets)

    @property
    def retry_after_seconds(self) -> Optional[int]:
        seconds = parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": type(self).__name__,
            "status": self.status,
            "code": self.code,
            "title": self.title,
            "detail": self.detail,
            "field": self.field,
            "trace_id": self.trace_id,
            "errors": [dict(item) for item in self.errors],
            "message": self.message,
        }

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(status={self.status!r}, code={self.code!r}, "
            f"message={self.message!r})"
        )


class PaymosWebhookSignatureError(PaymosError):
    """Raised when X-Webhook-Signature verification or replay window fails."""

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        timestamp: Optional[int] = None,
        skew_seconds: Optional[int] = None,
        secrets: Sequence[str] = (),
    ) -> None:
        self.reason = reason
        self.timestamp = timestamp
        self.skew_seconds = skew_seconds
        super().__init__(message, secrets=secrets)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": type(self).__name__,
            "reason": self.reason,
            "message": self.message,
            "timestamp": self.timestamp,
            "skew_seconds": self.skew_seconds,
        }


class PaymosWebhookPayloadError(PaymosError):
    """Raised when a verified webhook payload is invalid UTF-8, invalid JSON, or malformed."""

    def __init__(self, reason: str, message: str, *, secrets: Sequence[str] = ()) -> None:
        self.reason = reason
        super().__init__(message, secrets=secrets)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": type(self).__name__,
            "reason": self.reason,
            "message": self.message,
        }
