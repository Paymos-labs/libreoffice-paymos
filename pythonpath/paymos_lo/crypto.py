"""Canonical Paymos HMAC-SHA256 request signing and offline webhook verification.

Request signing specification (plugins/sdk-conformance/contract.json):
- Header: ``Authorization: HMAC-SHA256 {api_key}:{base64_signature}``
- Header: ``X-Request-Timestamp: {unix_seconds}``
- Canonical string-to-sign:
  ``"{timestamp}\\n{UPPERCASE_METHOD}\\n{path}\\n{canonical_query}\\n{body_hash}"``
- ``body_hash``: lowercase hex SHA-256 of the exact body bytes, or ``""`` when empty
  (NEVER ``sha256("")``).
- Query encoding: RFC 3986 percent-encoding, sorted keys, sorted repeated values,
  leading ``?`` included when non-empty.

Webhook verification specification:
- Header: ``X-Webhook-Signature: t={unix},v1={hex64}[,v1={hex64}]``
- Signed payload: ``{timestamp}.{raw_body_bytes}`` (multibyte UTF-8 exact raw bytes)
- Dual-``v1=`` secret rotation supported; every candidate compared via ``hmac.compare_digest``
- Default replay tolerance: 300 seconds (bounded 0..86400s).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, Optional, Sequence, Union
from urllib.parse import quote, unquote

from .constants import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    MAX_WEBHOOK_HEADER_LENGTH,
    MAX_WEBHOOK_SIGNATURES,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMOS_AUTHORIZATION_SCHEME,
    PAYMOS_TIMESTAMP_HEADER,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event_type,
)
from .errors import (
    PaymosWebhookPayloadError,
    PaymosWebhookSignatureError,
    redact_secrets,
    reject_json_constant,
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]

_VALID_API_KEY_RE = re.compile(r"^[!-9;-~]+$", re.ASCII)
_PRINTABLE_ASCII_SECRET_RE = re.compile(r"^[\x20-\x7e]+$", re.ASCII)
_FORBIDDEN_API_KEY_PREFIX_RE = re.compile(r"^(?:rk|sk|whsec|rs)_", re.IGNORECASE | re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:rs|pk|rk|whsec)_", re.IGNORECASE | re.ASCII)
_SK_PREFIX_RE = re.compile(r"^sk_", re.IGNORECASE | re.ASCII)
_VALID_SK_SECRET_RE = re.compile(r"^sk_(?:test|live)_[\x21-\x7e]+$", re.IGNORECASE | re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_CANONICAL_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*$", re.ASCII)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00|0a|0d|3f|23)", re.IGNORECASE | re.ASCII)
_ENCODED_CONTROL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE | re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_FORBIDDEN_PATH_SEGMENT_CHARS = frozenset("%/\\?#;")
_SAFE_WEBHOOK_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)
_NON_PRINTABLE_ASCII_HEADER_RE = re.compile(r"[^\x20-\x7e]")


@dataclass(frozen=True)
class SignedRequest:
    """Canonical HMAC-SHA256 signed Paymos request headers."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        safe_headers = {
            k: ("HMAC-SHA256 [REDACTED]" if k.lower() == "authorization" else redact_secrets(v))
            for k, v in self.headers.items()
        }
        return (
            f"SignedRequest(timestamp={self.timestamp!r}, body_hash={self.body_hash!r}, "
            f"signature='[REDACTED]', authorization='HMAC-SHA256 [REDACTED]', "
            f"headers={safe_headers!r})"
        )

    def __str__(self) -> str:
        return repr(self)


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos X-Webhook-Signature header."""

    timestamp: int
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: Optional[str] = None
    message: str = ""
    timestamp: Optional[int] = None
    matched_index: Optional[int] = None
    matched_signature: Optional[str] = None
    signature_count: int = 0
    skew_seconds: Optional[int] = None


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _is_valid_utf8(value: str) -> bool:
    return _encode_utf8_or_none(value) is not None


def _unquote_strict_or_none(value: str) -> Optional[str]:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def _to_optional_bytes(body: Optional[RawBodyInput]) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        raw = _encode_utf8_or_none(body)
        if raw is None:
            raise ValueError("Request body string must be valid UTF-8.")
        return raw
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def _to_required_bytes(body: Any) -> Optional[bytes]:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return _encode_utf8_or_none(body)
    return None


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encoding (unreserved characters -._~ only)."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if not _is_valid_utf8(value):
        raise ValueError("URI component must be valid UTF-8.")
    return quote(value, safe="-._~")


def encode_path_segment(value: str, field_name: str = "id") -> str:
    """Validate and RFC 3986 encode a single Paymos resource ID path segment."""
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or _CONTROL_OR_C1_RE.search(value)
        or value in (".", "..")
        or ".." in value
        or any(ch.isspace() or ch in _FORBIDDEN_PATH_SEGMENT_CHARS for ch in value)
    ):
        raise ValueError(
            f"Parameter '{field_name}' must be a non-empty ASCII path segment without "
            "whitespace, dot traversal, '/', '\\\\', '?', '#', '%', ';', or control characters."
        )
    return rfc3986_encode(value)


def validate_request_path(path: str) -> str:
    """Validate a Paymos API path against non-ASCII, traversal, and encoded delimiter tricks."""
    if (
        not isinstance(path, str)
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or path.startswith("//")
        or any(ch in path for ch in ("?", "#", "\\"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_TRAVERSAL_RE.search(path)
    ):
        raise ValueError(
            "Request path must start with '/' and contain only printable ASCII characters "
            "without traversal segments, backslashes, '?', '#', or whitespace."
        )
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments ('.' or '..').")
        decoded = _unquote_strict_or_none(segment)
        if decoded is None:
            raise ValueError("Request path contains invalid UTF-8 percent-encoding.")
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or "\x00" in decoded
            or _CONTROL_OR_C1_RE.search(decoded)
        ):
            raise ValueError(
                "Request path contains disallowed percent-encoded traversal or control characters."
            )
    return path


def build_canonical_query(params: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Build a canonical Paymos query string (RFC 3986 encoded, sorted keys & repeated values).

    Returns ``""`` when empty, or ``"?..."`` when at least one query parameter is present.
    """
    if params is None or params == "" or params == "?":
        return ""

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError(
                "Query string must be ASCII without '#', whitespace, or control characters."
            )
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        encoded_pairs: list[tuple[str, str]] = []
        for pair in raw_query.split("&"):
            if not pair or "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_val = pair.split("=", 1)
            if not raw_key or not raw_val:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if _BAD_PERCENT_ESCAPE_RE.search(raw_key) or _BAD_PERCENT_ESCAPE_RE.search(raw_val):
                raise ValueError("Query string contains malformed percent-encoding.")
            dec_key = _unquote_strict_or_none(raw_key)
            dec_val = _unquote_strict_or_none(raw_val)
            if (
                dec_key is None
                or dec_val is None
                or not dec_key
                or not dec_val
                or _CONTROL_OR_C1_RE.search(dec_key)
                or _CONTROL_OR_C1_RE.search(dec_val)
            ):
                raise ValueError("Query parameters contain invalid UTF-8 or control characters.")
            encoded_pairs.append((rfc3986_encode(dec_key), rfc3986_encode(dec_val)))
        encoded_pairs.sort()
        return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    encoded_pairs = []
    for key, raw_value in params.items():
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without controls.")
        if raw_value is None:
            continue
        enc_key = rfc3986_encode(key)
        if isinstance(raw_value, Sequence) and not isinstance(raw_value, (str, bytes, bytearray)):
            if len(raw_value) == 0:
                raise ValueError(f"Query filter '{key}' cannot be empty.")
            for item in raw_value:
                if isinstance(item, bool) or not isinstance(item, (str, int)):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                item_str = str(item)
                if not item_str or _CONTROL_OR_C1_RE.search(item_str):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                encoded_pairs.append((enc_key, rfc3986_encode(item_str)))
        else:
            if isinstance(raw_value, bool) or not isinstance(raw_value, (str, int)):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            val_str = str(raw_value)
            if not val_str or _CONTROL_OR_C1_RE.search(val_str):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            encoded_pairs.append((enc_key, rfc3986_encode(val_str)))

    if not encoded_pairs:
        return ""
    encoded_pairs.sort()
    return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)


def normalize_raw_query(query: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Normalize a query string or mapping for request signing and transport."""
    if query is None or query == "" or query == "?":
        return ""
    if isinstance(query, Mapping):
        return build_canonical_query(query)
    if isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError(
                "Request query must be ASCII without '#', whitespace, or control characters."
            )
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q:
            raise ValueError("Request query must not contain multiple '?' characters.")
        if _BAD_PERCENT_ESCAPE_RE.search(raw_q):
            raise ValueError("Request query contains malformed percent-encoding.")
        if _ENCODED_CONTROL_RE.search(raw_q):
            raise ValueError("Request query must not contain percent-encoded control characters.")
        decoded_q = _unquote_strict_or_none(raw_q)
        if decoded_q is None or _CONTROL_OR_C1_RE.search(decoded_q):
            raise ValueError("Request query contains invalid UTF-8 or control characters.")
        return f"?{raw_q}" if raw_q else ""
    raise TypeError("Request query must be a string, mapping, or None.")


def sha256_body_hash(body: Optional[RawBodyInput] = None) -> str:
    """Return lowercase hex SHA-256 of exact body bytes, or '' when empty (never sha256(''))."""
    raw = _to_optional_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def normalize_signing_timestamp(timestamp: Union[int, str]) -> str:
    """Validate and normalize a non-negative Unix timestamp string for signing."""
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a non-negative integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp < 0 or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
            )
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _CANONICAL_NONNEG_INT_RE.fullmatch(timestamp):
            raise ValueError("Request timestamp must be a canonical non-negative integer string.")
        parsed = int(timestamp)
        if parsed < 0 or parsed > MAX_PAYMOS_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
            )
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def build_string_to_sign(
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> str:
    """Build canonical string-to-sign: '{ts}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}'."""
    ts_str = normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = normalize_raw_query(query)
    body_hash = sha256_body_hash(body)
    return f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"


def sign_request_headers(
    api_key: str,
    api_secret: str,
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> SignedRequest:
    """Sign a Paymos Merchant API request using canonical HMAC-SHA256."""
    if not isinstance(api_key, str) or not _VALID_API_KEY_RE.fullmatch(api_key):
        raise ValueError(
            "api_key must be a non-empty printable ASCII string without whitespace, ':', or controls."
        )
    if _FORBIDDEN_API_KEY_PREFIX_RE.match(api_key):
        raise ValueError(
            "api_key must be a Payment API key (pk_test_* or pk_live_*); "
            "Payout keys (rk_*) and secret prefixes ('sk_*', 'whsec_*', 'rs_*') are rejected."
        )

    if (
        not isinstance(api_secret, str)
        or not api_secret
        or api_secret != api_secret.strip()
        or not _PRINTABLE_ASCII_SECRET_RE.fullmatch(api_secret)
    ):
        raise ValueError(
            "api_secret must be a non-empty printable ASCII string without leading or trailing whitespace."
        )
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise ValueError(
            "api_secret must be a Paymos API secret (sk_test_* or sk_live_*), never rs_*, pk_*, rk_*, or whsec_*."
        )
    if _SK_PREFIX_RE.match(api_secret) and not _VALID_SK_SECRET_RE.fullmatch(api_secret):
        raise ValueError(
            "api_secret starting with 'sk_' must use 'sk_test_*' or 'sk_live_*' with non-empty suffix."
        )

    ts_str = normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = normalize_raw_query(query)
    body_hash = sha256_body_hash(body)

    canonical = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(
        api_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"{PAYMOS_AUTHORIZATION_SCHEME} {api_key}:{signature}"
    headers = MappingProxyType(
        {
            "Authorization": authorization,
            PAYMOS_TIMESTAMP_HEADER: ts_str,
        }
    )
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=canonical,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )


def parse_webhook_signature_header(header: Optional[str]) -> Optional[ParsedWebhookHeader]:
    """Strictly parse X-Webhook-Signature: t={unix},v1={hex64}[,v1={hex64}]."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_PRINTABLE_ASCII_HEADER_RE.search(header)
        or not header.strip()
    ):
        return None

    timestamp: Optional[int] = None
    timestamp_count = 0
    signatures: list[str] = []

    for raw_part in header.split(","):
        trimmed = raw_part.strip()
        if not trimmed:
            return None
        sep_idx = trimmed.find("=")
        if sep_idx < 1:
            return None
        key = trimmed[:sep_idx]
        value = trimmed[sep_idx + 1 :]
        if (
            not key
            or not value
            or not _SAFE_WEBHOOK_KEY_RE.fullmatch(key)
            or any(ch.isspace() for ch in value)
        ):
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_NONNEG_INT_RE.fullmatch(value):
                return None
            parsed_ts = int(value)
            if parsed_ts < 0 or parsed_ts > MAX_PAYMOS_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
        elif key == "v1":
            if not _HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(timestamp=timestamp, signatures=tuple(signatures))


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over '{timestamp}.{raw_body}'."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("Webhook secret must be a non-empty string.")
    secret_bytes = _encode_utf8_or_none(secret)
    if secret_bytes is None:
        raise ValueError("Webhook secret must be valid UTF-8.")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp < 0
        or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be an integer between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
        )
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: Optional[str] = None,
) -> str:
    """Build a canonical X-Webhook-Signature header with optional dual-v1 rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret.strip():
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[str],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> WebhookVerificationResult:
    """Fail-closed Paymos X-Webhook-Signature verification using constant-time hmac.compare_digest."""
    if not isinstance(secret, str) or not secret.strip():
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="Webhook signing secret is required.",
        )
    secret_bytes = _encode_utf8_or_none(secret)
    if secret_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="Webhook signing secret must be valid UTF-8.",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook raw_body must be bytes or valid UTF-8 string.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook replay tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds < 0
            or now_seconds > MAX_PAYMOS_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a non-negative integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header.strip():
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message=f"Webhook timestamp skew ({skew}s) exceeds the {tolerance_seconds}s replay window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_payload = f"{parsed.timestamp}.".encode("ascii") + raw_bytes
    expected_digest = hmac.new(secret_bytes, signed_payload, hashlib.sha256).digest()

    matched_index: Optional[int] = None
    matched_sig: Optional[str] = None
    # Compare every candidate digest in constant time without short-circuiting.
    for idx, candidate_hex in enumerate(parsed.signatures):
        candidate_bytes = bytes.fromhex(candidate_hex)
        if len(candidate_bytes) == len(expected_digest) and hmac.compare_digest(
            candidate_bytes, expected_digest
        ):
            if matched_index is None:
                matched_index = idx
                matched_sig = candidate_hex.lower()

    if matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_signature=matched_sig,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature did not match payload bytes.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[str],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> bool:
    """Return True iff the Paymos X-Webhook-Signature header is valid for raw_body."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    ).valid


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[str],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
    require_known_event_type: bool = False,
) -> dict[str, Any]:
    """Verify X-Webhook-Signature over exact raw bytes, then decode and validate the event JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    )
    if not result.valid:
        raise PaymosWebhookSignatureError(
            result.reason or "signature_mismatch",
            result.message or "Webhook signature verification failed.",
            timestamp=result.timestamp,
            skew_seconds=result.skew_seconds,
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise PaymosWebhookPayloadError("invalid_utf8", "Webhook body must be valid UTF-8.")

    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PaymosWebhookPayloadError(
            "invalid_utf8", "Webhook body is not valid UTF-8."
        ) from exc

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = json.loads(json_text, parse_constant=reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PaymosWebhookPayloadError("invalid_json", "Webhook body is not valid JSON.") from exc

    if not isinstance(parsed, dict):
        raise PaymosWebhookPayloadError("invalid_payload", "Webhook payload must be a JSON object.")

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if not isinstance(event_id, str) or not event_id.strip():
        raise PaymosWebhookPayloadError("invalid_payload", "Webhook event_id must be a non-empty string.")
    if not isinstance(event_type, str) or not event_type.strip():
        raise PaymosWebhookPayloadError("invalid_payload", "Webhook event_type must be a non-empty string.")
    if require_known_event_type and not is_webhook_event_type(event_type):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            f"Unsupported Paymos webhook event_type: {event_type!r}.",
        )
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PaymosWebhookPayloadError("invalid_payload", "Webhook version must be a positive integer.")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at < 0
        or occurred_at > MAX_PAYMOS_UNIX_TIMESTAMP
    ):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            f"Webhook occurred_at must be an integer Unix timestamp between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}.",
        )
    if not isinstance(data, dict):
        raise PaymosWebhookPayloadError("invalid_payload", "Webhook data must be a JSON object.")

    return parsed
