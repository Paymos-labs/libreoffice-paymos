"""Zero-dependency Python stdlib Paymos Merchant API client for LibreOffice.

Uses only Python standard library modules (``urllib.request``, ``http.client``,
``ssl``, ``json``, ``ipaddress``, ``time``) so the ``.oxt`` extension installs in
one click inside LibreOffice on Linux, macOS, and Windows with zero pip packages.

Security controls:
- Payment-only keys (``pk_test_*`` / ``pk_live_*``) paired with ``sk_test_*`` / ``sk_live_*``
  (rejects Payout ``rk_*`` keys, ``rs_*`` secrets, and test/live environment mismatches).
- Strict anti-SSRF ``base_url`` validation (default ``https://api.paymos.io``): HTTPS-only
  for live keys (even on loopback); loopback HTTP (``localhost``, ``127.0.0.1``, ``[::1]``)
  permitted only for Sandbox ``pk_test_*`` keys.
- TLS 1.2+ default SSL context (``ssl.create_default_context()``).
- Custom ``NoRedirectHandler`` refusing all ``3xx`` redirects fail-closed.
- Printable ASCII path & dot-segment / encoded-traversal rejection.
- Streaming response read bounded by ``max_response_bytes`` (default 10 MiB) and
  total wall-clock ``timeout_seconds``.
- Safe idempotent retries (``GET``/``HEAD``/``OPTIONS``) only on 429/5xx/transient errors
  with bounded ``Retry-After``; ``POST`` is never retried.
- Sandbox simulation fails closed on live keys (``pk_live_*``) before any network I/O.
- Automatic secret redaction on all exceptions, headers, raw bodies, and ``__repr__``.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping, Optional, Sequence, Union
from urllib.parse import urlsplit

from .constants import (
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_PAGE_LIMIT,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    MAX_RETRY_DELAY_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MIN_PAGE_LIMIT,
    MIN_TIMEOUT_SECONDS,
    PAYMOS_API_BASE_URL,
    PAYMOS_DEPOSIT_NETWORKS,
    PAYMOS_INVOICE_STATUSES,
    PAYMOS_SIMULATE_INVOICE_STAGES,
    PAYMOS_TIMESTAMP_HEADER,
    PAYMOS_USER_AGENT,
    is_crypto_asset,
    is_deposit_network,
    is_invoice_status,
    is_simulate_invoice_stage,
    is_supported_currency,
)
from .crypto import (
    build_canonical_query,
    encode_path_segment,
    normalize_raw_query,
    sign_request_headers,
    validate_request_path,
)
from .errors import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    parse_retry_after_seconds,
    redact_secrets,
    reject_json_constant,
)

_PAYMENT_API_KEY_RE = re.compile(r"^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$", re.ASCII)
_PAYOUT_API_KEY_RE = re.compile(r"^rk_(test|live)_", re.IGNORECASE | re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(test|live)_[\x21-\x7e]+$", re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:rs|pk|rk|whsec)_", re.IGNORECASE | re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_NON_PRINTABLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_RAW_URL_RE = re.compile(
    r"^(https?)://(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?/?$",
    re.IGNORECASE | re.ASCII,
)
_CANONICAL_PORT_RE = re.compile(r"^[1-9]\d{0,4}$", re.ASCII)
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9]\d{0,2})$", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}$", re.ASCII)
_PUNYCODE_TLD_RE = re.compile(r"^xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?$", re.ASCII)
_HEX_IPV4_LABEL_RE = re.compile(r"^0x[0-9a-f]+$", re.ASCII)
_DECIMAL_OR_OCTAL_LABEL_RE = re.compile(r"^[0-9]+$", re.ASCII)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_BLOCKED_HOSTNAMES = frozenset(
    {"localhost", "ip6-localhost", "ip6-loopback", "metadata.google.internal"}
)
_BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".localdomain",
    ".lan",
    ".arpa",
)
_RESTRICTED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
_RESTRICTED_GLOBAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("2001::/23"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("3fff::/20"),
)
_RESPONSE_CHUNK_SIZE = 65_536


class _ResponseSizeLimitError(PaymosError):
    """Internal marker: response body exceeded max_response_bytes (never retried)."""


class _RedirectRefusedError(PaymosError):
    """Internal marker: server returned a 3xx redirect (fail closed, never retried)."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib handler that refuses all HTTP 3xx redirects fail-closed."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        return None


def _is_restricted_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _RESTRICTED_IPV4_NETWORKS)


def _is_restricted_ipv6(addr: ipaddress.IPv6Address) -> bool:
    if addr not in _IPV6_GLOBAL_UNICAST:
        return True
    return any(addr in net for net in _RESTRICTED_GLOBAL_IPV6_NETWORKS)


def _is_valid_icann_tld(tld: str) -> bool:
    if _ALPHA_TLD_RE.fullmatch(tld):
        return True
    if _PUNYCODE_TLD_RE.fullmatch(tld):
        try:
            decoded = tld.encode("ascii").decode("idna")
            round_tripped = decoded.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
        if not decoded or decoded == tld or round_tripped != tld:
            return False
        return all(ch.isalpha() for ch in decoded)
    return False


def _is_exact_loopback(raw_host: str, parsed_host: str) -> bool:
    if raw_host == "localhost" and parsed_host == "localhost":
        return True
    if raw_host == "127.0.0.1" and parsed_host == "127.0.0.1":
        return True
    if raw_host == "[::1]" and parsed_host in ("[::1]", "::1"):
        return True
    return False


def is_valid_base_url(raw_url: str, *, allow_loopback_http: bool = True) -> bool:
    """Strict anti-SSRF validator for Paymos API base_url.

    Accepts public ``https://`` root origins (defaults to ``https://api.paymos.io``) and,
    when ``allow_loopback_http=True``, exact loopback origins (``localhost``, ``127.0.0.1``,
    ``[::1]``) over ``http://`` or ``https://``. Rejects non-loopback HTTP, userinfo, query,
    fragment, non-root paths, backslashes, non-ASCII, private/metadata/link-local IPs,
    non-global IPv6, and internal hostnames.
    """
    if not isinstance(raw_url, str) or not raw_url:
        return False
    if _NON_PRINTABLE_ASCII_RE.search(raw_url):
        return False

    raw_match = _RAW_URL_RE.fullmatch(raw_url)
    if raw_match is None:
        return False

    raw_scheme = raw_match.group(1).lower()
    raw_host = raw_match.group(2).lower()
    raw_port = raw_match.group(3)

    if "%" in raw_host:
        return False
    if raw_port is not None:
        if not _CANONICAL_PORT_RE.fullmatch(raw_port):
            return False
        port_num = int(raw_port)
        if port_num < 1 or port_num > 65535:
            return False

    try:
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except ValueError:
        return False

    if parsed.scheme != raw_scheme:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.query != "" or parsed.fragment != "":
        return False
    if parsed.path not in ("", "/"):
        return False

    host = (parsed.hostname or "").lower()
    if not host or _NON_PRINTABLE_ASCII_RE.search(host) or "%" in host:
        return False
    if raw_port is not None and parsed_port != int(raw_port):
        return False

    if _is_exact_loopback(raw_host, host):
        if raw_scheme == "https":
            return True
        return raw_scheme == "http" and allow_loopback_http

    if raw_scheme != "https":
        return False

    if raw_host.startswith("["):
        if not raw_host.endswith("]"):
            return False
        inner = raw_host[1:-1]
        try:
            ipv6_addr = ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        if host != inner:
            return False
        return not _is_restricted_ipv6(ipv6_addr)

    parts = raw_host.split(".")
    if len(parts) == 4 and all(_CANONICAL_OCTET_RE.fullmatch(p) for p in parts):
        nums = [int(p) for p in parts]
        if all(0 <= n <= 255 for n in nums):
            try:
                ipv4_addr = ipaddress.IPv4Address(raw_host)
            except ValueError:
                return False
            if str(ipv4_addr) != raw_host or host != raw_host:
                return False
            return not _is_restricted_ipv4(ipv4_addr)
        return False

    if (
        raw_host != host
        or len(host) > 253
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
    ):
        return False

    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_HOSTNAME_SUFFIXES):
        return False

    labels = host.split(".")
    if len(labels) < 2:
        return False
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return False
    if (
        labels[-1].isdigit()
        or _HEX_IPV4_LABEL_RE.fullmatch(labels[-1]) is not None
        or all(
            _DECIMAL_OR_OCTAL_LABEL_RE.fullmatch(label) is not None
            or _HEX_IPV4_LABEL_RE.fullmatch(label) is not None
            for label in labels
        )
    ):
        return False
    return _is_valid_icann_tld(labels[-1])


def normalize_base_url(raw_url: str, *, allow_loopback_http: bool = True) -> str:
    """Validate and normalize a Paymos API base_url without trailing slash."""
    if not is_valid_base_url(raw_url, allow_loopback_http=allow_loopback_http):
        raise PaymosConfigurationError(
            "base_url must be a valid public https:// root origin (default https://api.paymos.io); "
            "cleartext http:// is allowed only on exact loopback (localhost, 127.0.0.1, [::1]) "
            "with Sandbox test keys (pk_test_*)."
        )
    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    host_repr = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if parsed.port is not None and parsed.port != default_port:
        return f"{scheme}://{host_repr}:{parsed.port}"
    return f"{scheme}://{host_repr}"


def validate_payment_api_key(api_key: Any) -> tuple[str, str]:
    """Validate Paymos Payment API key (pk_test_* or pk_live_*) and return (key, env)."""
    if not isinstance(api_key, str) or not api_key:
        raise PaymosConfigurationError(
            "api_key must be a Paymos Payment key starting with 'pk_test_' or 'pk_live_'."
        )
    if _PAYOUT_API_KEY_RE.match(api_key):
        raise PaymosConfigurationError(
            "Payout API keys (rk_*) are not accepted by paymos-libreoffice; "
            "configure a Payment API key (pk_test_* or pk_live_*)."
        )
    match = _PAYMENT_API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise PaymosConfigurationError(
            "api_key must be a valid Paymos Payment key (pk_test_* or pk_live_*) containing "
            "printable ASCII characters without whitespace or ':'."
        )
    return api_key, match.group(1)


def validate_payment_api_secret(api_secret: Any, expected_env: str) -> str:
    """Validate Paymos API signing secret (sk_test_* or sk_live_*) matching key environment."""
    if (
        not isinstance(api_secret, str)
        or not api_secret
        or api_secret != api_secret.strip()
    ):
        raise PaymosConfigurationError(
            "api_secret must be a non-empty Paymos API secret (sk_test_* or sk_live_*) "
            "without leading or trailing whitespace."
        )
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise PaymosConfigurationError(
            "api_secret must be a Paymos API secret (sk_test_* or sk_live_*), "
            "never rs_*, pk_*, rk_*, or whsec_*."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise PaymosConfigurationError(
            "api_secret must be a valid Paymos API secret starting with 'sk_test_' or 'sk_live_' "
            "followed by printable ASCII characters."
        )
    secret_env = match.group(1)
    if secret_env != expected_env:
        raise PaymosConfigurationError(
            f"api_secret environment ({secret_env}) does not match api_key environment ({expected_env})."
        )
    return api_secret


def is_valid_non_negative_decimal(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    trimmed = value.strip()
    if not _NON_NEGATIVE_DECIMAL_RE.fullmatch(trimmed):
        return False
    try:
        return math.isfinite(float(trimmed))
    except ValueError:
        return False


def is_valid_positive_decimal(value: Any) -> bool:
    if not is_valid_non_negative_decimal(value):
        return False
    return any(ch in "123456789" for ch in value.strip())


def _is_safe_method(method: str) -> bool:
    return method in ("GET", "HEAD", "OPTIONS")


def _should_retry_status(method: str, status: int) -> bool:
    if method == "POST":
        return status == 429
    if _is_safe_method(method):
        return status == 429 or (500 <= status <= 599)
    return False


def _backoff_seconds(base_delay: float, attempt: int, max_delay: float) -> float:
    computed = base_delay * (2 ** max(0, attempt - 1))
    if not math.isfinite(computed) or computed > max_delay:
        return max_delay
    return max(0.0, computed)


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _find_underlying_socket(fp: Any) -> Any:
    """Resolve the underlying socket object from urllib/http.client response wrappers."""
    visited: set[int] = set()
    current = fp
    for _ in range(8):
        if current is None or id(current) in visited:
            return None
        visited.add(id(current))
        if callable(getattr(current, "settimeout", None)):
            return current
        next_obj = None
        for attr in ("_sock", "raw", "fp"):
            candidate = getattr(current, attr, None)
            if candidate is not None and id(candidate) not in visited:
                next_obj = candidate
                break
        current = next_obj
    return None


def _read_bounded_bytes(
    fp: Any,
    headers: Mapping[str, str],
    max_response_bytes: int,
    deadline: float,
) -> bytes:
    """Stream response body in bounded chunks, enforcing both size cap and wall-clock deadline."""
    for key, val in headers.items():
        if key.lower() == "content-length":
            raw_len = str(val).strip()
            if raw_len.isascii() and raw_len.isdigit():
                if int(raw_len) > max_response_bytes:
                    raise _ResponseSizeLimitError(
                        f"Paymos API response exceeded max_response_bytes limit ({max_response_bytes} bytes)."
                    )
            break

    stream = fp.fp if isinstance(fp, urllib.error.HTTPError) and getattr(fp, "fp", None) is not None else fp
    sock = _find_underlying_socket(stream)
    read1_fn = getattr(stream, "read1", None)
    use_read1 = callable(read1_fn)
    chunks: list[bytes] = []
    total = 0

    while True:
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            raise TimeoutError("Paymos API response timed out while reading body.")
        if sock is not None:
            try:
                sock.settimeout(max(0.001, remaining_time))
            except OSError:
                pass
        remaining_bytes = max_response_bytes - total
        read_size = min(_RESPONSE_CHUNK_SIZE, remaining_bytes + 1)
        if use_read1:
            chunk = read1_fn(read_size)
        else:
            chunk = stream.read(min(read_size, 4096))
        if time.monotonic() > deadline:
            raise TimeoutError("Paymos API response timed out while reading body.")
        if not chunk:
            break
        total += len(chunk)
        if total > max_response_bytes:
            raise _ResponseSizeLimitError(
                f"Paymos API response exceeded max_response_bytes limit ({max_response_bytes} bytes)."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _normalize_invoice_product(product: Any) -> dict[str, Any]:
    if not isinstance(product, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    title = product.get("title")
    if not isinstance(title, str) or not title.strip() or _CONTROL_OR_C1_RE.search(title):
        raise PaymosConfigurationError(
            "Invoice product 'title' must be a non-empty string without control characters."
        )
    quantity = product.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1:
        raise PaymosConfigurationError("Invoice product 'quantity' must be a positive integer.")
    unit_amount = product.get("unit_amount")
    if not isinstance(unit_amount, str) or not is_valid_non_negative_decimal(unit_amount):
        raise PaymosConfigurationError(
            "Invoice product 'unit_amount' must be a non-negative decimal string."
        )
    normalized: dict[str, Any] = {
        "title": title.strip(),
        "quantity": quantity,
        "unit_amount": unit_amount.strip(),
    }
    description = product.get("description")
    if description is not None:
        if not isinstance(description, str) or _CONTROL_OR_C1_RE.search(description):
            raise PaymosConfigurationError(
                "Invoice product 'description' must be a string without control characters or None."
            )
        normalized["description"] = description
    return normalized


class PaymosClient:
    """Zero-dependency stdlib client for Paymos Merchant API Payment endpoints (/v1/*)."""

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        base_url: str = PAYMOS_API_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        max_retry_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
        clock: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        clean_key, env = validate_payment_api_key(api_key)
        clean_secret = validate_payment_api_secret(api_secret, env)

        self._api_key = clean_key
        self._api_secret = clean_secret
        self._environment = env

        allow_loopback_http = env == "test"
        self.base_url = normalize_base_url(base_url, allow_loopback_http=allow_loopback_http)
        self._base_origin = urlsplit(self.base_url)

        if env == "live" and self._base_origin.scheme != "https":
            raise PaymosConfigurationError(
                "Live Paymos API keys (pk_live_*) require an https:// base_url; "
                "cleartext http:// is prohibited even on loopback."
            )

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < MIN_TIMEOUT_SECONDS
            or timeout_seconds > MAX_TIMEOUT_SECONDS
        ):
            raise PaymosConfigurationError(
                f"timeout_seconds must be a finite number between "
                f"{MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
            )
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise PaymosConfigurationError("max_response_bytes must be a positive integer.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")
        if (
            isinstance(max_retry_delay_seconds, bool)
            or not isinstance(max_retry_delay_seconds, (int, float))
            or not math.isfinite(max_retry_delay_seconds)
            or max_retry_delay_seconds < 0
        ):
            raise PaymosConfigurationError(
                "max_retry_delay_seconds must be a non-negative finite number."
            )

        self._timeout_seconds = float(timeout_seconds)
        self._max_response_bytes = max_response_bytes
        self._max_retries = max_retries
        self._base_delay_seconds = float(base_delay_seconds)
        self._max_retry_delay_seconds = float(max_retry_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._ssl_context = ssl_context if ssl_context is not None else _build_ssl_context()
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=self._ssl_context),
        )

    @property
    def api_key(self) -> str:
        """Configured Payment API key identifier (never returns the signing secret)."""
        return self._api_key

    @property
    def environment(self) -> str:
        """Key environment: 'test' (Sandbox) or 'live' (Production)."""
        return self._environment

    @property
    def is_sandbox(self) -> bool:
        return self._environment == "test"

    def _secrets(self) -> tuple[str, str]:
        return (self._api_secret, self._api_key)

    def __repr__(self) -> str:
        prefix = self._api_key[:10] + "***" if len(self._api_key) > 10 else "***"
        return (
            f"PaymosClient(api_key={prefix!r}, api_secret='[REDACTED]', "
            f"environment={self._environment!r}, base_url={self.base_url!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Union[Mapping[str, Any], str]] = None,
        payload: Optional[Mapping[str, Any]] = None,
        authenticated: bool = True,
    ) -> Any:
        """Execute a signed (or unauthenticated) Paymos Merchant API request."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()
        secrets = self._secrets()

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        try:
            query_str = normalize_raw_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        body_bytes: Optional[bytes] = None
        if payload is not None:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(
                    f"Request payload could not be serialized to strict JSON: {exc}",
                    secrets=secrets,
                ) from None

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_url = urlsplit(url)
        if (
            parsed_url.scheme != self._base_origin.scheme
            or parsed_url.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError("Constructed request URL diverged from base_url origin.")

        can_retry = _is_safe_method(upper_method)

        for attempt in range(self._max_retries + 1):
            headers: dict[str, str] = {
                "Accept": "application/json",
                "User-Agent": PAYMOS_USER_AGENT,
            }
            if authenticated:
                timestamp = int(self._clock())
                signed = sign_request_headers(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
                headers["Authorization"] = signed.authorization
                headers[PAYMOS_TIMESTAMP_HEADER] = signed.timestamp

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            req = urllib.request.Request(
                url=url,
                data=body_bytes,
                headers=headers,
                method=upper_method,
            )

            deadline = time.monotonic() + self._timeout_seconds
            status_code = 0
            resp_headers: dict[str, str] = {}
            raw_bytes = b""

            try:
                try:
                    with self._opener.open(req, timeout=self._timeout_seconds) as resp:
                        status_code = int(getattr(resp, "status", resp.getcode()))
                        resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
                        if 300 <= status_code < 400:
                            raise _RedirectRefusedError(
                                f"Paymos API returned an unexpected redirect (HTTP {status_code}); "
                                "redirects are disabled.",
                                secrets=secrets,
                            )
                        raw_bytes = _read_bounded_bytes(
                            resp, resp_headers, self._max_response_bytes, deadline
                        )
                except urllib.error.HTTPError as http_err:
                    status_code = int(http_err.code)
                    resp_headers = (
                        {str(k): str(v) for k, v in http_err.headers.items()}
                        if http_err.headers is not None
                        else {}
                    )
                    try:
                        if 300 <= status_code < 400:
                            raise _RedirectRefusedError(
                                f"Paymos API returned an unexpected redirect (HTTP {status_code}); "
                                "redirects are disabled.",
                                secrets=secrets,
                            )
                        if _should_retry_status(upper_method, status_code) and attempt < self._max_retries:
                            # Drain nothing; close and retry cleanly.
                            raw_bytes = b""
                        else:
                            raw_bytes = _read_bounded_bytes(
                                http_err, resp_headers, self._max_response_bytes, deadline
                            )
                    finally:
                        http_err.close()
            except (_ResponseSizeLimitError, _RedirectRefusedError):
                raise
            except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as exc:
                if can_retry and attempt < self._max_retries:
                    delay = _backoff_seconds(
                        self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                    )
                    if delay > 0:
                        self._sleep(delay)
                    continue
                raise PaymosError(
                    f"Paymos request failed: {redact_secrets(str(exc), secrets)}",
                    secrets=secrets,
                    cause=exc,
                ) from None

            if _should_retry_status(upper_method, status_code) and attempt < self._max_retries:
                retry_after = parse_retry_after_seconds(
                    resp_headers,
                    now=self._clock(),
                    max_delay_seconds=self._max_retry_delay_seconds,
                )
                backoff = _backoff_seconds(
                    self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                )
                delay = min(max(backoff, retry_after or 0.0), self._max_retry_delay_seconds)
                if delay > 0:
                    self._sleep(delay)
                continue

            body_text_resp = raw_bytes.decode("utf-8", errors="replace")
            if not (200 <= status_code < 300):
                raise PaymosApiError(
                    status_code,
                    body_text_resp,
                    resp_headers,
                    secrets=secrets,
                )

            if not raw_bytes:
                return {}

            try:
                decoded = raw_bytes.decode("utf-8", errors="strict")
                return json.loads(decoded, parse_constant=reject_json_constant)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise PaymosError(
                    "Paymos API returned invalid JSON.",
                    secrets=secrets,
                    cause=exc,
                ) from None

        raise PaymosError("Paymos request exhausted retry attempts.", secrets=secrets)

    # ------------------------------------------------------------------
    # System endpoint
    # ------------------------------------------------------------------

    def get_server_time(self) -> dict[str, Any]:
        """Fetch Paymos API server Unix timestamp (GET /v1/time)."""
        result = self.request("GET", "/v1/time", authenticated=False)
        if not isinstance(result, dict):
            raise PaymosError("Paymos /v1/time returned a non-object response.")
        return result

    # ------------------------------------------------------------------
    # Payment API (pk_*) — Invoices
    # ------------------------------------------------------------------

    def create_invoice(
        self,
        *,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: Optional[str] = None,
        customer_fee_percent: Optional[int] = None,
        client_id: Optional[str] = None,
        products: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Create a Paymos crypto invoice (POST /v1/invoices)."""
        if not isinstance(project_id, str) or not project_id.strip():
            raise PaymosConfigurationError("project_id must be a non-empty string.")
        if _CONTROL_OR_C1_RE.search(project_id):
            raise PaymosConfigurationError("project_id must not contain control characters.")

        if not isinstance(amount, str) or not is_valid_positive_decimal(amount):
            raise PaymosConfigurationError(
                "amount must be a positive decimal string (e.g. '47.00')."
            )

        if not isinstance(currency, str) or not is_supported_currency(currency):
            raise PaymosConfigurationError(
                f"Unsupported Paymos currency: {currency!r}. Must be one of the 4 stablecoins, "
                "XAUT, or 45 supported ISO-4217 fiat currencies."
            )
        norm_currency = currency.strip().upper()

        if (
            not isinstance(external_order_id, str)
            or not external_order_id.strip()
            or len(external_order_id.strip()) > 128
            or _CONTROL_OR_C1_RE.search(external_order_id)
        ):
            raise PaymosConfigurationError(
                "external_order_id must be a non-empty string of 1 to 128 characters without control characters."
            )

        payload: dict[str, Any] = {
            "project_id": project_id.strip(),
            "amount": amount.strip(),
            "currency": norm_currency,
            "external_order_id": external_order_id.strip(),
        }

        if network is not None:
            if not isinstance(network, str):
                raise PaymosConfigurationError("network must be a string or None.")
            norm_net = network.strip().upper()
            if norm_net:
                if not is_deposit_network(norm_net):
                    hint = " Use 'TRC20' for Tron." if norm_net == "TRON" else ""
                    raise PaymosConfigurationError(
                        f"Unsupported Paymos deposit network: {network!r}.{hint} "
                        f"Expected one of: {', '.join(PAYMOS_DEPOSIT_NETWORKS)}."
                    )
                if is_crypto_asset(norm_currency):
                    payload["network"] = norm_net

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or customer_fee_percent < 0
                or customer_fee_percent > 100
            ):
                raise PaymosConfigurationError(
                    "customer_fee_percent must be an integer between 0 and 100."
                )
            payload["customer_fee_percent"] = customer_fee_percent

        if client_id is not None:
            if not isinstance(client_id, str) or _CONTROL_OR_C1_RE.search(client_id):
                raise PaymosConfigurationError("client_id must be a string without control characters.")
            if client_id.strip():
                payload["client_id"] = client_id.strip()

        if products is not None:
            if not isinstance(products, Sequence) or isinstance(products, (str, bytes, bytearray)):
                raise PaymosConfigurationError("products must be a sequence of product mappings or None.")
            if len(products) < 1 or len(products) > 50:
                raise PaymosConfigurationError("products must contain between 1 and 50 items.")
            payload["products"] = [_normalize_invoice_product(item) for item in products]

        result = self.request("POST", "/v1/invoices", payload=payload)
        if not isinstance(result, dict):
            raise PaymosError("Paymos create_invoice returned a non-object response.")
        return result

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice by ID (GET /v1/invoices/{invoice_id})."""
        try:
            segment = encode_path_segment(invoice_id, "invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        result = self.request("GET", f"/v1/invoices/{segment}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos get_invoice returned a non-object response.")
        return result

    def list_invoices(
        self,
        *,
        project_id: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        status: Optional[Union[str, Sequence[str]]] = None,
        external_order_id: Optional[str] = None,
        created_from: Optional[int] = None,
        created_to: Optional[int] = None,
    ) -> dict[str, Any]:
        """List invoices with optional filters and cursor pagination (GET /v1/invoices)."""
        params: dict[str, Any] = {}
        if project_id is not None:
            if not isinstance(project_id, str) or not project_id.strip():
                raise PaymosConfigurationError("project_id filter must be a non-empty string.")
            params["project_id"] = project_id.strip()
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or limit < MIN_PAGE_LIMIT
                or limit > MAX_PAGE_LIMIT
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor.strip():
                raise PaymosConfigurationError("cursor must be a non-empty string.")
            params["cursor"] = cursor.strip()
        if status is not None:
            if isinstance(status, str):
                status_list = [status.strip()]
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                status_list = [str(s).strip() for s in status]
            else:
                raise PaymosConfigurationError("status filter must be a string or sequence of strings.")
            if not status_list:
                raise PaymosConfigurationError("status filter cannot be empty.")
            for st in status_list:
                if not is_invoice_status(st):
                    raise PaymosConfigurationError(
                        f"Invalid invoice status filter: {st!r}. "
                        f"Expected one of: {', '.join(PAYMOS_INVOICE_STATUSES)}."
                    )
            params["status"] = status_list if len(status_list) > 1 else status_list[0]
        if external_order_id is not None:
            if not isinstance(external_order_id, str) or not external_order_id.strip():
                raise PaymosConfigurationError("external_order_id filter must be a non-empty string.")
            params["external_order_id"] = external_order_id.strip()
        if created_from is not None:
            if (
                isinstance(created_from, bool)
                or not isinstance(created_from, int)
                or created_from < 0
                or created_from > MAX_PAYMOS_UNIX_TIMESTAMP
            ):
                raise PaymosConfigurationError(
                    f"created_from must be a Unix timestamp between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
                )
            params["created_from"] = created_from
        if created_to is not None:
            if (
                isinstance(created_to, bool)
                or not isinstance(created_to, int)
                or created_to < 0
                or created_to > MAX_PAYMOS_UNIX_TIMESTAMP
            ):
                raise PaymosConfigurationError(
                    f"created_to must be a Unix timestamp between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
                )
            params["created_to"] = created_to
        if created_from is not None and created_to is not None and created_from >= created_to:
            raise PaymosConfigurationError("created_from must be strictly less than created_to.")

        query = build_canonical_query(params)
        result = self.request("GET", "/v1/invoices", query=query)
        if not isinstance(result, dict):
            raise PaymosError("Paymos list_invoices returned a non-object response.")
        return result

    def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Cancel an unpaid invoice (POST /v1/invoices/{invoice_id}/cancel)."""
        try:
            segment = encode_path_segment(invoice_id, "invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason.strip()) > 500
            or _CONTROL_OR_C1_RE.search(reason)
        ):
            raise PaymosConfigurationError(
                "reason must be a non-empty string of 1 to 500 characters without control characters."
            )
        result = self.request(
            "POST",
            f"/v1/invoices/{segment}/cancel",
            payload={"reason": reason.strip()},
        )
        if not isinstance(result, dict):
            raise PaymosError("Paymos cancel_invoice returned a non-object response.")
        return result

    def simulate_invoice_payment(self, invoice_id: str, stage: str) -> dict[str, Any]:
        """Simulate a Sandbox invoice payment (POST /v1/sandbox/invoices/{invoice_id}/simulate-payment).

        Fails closed on live keys (``pk_live_*``) before any HTTP request is made.
        """
        if self._environment != "test":
            raise PaymosConfigurationError(
                "Sandbox invoice simulation is only permitted with Sandbox test keys (pk_test_*); "
                "refused on live keys (pk_live_*)."
            )
        try:
            segment = encode_path_segment(invoice_id, "invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if not isinstance(stage, str) or not is_simulate_invoice_stage(stage):
            raise PaymosConfigurationError(
                f"Invalid simulation stage: {stage!r}. "
                f"Expected one of: {', '.join(PAYMOS_SIMULATE_INVOICE_STAGES)}."
            )
        result = self.request(
            "POST",
            f"/v1/sandbox/invoices/{segment}/simulate-payment",
            payload={"stage": stage.strip()},
        )
        if not isinstance(result, dict):
            raise PaymosError("Paymos simulate_invoice_payment returned a non-object response.")
        return result
