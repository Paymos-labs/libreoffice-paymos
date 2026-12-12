"""Transport, security, anti-SSRF, retry, streaming cap, and secret redaction tests."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import time
from typing import Any, Callable

import pytest

from paymos_lo.client import PaymosClient, is_valid_base_url, normalize_base_url
from paymos_lo.crypto import sign_request_headers
from paymos_lo.errors import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    redact_secrets,
    redactSecrets,
)


class _LocalTestServer:
    """Thread-safe local loopback HTTP test server on an ephemeral port."""

    def __init__(self, handler_fn: Callable[[http.server.BaseHTTPRequestHandler, bytes], None]) -> None:
        self._handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                outer.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                outer._handler_fn(self, body)

            do_GET = _handle
            do_POST = _handle
            do_HEAD = _handle
            do_OPTIONS = _handle

        class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = _ThreadedServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LocalTestServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _send_json(handler: http.server.BaseHTTPRequestHandler, status: int, data: Any, extra_headers: dict[str, str] | None = None) -> None:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(raw)


def test_live_loopback_hmac_signing_and_invoice_crud() -> None:
    fixed_ts = 1700000000

    def handler(req: http.server.BaseHTTPRequestHandler, body: bytes) -> None:
        if req.command == "GET" and req.path == "/v1/time":
            assert "authorization" not in {k.lower() for k in req.headers.keys()}
            _send_json(req, 200, {"server_time": fixed_ts})
            return
        if req.command == "POST" and req.path == "/v1/invoices":
            payload = json.loads(body.decode("utf-8"))
            _send_json(
                req,
                201,
                {
                    "invoice_id": "inv_live_test_1",
                    "project_id": payload["project_id"],
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": "https://pay.paymos.io/i/inv_live_test_1",
                    "order": {
                        "external_id": payload["external_order_id"],
                        "amount": payload["amount"],
                        "currency": payload["currency"],
                    },
                    "created_at": fixed_ts,
                    "updated_at": fixed_ts,
                },
            )
            return
        if req.command == "GET" and req.path == "/v1/invoices/inv_live_test_1":
            _send_json(req, 200, {"invoice_id": "inv_live_test_1", "status": "paid", "is_final": True})
            return
        if req.command == "GET" and req.path.startswith("/v1/invoices?"):
            _send_json(req, 200, {"items": [{"invoice_id": "inv_live_test_1"}], "next_cursor": None})
            return
        if req.command == "POST" and req.path == "/v1/invoices/inv_live_test_1/cancel":
            _send_json(req, 200, {"invoice_id": "inv_live_test_1", "status": "cancelled"})
            return
        if req.command == "POST" and req.path == "/v1/sandbox/invoices/inv_live_test_1/simulate-payment":
            _send_json(req, 200, {"invoice_id": "inv_live_test_1", "status": "paid"})
            return
        _send_json(req, 404, {"title": "Not Found", "status": 404, "code": "not_found"})

    with _LocalTestServer(handler) as srv:
        client = PaymosClient(
            "pk_test_key",
            "sk_test_secret",
            base_url=srv.base_url,
            clock=lambda: float(fixed_ts),
        )
        assert client.get_server_time() == {"server_time": fixed_ts}

        inv = client.create_invoice(
            project_id="prj_1",
            amount="47.00",
            currency="USDT",
            network="TRC20",
            external_order_id="ord-1",
            products=[{"title": "Pro Plan", "quantity": 1, "unit_amount": "47.00"}],
        )
        assert inv["invoice_id"] == "inv_live_test_1"

        # Verify wire HMAC signature matches canonical signing exactly.
        post_req = srv.requests[1]
        assert post_req["headers"]["user-agent"] == "paymos-libreoffice/1.0.0"
        assert post_req["headers"]["x-request-timestamp"] == str(fixed_ts)
        expected = sign_request_headers(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            timestamp=fixed_ts,
            method="POST",
            path="/v1/invoices",
            query="",
            body=post_req["body"],
        )
        assert post_req["headers"]["authorization"] == expected.authorization

        got = client.get_invoice("inv_live_test_1")
        assert got["status"] == "paid"

        listed = client.list_invoices(project_id="prj/a", limit=50, status=["paid_over", "paid"])
        assert listed["items"][0]["invoice_id"] == "inv_live_test_1"
        list_req = srv.requests[3]
        assert list_req["path"] == "/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
        assert (
            list_req["headers"]["authorization"]
            == "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
        )

        cancelled = client.cancel_invoice("inv_live_test_1", "Customer requested cancel")
        assert cancelled["status"] == "cancelled"

        simulated = client.simulate_invoice_payment("inv_live_test_1", "paid")
        assert simulated["status"] == "paid"


def test_sandbox_simulation_fails_closed_on_live_keys() -> None:
    live_client = PaymosClient("pk_live_abc123", "sk_live_secret456")
    with pytest.raises(PaymosConfigurationError, match="pk_test_"):
        live_client.simulate_invoice_payment("inv_123", "paid")


def test_anti_ssrf_and_live_https_enforcement() -> None:
    assert normalize_base_url("https://api.paymos.io/") == "https://api.paymos.io"
    assert normalize_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert normalize_base_url("http://localhost:8080/", allow_loopback_http=True) == "http://localhost:8080"
    assert normalize_base_url("http://[::1]:8080", allow_loopback_http=True) == "http://[::1]:8080"

    # Live keys MUST refuse cleartext HTTP even on loopback.
    for loopback_http in ("http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"):
        with pytest.raises(PaymosConfigurationError):
            PaymosClient("pk_live_abc", "sk_live_xyz", base_url=loopback_http)

    # Blocked SSRF / malformed origins.
    blocked_urls = [
        "http://api.paymos.io",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://127.0.0.2",
        "https://0.0.0.0",
        "https://[::ffff:169.254.169.254]",
        "https://[fe80::1]",
        "https://[fc00::1]",
        "https://metadata.google.internal",
        "https://paymos.local",
        "https://paymos.internal",
        "https://sub.localhost",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?a=1",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\\evil",
        "https://0x7f000001",
        "https://2130706433",
        "https://0177.0.0.1",
        "https://api.paymos.io\r\nX-Inject: 1",
    ]
    for bad in blocked_urls:
        assert not is_valid_base_url(bad, allow_loopback_http=True), f"Should block {bad}"
        with pytest.raises(PaymosConfigurationError):
            PaymosClient("pk_test_abc", "sk_test_xyz", base_url=bad)


def test_redirect_refusal_fail_closed() -> None:
    evil_hits = 0

    def handler(req: http.server.BaseHTTPRequestHandler, _body: bytes) -> None:
        nonlocal evil_hits
        if req.path == "/evil":
            evil_hits += 1
            _send_json(req, 200, {"leaked": True})
            return
        req.send_response(302)
        req.send_header("Location", "/evil")
        req.send_header("Content-Length", "0")
        req.end_headers()

    with _LocalTestServer(handler) as srv:
        client = PaymosClient("pk_test_abc", "sk_test_xyz", base_url=srv.base_url, max_retries=2)
        with pytest.raises(PaymosError, match="redirect"):
            client.get_invoice("inv_123")
        assert evil_hits == 0
        # 3xx must never be retried.
        assert len(srv.requests) == 1


def test_streaming_max_response_bytes_enforced_with_and_without_content_length() -> None:
    def handler(req: http.server.BaseHTTPRequestHandler, _body: bytes) -> None:
        if req.path == "/v1/invoices/inv_big_cl":
            big = b'{"invoice_id":"' + b"A" * 2048 + b'"}'
            req.send_response(200)
            req.send_header("Content-Type", "application/json")
            req.send_header("Content-Length", str(len(big)))
            req.end_headers()
            req.wfile.write(big)
            return
        # Streaming response without Content-Length (Connection: close).
        req.send_response(200)
        req.send_header("Content-Type", "application/json")
        req.send_header("Connection", "close")
        req.end_headers()
        req.wfile.write(b'{"data":"')
        for _ in range(30):
            try:
                req.wfile.write(b"X" * 256)
                req.wfile.flush()
            except OSError:
                break
        try:
            req.wfile.write(b'"}')
        except OSError:
            pass

    with _LocalTestServer(handler) as srv:
        client = PaymosClient(
            "pk_test_abc",
            "sk_test_xyz",
            base_url=srv.base_url,
            max_response_bytes=512,
            max_retries=2,
        )
        with pytest.raises(PaymosError, match="max_response_bytes"):
            client.get_invoice("inv_big_cl")
        with pytest.raises(PaymosError, match="max_response_bytes"):
            client.get_invoice("inv_big_stream")
        # Size limit overflow must NEVER be retried.
        assert len(srv.requests) == 2


def test_request_timeout_enforced() -> None:
    def handler(req: http.server.BaseHTTPRequestHandler, _body: bytes) -> None:
        time.sleep(1.5)
        try:
            _send_json(req, 200, {"invoice_id": "inv_slow"})
        except OSError:
            pass

    with _LocalTestServer(handler) as srv:
        client = PaymosClient(
            "pk_test_abc",
            "sk_test_xyz",
            base_url=srv.base_url,
            timeout_seconds=1.0,
            max_retries=0,
        )
        with pytest.raises(PaymosError, match="failed"):
            client.get_invoice("inv_slow")


def test_slowloris_drip_feed_enforces_total_deadline() -> None:
    """HIGH-1: 1 byte every 0.25s for 2.5s must fail within timeout_seconds=0.6 (< 1.3s)."""

    def handler(req: http.server.BaseHTTPRequestHandler, _body: bytes) -> None:
        payload = b'{"invoice_id":"inv_drip","status":"paid"}'
        req.send_response(200)
        req.send_header("Content-Type", "application/json")
        req.send_header("Content-Length", str(len(payload)))
        req.end_headers()
        for idx in range(10):
            try:
                req.wfile.write(payload[idx : idx + 1])
                req.wfile.flush()
            except OSError:
                return
            time.sleep(0.25)

    with _LocalTestServer(handler) as srv:
        client = PaymosClient(
            "pk_test_abc",
            "sk_test_xyz",
            base_url=srv.base_url,
            timeout_seconds=0.6,
            max_retries=0,
        )
        t0 = time.monotonic()
        with pytest.raises(PaymosError, match="failed"):
            client.get_invoice("inv_drip")
        elapsed = time.monotonic() - t0
        assert elapsed < 1.3, f"Slowloris drip-feed took {elapsed:.2f}s (expected < 1.3s)"


def test_safe_get_retries_and_post_429_only_never_5xx() -> None:
    get_attempts = 0
    post_503_attempts = 0
    post_429_attempts = 0
    sleeps: list[float] = []

    def handler(req: http.server.BaseHTTPRequestHandler, body: bytes) -> None:
        nonlocal get_attempts, post_503_attempts, post_429_attempts
        if req.command == "GET":
            get_attempts += 1
            if get_attempts == 1:
                _send_json(req, 429, {"title": "Too Many Requests", "status": 429}, {"Retry-After": "999"})
                return
            if get_attempts == 2:
                _send_json(req, 503, {"title": "Unavailable", "status": 503})
                return
            _send_json(req, 200, {"invoice_id": "inv_ok", "status": "paid"})
            return
        if req.command == "POST":
            payload = json.loads(body.decode("utf-8"))
            if payload.get("external_order_id") == "ord-retry-429":
                post_429_attempts += 1
                if post_429_attempts == 1:
                    _send_json(req, 429, {"title": "Too Many Requests", "status": 429}, {"Retry-After": "1"})
                    return
                _send_json(req, 201, {"invoice_id": "inv_after_429", "status": "awaiting_client"})
                return
            post_503_attempts += 1
            _send_json(req, 503, {"title": "Unavailable", "status": 503, "code": "unavailable"})

    with _LocalTestServer(handler) as srv:
        client = PaymosClient(
            "pk_test_abc",
            "sk_test_xyz",
            base_url=srv.base_url,
            max_retries=2,
            base_delay_seconds=0.05,
            max_retry_delay_seconds=2.0,
            sleep=sleeps.append,
        )
        res = client.get_invoice("inv_ok")
        assert res["status"] == "paid"
        assert get_attempts == 3
        # Retry-After=999 must be capped to max_retry_delay_seconds=2.0.
        assert sleeps == [2.0, 0.1]

        # LOW-3: POST retries on HTTP 429 (per contract.json), honoring Retry-After.
        post_ok = client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-retry-429",
        )
        assert post_ok["invoice_id"] == "inv_after_429"
        assert post_429_attempts == 2

        # POST MUST STILL NEVER retry on 5xx!
        with pytest.raises(PaymosApiError) as api_err:
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord-no-retry",
            )
        assert api_err.value.status == 503
        assert post_503_attempts == 1


def test_strict_key_secret_and_path_validation() -> None:
    # Reject Payout rk_* keys, malformed keys, rs_* secrets, and env mismatches.
    with pytest.raises(PaymosConfigurationError, match="rk_"):
        PaymosClient("rk_test_payout", "sk_test_secret")
    with pytest.raises(PaymosConfigurationError, match="rk_"):
        PaymosClient("rk_live_payout", "sk_live_secret")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_key", "rs_test_wrong")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_key", "whsec_wrong")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_live_key", "sk_test_mismatch")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_key", "sk_live_mismatch")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_key:colon", "sk_test_secret")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_key", " sk_test_secret ")

    client = PaymosClient("pk_test_key", "sk_test_secret")

    # Reject "tron" instead of canonical "TRC20".
    with pytest.raises(PaymosConfigurationError, match="TRC20"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USDT",
            network="tron",
            external_order_id="ord-tron",
        )

    # Path traversal & non-ASCII rejection.
    for bad_path in (
        "/v1/invoices/..",
        "/v1/invoices/.",
        "/v1/invoices/%2e%2e/secret",
        "/v1/invoices/%2fadmin",
        "/v1/invoices/inv_1?x=1",
        "/v1/invoices/inv_1#frag",
        "/v1/invoices/inv_1\\x",
        "/v1/invoices/инвойс",
        "v1/invoices",
    ):
        with pytest.raises(PaymosConfigurationError):
            client.request("GET", bad_path)

    for bad_id in ("", ".", "..", "../admin", "inv_1/cancel", "inv_1?x=1", "inv_1%2e", " inv_1", "inv_🚀"):
        with pytest.raises(PaymosConfigurationError):
            client.get_invoice(bad_id)

    # LOW-3: Reject control chars in product title/description and validate list_invoices bounds.
    from paymos_lo.constants import MAX_PAYMOS_UNIX_TIMESTAMP

    with pytest.raises(PaymosConfigurationError, match="control"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-ctrl-title",
            products=[{"title": "Bad\x00Title", "quantity": 1, "unit_amount": "10.00"}],
        )
    with pytest.raises(PaymosConfigurationError, match="control"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-ctrl-desc",
            products=[{"title": "Good", "description": "Line\x1fBreak", "quantity": 1, "unit_amount": "10.00"}],
        )
    with pytest.raises(PaymosConfigurationError, match="created_from"):
        client.list_invoices(created_from=MAX_PAYMOS_UNIX_TIMESTAMP + 1)
    with pytest.raises(PaymosConfigurationError, match="created_to"):
        client.list_invoices(created_to=MAX_PAYMOS_UNIX_TIMESTAMP + 1)
    with pytest.raises(PaymosConfigurationError, match="strictly less"):
        client.list_invoices(created_from=1700000100, created_to=1700000100)
    with pytest.raises(PaymosConfigurationError, match="strictly less"):
        client.list_invoices(created_from=1700000200, created_to=1700000100)


def test_hardened_redact_secrets_and_zero_credential_leakage() -> None:
    secret = "sk_live_SuperSecret987654"
    pk = "pk_live_Key123456"
    wh = "whsec_WebhookSecret999"

    # 1. Alias parity.
    assert redactSecrets is redact_secrets

    # 2. Raw, Auth header, and benign identifier preservation.
    assert redact_secrets(f"Authorization: HMAC-SHA256 {pk}:sigVal==", [secret, pk]) == (
        "Authorization: HMAC-SHA256 [REDACTED]"
    )
    assert redact_secrets("benign foo_whsec_bar stays intact") == "benign foo_whsec_bar stays intact"

    # 3. 'İ' (U+0130) length-preserving ASCII case folding safety.
    turkish = f"İstanbul İİİ {secret} end"
    redacted_turkish = redact_secrets(turkish, [secret])
    assert secret not in redacted_turkish
    assert redacted_turkish == "İstanbul İİİ [REDACTED] end"

    # 4. Valid JSON preserved when unrelated \u0022 and \u005c escapes exist alongside escaped secret!
    raw_json = r'{"quote":"\u0022hi\u0022","slash":"\u005c","leak":"\u0073k_live_SuperSecret987654"}'
    redacted_json = redact_secrets(raw_json, [secret])
    assert secret not in redacted_json
    assert r"\u0022" in redacted_json
    assert r"\u005c" in redacted_json
    parsed = json.loads(redacted_json)
    assert parsed["quote"] == '"hi"'
    assert parsed["slash"] == "\\"
    assert parsed["leak"] == "[REDACTED]"

    # 5. \xXX, \u{...}, \/, %XX, and multi-level \u005cu00XX / \u005cxXX escapes.
    for encoded in (
        r"\x73k_live_SuperSecret987654",
        r"\u{73}k_live_SuperSecret987654",
        r"\u005cu0073k_live_SuperSecret987654",
        r"\u005cx73k_live_SuperSecret987654",
        "%73k_live_SuperSecret987654",
        r"\\u0073k_live_SuperSecret987654",
        "prefix/sk_live_SuperSecret987654",
        r"prefix\/sk_live_SuperSecret987654",
    ):
        out = redact_secrets(encoded, [secret])
        assert "SuperSecret987654" not in out, f"Leaked for {encoded!r} -> {out!r}"
        assert "[REDACTED]" in out

    # 6. Odd backslash run (JSON literal \\ + \u0073) keeps JSON parseable.
    odd_bs = r'{"path":"dir\\\u0073k_live_SuperSecret987654"}'
    redacted_odd = redact_secrets(odd_bs, [secret])
    assert json.loads(redacted_odd)["path"] == r"dir\[REDACTED]"

    # 7. Control boundaries: C0 (\n, \x00, %0a, \u000a), DEL (\x7f, %7f, \u007f),
    # C1 (\x85, %85, \u0085), \u2028, \u2029, %E2%80%A8, %E2%80%A9.
    for prefix in (
        r"\n",
        r"\r",
        r"\t",
        r"\0",
        r"\x00",
        r"\x1f",
        r"\x7f",
        r"\x85",
        r"\u000a",
        r"\u007f",
        r"\u0085",
        r"\u2028",
        r"\u2029",
        "%0a",
        "%7f",
        "%85",
        "%E2%80%A8",
        "%E2%80%A9",
    ):
        out = redact_secrets(f"x{prefix}{wh}")
        assert wh not in out, f"Failed boundary {prefix!r} -> {out!r}"
        assert "[REDACTED]" in out

    # 8. Strictly linear O(N) performance on 50,000 consecutive backslashes (< 50ms).
    adversarial = "\\" * 50_000 + secret
    t0 = time.perf_counter()
    res_adv = redact_secrets(adversarial, [secret])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert secret not in res_adv
    assert "[REDACTED]" in res_adv
    assert elapsed_ms < 50.0, f"50k backslashes took {elapsed_ms:.2f}ms (expected < 50ms)"

    # 9. Zero credential leakage across Client & ApiError stringification / serialization.
    client = PaymosClient(pk, secret)
    assert secret not in repr(client)
    assert secret not in str(client)

    err = PaymosApiError(
        401,
        json.dumps({"title": "Unauthorized", "status": 401, "detail": f"Bad key {secret}"}),
        headers={"Authorization": f"HMAC-SHA256 {pk}:sig", "X-Debug-Secret": secret},
        secrets=[secret, pk],
    )
    assert secret not in str(err)
    assert secret not in repr(err)
    assert secret not in json.dumps(err.to_dict())
    assert secret not in err.raw_body
    assert err.headers["authorization"] == "[REDACTED]"
    assert err.headers["x-debug-secret"] == "[REDACTED]"

    # 10. MEDIUM-6 regression PoCs: ensure_ascii JSON non-ASCII secret, % escape boundary,
    # short tokens, and punctuation-containing tokens (while preserving foo_whsec_bar).
    non_ascii_wh = "whsec_ключ123"
    ascii_json_leak = json.dumps({"secret": non_ascii_wh}, ensure_ascii=True)
    redacted_ascii_json = redact_secrets(ascii_json_leak, [non_ascii_wh])
    assert r"\u043a" not in redacted_ascii_json
    assert json.loads(redacted_ascii_json) == {"secret": "[REDACTED]"}

    pct_boundary_leak = "foo%73k_live_SuperSecret987654"
    redacted_pct = redact_secrets(pct_boundary_leak)
    assert "SuperSecret987654" not in redacted_pct
    assert redacted_pct == "foo[REDACTED]"

    assert redact_secrets("leak sk_live_ab end") == "leak [REDACTED] end"
    assert redact_secrets("leak sk_test_abc.def!ghi end") == "leak [REDACTED] end"
    assert redact_secrets("keep foo_whsec_bar intact") == "keep foo_whsec_bar intact"
