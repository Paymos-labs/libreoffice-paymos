# Security Policy — `paymos-libreoffice`

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **support@paymos.io** (or via https://paymos.io/docs/overview). Do not open public GitHub issues for undisclosed vulnerabilities.

## Security Design & Threat Model

### 1. Credential Least Privilege & Non-Persistence
- **Payment Keys Only (`pk_live_*` / `pk_test_*`):** This extension only interacts with Paymos invoice endpoints. Payout keys (`rk_live_*` / `rk_test_*`) and malformed/swapped prefixes (`rs_*`, `whsec_*`) are rejected fail-closed before any HTTP call.
- **Zero Secret Persistence:** `api_secret` (`sk_live_*` / `sk_test_*`) and `webhook_secret` (`whsec_*`) are never written to disk, `.ods` spreadsheets, `.odt` Writer files, or LibreOffice document metadata/properties. Secrets live strictly in OS environment variables (`PAYMOS_API_SECRET`, `PAYMOS_WEBHOOK_SECRET`) or process memory (`SessionSecretStore`).
- **Private User Config File:** Non-secret settings (`api_key`, `project_id`, `base_url`, `default_currency`, `default_network`) are written atomically with `0o700` directory and `0o600` file permissions on POSIX systems.

### 2. Transport & Anti-SSRF Protections
- **Canonical API Origin:** Defaults to `https://api.paymos.io` for both Sandbox (`pk_test_*`) and Production (`pk_live_*`).
- **HTTPS Enforcement:** Live keys (`pk_live_*`) strictly require `https://` — cleartext `http://` is rejected even on loopback. Loopback HTTP (`localhost`, `127.0.0.1`, `[::1]`) is permitted only for Sandbox `pk_test_*` keys.
- **Anti-SSRF:** Rejects private, loopback (non-exact), link-local/cloud metadata (`169.254.169.254`), non-global IPv6, userinfo, query/fragment, non-root paths, and internal hostnames (`.local`, `.internal`, `.localhost`, `.home.arpa`).
- **No Redirects:** Custom `NoRedirectHandler` refuses all HTTP `3xx` responses fail-closed so signed `Authorization` headers are never forwarded to another origin.
- **TLS 1.2+ & Bounded Streaming:** Enforces `ssl.create_default_context()` with TLS 1.2 minimum, 10 MiB streaming response byte cap, total per-attempt timeout, and safe idempotent (`GET`/`HEAD`/`OPTIONS`) retries only.
- **Sandbox Isolation:** `simulate_invoice_payment` fails closed on `pk_live_*` keys before any network I/O.

### 3. Spreadsheet Formula & Macro Injection Defense
- **Calc Formula Neutralization:** Untrusted API strings written to Calc pass through `sanitize_calc_cell_value()`, prefixing values starting with `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` (or whitespace followed by formula operators) with a literal quote `'` and writing strictly via `setString()` (never `setFormula()`).
- **Safe Payment URLs:** `payment_url` values are validated as clean `https://` URLs to prevent `javascript:` or UNO script URI injection.
- **Plain-Text Writer Blocks:** Writer invoice blocks strip control characters and insert strictly via `insertString()`.

### 4. Secret Redaction & Webhook Integrity
- **Linear-Time Source-Span Redaction:** `redact_secrets()` scans raw, JSON-escaped, `\uXXXX`, `\u{...}`, `\xXX`, multi-level `\u005cu00XX`, `\/`, and `%XX` representations in O(N) time without regex backtracking, preserving valid JSON structure and safe ASCII case folding (`'İ'` U+0130 safe).
- **Offline Webhook Verification:** `verify_webhook_signature()` verifies `X-Webhook-Signature: t={ts},v1={hmac_hex}` over exact UTF-8 raw bytes with constant-time `hmac.compare_digest`, dual-`v1=` secret rotation, and a 300-second default replay window.
