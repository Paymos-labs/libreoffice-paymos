# Paymos Crypto Payments for LibreOffice Calc & Writer (`paymos-libreoffice`)

Official LibreOffice extension (`.oxt`, v1.0.0) by **Paymos Labs** for creating Paymos crypto invoices, refreshing payment statuses across spreadsheets, inserting formatted invoice summaries into Writer documents, and verifying Paymos webhook signatures offline — built on LibreOffice's embedded Python 3 UNO runtime with **zero external pip dependencies**.

- **Homepage & Documentation:** https://paymos.io/docs/overview
- **Paymos Platform:** https://paymos.io
- **Source Repository:** https://github.com/Paymos-labs/libreoffice-paymos
- **Support:** support@paymos.io
- **License:** MIT

## Supported Assets, Networks & Currencies

Paymos is a custodial crypto payment processor with a unified double-entry merchant balance per asset and standard **1.0%** incoming processing fee (no Paymos withdrawal commission — standard subsidised network fee only):

- **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI`
- **1 gold-backed asset:** `XAUT` *(gold-backed asset, tracked separately from stablecoins)*
- **13 mainnet deposit networks (canonical API wire codes):**
  `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 mainnet withdrawal networks:** `NEAR` and `SUI` are deposit-only.
- **45 ISO-4217 fiat invoicing currencies:** `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `JPY`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `KRW`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `VND`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `CLP`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BHD`, `BMD`, `KWD`, `LKR`, `MMK`, `SAR`, `TWD`
- **Single canonical API origin:** `https://api.paymos.io` (shared by Sandbox `pk_test_*` and Production `pk_live_*`)

## Installation

1. Download `paymos-libreoffice-1.0.0.oxt` from Releases or `extensions.libreoffice.org`.
2. Open LibreOffice **Tools → Extension Manager** (`Ctrl+Alt+E`).
3. Click **Add…**, select `paymos-libreoffice-1.0.0.oxt`, accept the MIT license, and restart LibreOffice.
4. Access the extension from **Tools → Add-Ons → Paymos** in LibreOffice Calc or Writer.

Requirements: LibreOffice 7.4+ (Linux, macOS, Windows) with its bundled Python 3 runtime. No `pip install` required.

## Menu Commands (`Tools → Add-Ons → Paymos`)

| Command | UNO URL | Description |
|---|---|---|
| **Create Crypto Invoice…** | `io.paymos.libreoffice:createInvoice` | Creates Paymos invoice(s) from selected Calc rows (writing `invoice_id`, `payment_url`, `status`, `amount`, `currency`, `network`, `expires_at`) or opens an interactive Writer dialog to insert a plain-text invoice block at the cursor. |
| **Check Invoice Status** | `io.paymos.libreoffice:checkStatus` | Refreshes live statuses for selected `inv_*` invoice IDs in Calc or Writer (prompting for the RAM-only session secret if not yet set). |
| **Verify Webhook Signature…** | `io.paymos.libreoffice:verifyWebhook` | Opens an interactive offline verification dialog for `X-Webhook-Signature` (`t={ts},v1={hmac_hex}`) with dual-`v1=` rotation, constant-time comparison, and 300s replay protection across all 18 canonical Paymos webhook event types. |
| **Configure Paymos API…** | `io.paymos.libreoffice:configure` | Stores non-secret defaults (`pk_live_*` / `pk_test_*`, `prj_*`, `default_currency`, `default_network`) in your OS user config directory (`0o600` on POSIX) and optionally holds `api_secret` and `webhook_secret` in session RAM only. |

## Calc Spreadsheet Columns

Select either a headered range or positional columns (`amount`, `currency`, optional `network`, `external_order_id`, `description`):

| `amount` | `currency` | `network` | `external_order_id` | `description` |
|---|---|---|---|---|
| `47.00` | `USD` | | `INV-2026-001` | Consulting Milestone |
| `125.50` | `USDT` | `TRC20` | `INV-2026-002` | Retainer (Tron TRC20) |

All values returned by the API are formula-injection-sanitized before being written to Calc cells via `setString`.

## Credentials & Security Architecture

- **Payment keys only (`pk_live_*` / `pk_test_*`):** This extension creates and checks invoices only; it explicitly rejects Payout keys (`rk_*`).
- **Secrets never touch disk or documents:** `api_secret` (`sk_live_*` / `sk_test_*`) and `webhook_secret` (`whsec_*`) are **never** written to `config.json`, `.ods` spreadsheets, `.odt` documents, or LibreOffice document properties. Supply secrets via `PAYMOS_API_SECRET` / `PAYMOS_WEBHOOK_SECRET` environment variables or enter them for the active LibreOffice session only.
- **Canonical HMAC-SHA256 signing:** Signs every request with `Authorization: HMAC-SHA256 {api_key}:{base64_sig}` and `X-Request-Timestamp: {unix_seconds}` over RFC 3986 sorted queries and empty-string body hashes for body-less requests.
- **Strict transport hardening:** TLS 1.2+, fail-closed refusal of all `3xx` redirects, anti-SSRF `base_url` validation (HTTPS required for live keys even on loopback), 10 MiB streaming response cap, safe-`GET`-only retries with bounded `Retry-After`, and Sandbox simulation refused on live keys.

See [SECURITY.md](SECURITY.md) for the complete threat model and disclosure process.

## Building & Testing Locally

```bash
# Run unit, conformance, security, and .oxt package tests
pytest

# Build and validate deterministic dist/paymos-libreoffice-1.0.0.oxt
python scripts/build_oxt.py
python scripts/build_oxt.py --check
```
