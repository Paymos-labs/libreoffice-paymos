"""Canonical Paymos Merchant API constants for paymos-libreoffice.

Paymos is a custodial crypto payment processor supporting 4 stablecoins
(USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT) across 13 mainnet
deposit networks and 11 mainnet withdrawal networks (NEAR and SUI are
deposit-only), plus 45 ISO-4217 fiat invoicing currencies.
"""

from __future__ import annotations

EXTENSION_ID = "io.paymos.libreoffice"
EXTENSION_NAME = "paymos-libreoffice"
EXTENSION_VERSION = "1.0.0"

# Single canonical API origin shared by Sandbox (pk_test_*) and Production (pk_live_*).
PAYMOS_API_BASE_URL = "https://api.paymos.io"
PAYMOS_USER_AGENT = f"{EXTENSION_NAME}/{EXTENSION_VERSION}"
PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp"
PAYMOS_AUTHORIZATION_SCHEME = "HMAC-SHA256"
PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

# Transport and retry bounds.
DEFAULT_TIMEOUT_SECONDS = 20.0
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 120.0
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_PARSED_RETRY_AFTER_SECONDS = 86_400.0 * 365  # Upper bound against integer DoS

# Webhook verification bounds.
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_WEBHOOK_HEADER_LENGTH = 8_192
MAX_WEBHOOK_SIGNATURES = 16

# Max Unix timestamp in seconds (9999-12-31T23:59:59Z) matching Paymos backend bounds.
MAX_PAYMOS_UNIX_TIMESTAMP = 253_402_300_799

# Pagination bounds.
MIN_PAGE_LIMIT = 1
MAX_PAGE_LIMIT = 100

# Canonical Paymos ID prefixes.
PAYMOS_ID_PREFIXES: tuple[str, ...] = (
    "inv_",
    "wdr_",
    "pc_",
    "pcd_",
    "evt_",
    "prj_",
    "price_",
    "whsec_",
)

# Payment key prefixes accepted by this invoicing extension.
PAYMENT_KEY_PREFIXES: tuple[str, ...] = ("pk_live_", "pk_test_")
API_SECRET_PREFIXES: tuple[str, ...] = ("sk_live_", "sk_test_")
WEBHOOK_SECRET_PREFIX = "whsec_"  # nosec B105

# 4 supported stablecoins.
PAYMOS_STABLECOINS: tuple[str, ...] = (
    "USDT",
    "USDC",
    "USD1",
    "DAI",
)

# 1 supported gold-backed asset (not a stablecoin).
PAYMOS_GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
PAYMOS_CRYPTO_ASSETS: tuple[str, ...] = PAYMOS_STABLECOINS + PAYMOS_GOLD_BACKED_ASSETS

# All 13 mainnet deposit networks (canonical Paymos API wire codes; Tron is always "TRC20").
PAYMOS_DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# All 11 mainnet withdrawal networks (NEAR and SUI are deposit-only).
PAYMOS_WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

# Deposit-only networks that cannot be used for withdrawals.
PAYMOS_DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Exact 45 ISO-4217 fiat invoicing currencies supported by Paymos.
PAYMOS_FIAT_CURRENCIES: tuple[str, ...] = (
    "USD",
    "EUR",
    "GBP",
    "CHF",
    "CAD",
    "AUD",
    "NZD",
    "JPY",
    "PLN",
    "CZK",
    "DKK",
    "SEK",
    "NOK",
    "HUF",
    "RUB",
    "UAH",
    "GEL",
    "CNY",
    "HKD",
    "KRW",
    "INR",
    "IDR",
    "MYR",
    "PHP",
    "THB",
    "VND",
    "PKR",
    "SGD",
    "BRL",
    "MXN",
    "ARS",
    "CLP",
    "TRY",
    "AED",
    "ILS",
    "NGN",
    "ZAR",
    "BDT",
    "BHD",
    "BMD",
    "KWD",
    "LKR",
    "MMK",
    "SAR",
    "TWD",
)

# All 50 supported invoice currencies (5 crypto assets + 45 fiat currencies).
PAYMOS_CURRENCIES: tuple[str, ...] = PAYMOS_CRYPTO_ASSETS + PAYMOS_FIAT_CURRENCIES

# Canonical Paymos invoice statuses (9).
PAYMOS_INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

# Supported Sandbox invoice payment simulation stages (6).
PAYMOS_SIMULATE_INVOICE_STAGES: tuple[str, ...] = (
    "paid",
    "overpaid",
    "underpay",
    "cancel",
    "paid_late",
    "expire",
)

# Canonical Paymos webhook event types (18 total: 9 invoice + 6 withdrawal + 3 payment channel).
PAYMOS_INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)

PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)

PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
)

PAYMOS_WEBHOOK_EVENTS: tuple[str, ...] = (
    PAYMOS_INVOICE_WEBHOOK_EVENTS
    + PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS
    + PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS
)

_STABLECOIN_SET = frozenset(PAYMOS_STABLECOINS)
_GOLD_BACKED_SET = frozenset(PAYMOS_GOLD_BACKED_ASSETS)
_CRYPTO_ASSET_SET = frozenset(PAYMOS_CRYPTO_ASSETS)
_FIAT_CURRENCY_SET = frozenset(PAYMOS_FIAT_CURRENCIES)
_CURRENCY_SET = frozenset(PAYMOS_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(PAYMOS_DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(PAYMOS_WITHDRAWAL_NETWORKS)
_DEPOSIT_ONLY_NETWORK_SET = frozenset(PAYMOS_DEPOSIT_ONLY_NETWORKS)
_WEBHOOK_EVENT_SET = frozenset(PAYMOS_WEBHOOK_EVENTS)
_INVOICE_STATUS_SET = frozenset(PAYMOS_INVOICE_STATUSES)
_SIMULATE_INVOICE_STAGE_SET = frozenset(PAYMOS_SIMULATE_INVOICE_STAGES)


def is_stablecoin(currency: str) -> bool:
    """Return True iff currency is one of the 4 Paymos stablecoins (USDT, USDC, USD1, DAI)."""
    return isinstance(currency, str) and currency.strip().upper() in _STABLECOIN_SET


def is_gold_backed_asset(currency: str) -> bool:
    """Return True iff currency is the Paymos gold-backed asset (XAUT)."""
    return isinstance(currency, str) and currency.strip().upper() in _GOLD_BACKED_SET


def is_crypto_asset(currency: str) -> bool:
    """Return True iff currency is one of the 5 Paymos crypto assets."""
    return isinstance(currency, str) and currency.strip().upper() in _CRYPTO_ASSET_SET


def is_fiat_currency(currency: str) -> bool:
    """Return True iff currency is one of the 45 Paymos ISO-4217 fiat currencies."""
    return isinstance(currency, str) and currency.strip().upper() in _FIAT_CURRENCY_SET


def is_supported_currency(currency: str) -> bool:
    """Return True iff currency is one of the 50 Paymos invoice currencies."""
    return isinstance(currency, str) and currency.strip().upper() in _CURRENCY_SET


def is_deposit_network(network: str) -> bool:
    """Return True iff network is one of the 13 canonical Paymos deposit network wire codes."""
    return isinstance(network, str) and network.strip().upper() in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: str) -> bool:
    """Return True iff network is one of the 11 canonical Paymos withdrawal network wire codes."""
    return isinstance(network, str) and network.strip().upper() in _WITHDRAWAL_NETWORK_SET


def is_deposit_only_network(network: str) -> bool:
    """Return True iff network is deposit-only (NEAR or SUI)."""
    return isinstance(network, str) and network.strip().upper() in _DEPOSIT_ONLY_NETWORK_SET


def is_webhook_event_type(event_type: str) -> bool:
    """Return True iff event_type is one of the 18 canonical Paymos webhook event types."""
    return isinstance(event_type, str) and event_type.strip() in _WEBHOOK_EVENT_SET


def is_invoice_status(status: str) -> bool:
    """Return True iff status is one of the 9 canonical Paymos invoice statuses."""
    return isinstance(status, str) and status.strip() in _INVOICE_STATUS_SET


def is_simulate_invoice_stage(stage: str) -> bool:
    """Return True iff stage is a valid Sandbox invoice simulation stage."""
    return isinstance(stage, str) and stage.strip() in _SIMULATE_INVOICE_STAGE_SET
