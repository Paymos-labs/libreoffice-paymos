"""Canonical Paymos SDK conformance & protocol parity tests for paymos-libreoffice.

Pins all signing vectors, webhook rotation vectors, and all 16 TON raw/friendly/v1/v2
webhook vectors from Paymos conformance contract v1, plus canonical asset, network,
currency, ID prefix, and webhook event inventories.
"""

from __future__ import annotations

import json

import pytest

from paymos_lo.constants import (
    PAYMOS_API_BASE_URL,
    PAYMOS_CRYPTO_ASSETS,
    PAYMOS_CURRENCIES,
    PAYMOS_DEPOSIT_NETWORKS,
    PAYMOS_DEPOSIT_ONLY_NETWORKS,
    PAYMOS_FIAT_CURRENCIES,
    PAYMOS_GOLD_BACKED_ASSETS,
    PAYMOS_ID_PREFIXES,
    PAYMOS_INVOICE_STATUSES,
    PAYMOS_SIMULATE_INVOICE_STAGES,
    PAYMOS_STABLECOINS,
    PAYMOS_USER_AGENT,
    PAYMOS_WEBHOOK_EVENTS,
    PAYMOS_WITHDRAWAL_NETWORKS,
    is_crypto_asset,
    is_deposit_network,
    is_deposit_only_network,
    is_fiat_currency,
    is_gold_backed_asset,
    is_stablecoin,
    is_supported_currency,
    is_webhook_event_type,
    is_withdrawal_network,
)
from paymos_lo.crypto import (
    build_canonical_query,
    build_webhook_signature_header,
    parse_webhook_event,
    sha256_body_hash,
    sign_request_headers,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)
from paymos_lo.errors import PaymosWebhookPayloadError, PaymosWebhookSignatureError

# All 16 canonical TON webhook vectors (raw, friendly, v1, v2) from Paymos contract v1.
TON_WEBHOOK_SECRET = "whsec_sdk_fixture"
TON_WEBHOOK_NOW = 1700000000
TON_WEBHOOK_VECTORS = [
    {
        "name": "invoice_raw",
        "event_id": "evt_invoice_raw",
        "event_type": "invoice.paid",
        "version": 1,
        "header": "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        "raw_body": '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["payment", "contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_raw",
        "event_id": "evt_withdrawal_raw",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        "raw_body": '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_raw",
        "event_id": "evt_refund_raw",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        "raw_body": '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["first_sender"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["invoice_id"], "inv_1"),
            (["mode"], "overpayment"),
            (["external_order_id"], "refund-order-1"),
            (["is_final"], True),
            (["created_at"], 1700000000),
            (["completed_at"], 1700000000),
        ],
    },
    {
        "name": "channel_deposit_raw",
        "event_id": "evt_channel_deposit_raw",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 1,
        "header": "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        "raw_body": '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["source_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "invoice_friendly",
        "event_id": "evt_invoice_friendly",
        "event_type": "invoice.paid",
        "version": 1,
        "header": "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        "raw_body": '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["payment", "contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_friendly",
        "event_id": "evt_withdrawal_friendly",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        "raw_body": '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_friendly",
        "event_id": "evt_refund_friendly",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        "raw_body": '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["first_sender"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["invoice_id"], "inv_1"),
            (["mode"], "overpayment"),
            (["external_order_id"], "refund-order-1"),
            (["is_final"], True),
            (["created_at"], 1700000000),
            (["completed_at"], 1700000000),
            (["type"], "refund"),
            (["project_id"], "prj_1"),
        ],
    },
    {
        "name": "channel_deposit_friendly",
        "event_id": "evt_channel_deposit_friendly",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 1,
        "header": "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        "raw_body": '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["source_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "invoice_v1",
        "event_id": "evt_invoice_v1",
        "event_type": "invoice.paid",
        "version": 1,
        "header": "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        "raw_body": '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["payment", "contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_v1",
        "event_id": "evt_withdrawal_v1",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        "raw_body": '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_v1",
        "event_id": "evt_refund_v1",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        "raw_body": '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["first_sender"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["type"], "refund"),
            (["invoice_id"], "inv_1"),
        ],
    },
    {
        "name": "channel_deposit_v1",
        "event_id": "evt_channel_deposit_v1",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 1,
        "header": "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        "raw_body": '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["source_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "invoice_v2",
        "event_id": "evt_invoice_v2",
        "event_type": "invoice.paid",
        "version": 2,
        "header": "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        "raw_body": '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["payment", "contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_v2",
        "event_id": "evt_withdrawal_v2",
        "event_type": "withdrawal.completed",
        "version": 2,
        "header": "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        "raw_body": '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_v2",
        "event_id": "evt_refund_v2",
        "event_type": "withdrawal.completed",
        "version": 2,
        "header": "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        "raw_body": '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["first_sender"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["type"], "refund"),
            (["invoice_id"], "inv_1"),
        ],
    },
    {
        "name": "channel_deposit_v2",
        "event_id": "evt_channel_deposit_v2",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 2,
        "header": "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        "raw_body": '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["source_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
]


def test_canonical_paymos_inventory() -> None:
    assert PAYMOS_API_BASE_URL == "https://api.paymos.io"
    assert PAYMOS_USER_AGENT == "paymos-libreoffice/1.0.0"

    # 4 stablecoins + 1 gold-backed asset (XAUT is never classified as a stablecoin).
    assert PAYMOS_STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert PAYMOS_GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(PAYMOS_CRYPTO_ASSETS) == 5
    assert is_stablecoin("USDT")
    assert "XAUT" not in PAYMOS_STABLECOINS
    assert is_stablecoin("XAUT") is False  # XAUT is never a stablecoin
    assert is_gold_backed_asset("XAUT")
    assert is_crypto_asset("XAUT")

    # 13 mainnet deposit networks (Tron is strictly TRC20), 11 withdrawal networks (NEAR & SUI deposit-only).
    assert len(PAYMOS_DEPOSIT_NETWORKS) == 13
    assert len(PAYMOS_WITHDRAWAL_NETWORKS) == 11
    assert PAYMOS_DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert is_deposit_network("TRC20")
    assert not is_deposit_network("tron")
    assert is_deposit_network("NEAR") and is_deposit_only_network("NEAR") and not is_withdrawal_network("NEAR")
    assert is_deposit_network("SUI") and is_deposit_only_network("SUI") and not is_withdrawal_network("SUI")
    assert is_withdrawal_network("PLASMA")

    # Exact 45 ISO-4217 fiat currencies (50 invoice currencies total).
    assert len(PAYMOS_FIAT_CURRENCIES) == 45
    assert len(set(PAYMOS_FIAT_CURRENCIES)) == 45
    assert len(PAYMOS_CURRENCIES) == 50
    assert is_fiat_currency("USD") and is_fiat_currency("TWD")
    assert is_supported_currency("XAUT") and is_supported_currency("SAR")

    # Canonical ID prefixes (never pch_).
    assert PAYMOS_ID_PREFIXES == ("inv_", "wdr_", "pc_", "pcd_", "evt_", "prj_", "price_", "whsec_")
    assert "pch_" not in PAYMOS_ID_PREFIXES

    # 18 canonical webhook event types.
    assert len(PAYMOS_WEBHOOK_EVENTS) == 18
    assert len(set(PAYMOS_WEBHOOK_EVENTS)) == 18
    assert is_webhook_event_type("invoice.paid_late")
    assert is_webhook_event_type("withdrawal.completion_rewound")
    assert is_webhook_event_type("payment_channel.deposit.confirmed")

    assert len(PAYMOS_INVOICE_STATUSES) == 9
    assert len(PAYMOS_SIMULATE_INVOICE_STAGES) == 6


def test_contract_post_signing_vector() -> None:
    body = '{"amount":"10.00"}'
    signed = sign_request_headers(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices",
        query="",
        body=body,
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.headers["Authorization"] == signed.authorization
    assert signed.headers["X-Request-Timestamp"] == "1700000000"


def test_contract_post_empty_body_signing_vector() -> None:
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""
    signed = sign_request_headers(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp=1700000000,
        method="POST",
        path="/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        query="",
        body="",
    )
    assert signed.body_hash == ""
    assert signed.string_to_sign.endswith("\n")
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="


def test_contract_get_query_signing_vector() -> None:
    query = build_canonical_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert query == "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    signed = sign_request_headers(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="GET",
        path="/v1/invoices",
        query=query,
        body="",
    )
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="


def test_contract_webhook_dual_v1_rotation_vector() -> None:
    secret = "whsec_test_secret"
    raw_body = (
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    header = (
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )
    res = verify_webhook_signature_detailed(
        raw_body, header, secret, tolerance_seconds=300, now_seconds=1700000000
    )
    assert res.valid is True
    assert res.matched_index == 1
    assert res.signature_count == 2
    assert res.skew_seconds == 0

    event = parse_webhook_event(
        raw_body, header, secret, tolerance_seconds=300, now_seconds=1700000000
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"

    # Replay window boundaries: 300s allowed, 301s rejected.
    assert verify_webhook_signature(raw_body, header, secret, tolerance_seconds=300, now_seconds=1700000300)
    assert not verify_webhook_signature(raw_body, header, secret, tolerance_seconds=300, now_seconds=1700000301)


@pytest.mark.parametrize("vector", TON_WEBHOOK_VECTORS, ids=[v["name"] for v in TON_WEBHOOK_VECTORS])
def test_all_16_contract_ton_webhook_vectors(vector: dict) -> None:
    assert len(TON_WEBHOOK_VECTORS) == 16
    raw_bytes = vector["raw_body"].encode("utf-8")
    assert verify_webhook_signature(
        raw_bytes,
        vector["header"],
        TON_WEBHOOK_SECRET,
        tolerance_seconds=300,
        now_seconds=TON_WEBHOOK_NOW,
    )
    event = parse_webhook_event(
        raw_bytes,
        vector["header"],
        TON_WEBHOOK_SECRET,
        tolerance_seconds=300,
        now_seconds=TON_WEBHOOK_NOW,
        require_known_event_type=True,
    )
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]

    for path, expected_value in vector["expect"]:
        node = event["data"]
        for key in path:
            node = node[key]
        assert node == expected_value


def test_webhook_multibyte_utf8_raw_bytes_and_fail_closed_cases() -> None:
    secret = "whsec_multibyte_secret"
    ts = 1700000000
    payload = json.dumps(
        {
            "event_id": "evt_utf8_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"note": "Оплата €50 — 決済完了 🚀"},
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    header = build_webhook_signature_header(
        "whsec_old_secret", ts, payload, secondary_secret=secret
    )
    event = parse_webhook_event(payload, header, secret, now_seconds=ts + 120)
    assert event["data"]["note"] == "Оплата €50 — 決済完了 🚀"

    # Tampered byte fails closed.
    tampered = payload.replace("€50".encode("utf-8"), "€51".encode("utf-8"))
    with pytest.raises(PaymosWebhookSignatureError) as exc_info:
        parse_webhook_event(tampered, header, secret, now_seconds=ts)
    assert exc_info.value.reason == "signature_mismatch"

    # Non-JSON signed payload raises PaymosWebhookPayloadError.
    bad_json = b"not-json"
    bad_hdr = build_webhook_signature_header(secret, ts, bad_json)
    with pytest.raises(PaymosWebhookPayloadError) as payload_err:
        parse_webhook_event(bad_json, bad_hdr, secret, now_seconds=ts)
    assert payload_err.value.reason == "invalid_json"

    # Malformed header cases fail closed.
    for bad_header in [
        "",
        None,
        "t=1700000000",
        "v1=" + "a" * 64,
        "t=01700000000,v1=" + "a" * 64,
        "t=1700000000,t=1700000000,v1=" + "a" * 64,
        "t=1700000000,v1=short",
        "t = 1700000000,v1=" + "a" * 64,
        "t=1700000000,v1=" + "a" * 64 + "\r\nX-Injected: 1",
    ]:
        assert not verify_webhook_signature(payload, bad_header, secret, now_seconds=ts)


def test_low3_crypto_rejects_rk_keys_encoded_query_controls_and_oversized_occurred_at() -> None:
    from paymos_lo.constants import MAX_PAYMOS_UNIX_TIMESTAMP
    from paymos_lo.crypto import normalize_raw_query

    # Payment-only extension rejects rk_* keys even in low-level sign_request_headers.
    with pytest.raises(ValueError, match="rk_"):
        sign_request_headers(
            api_key="rk_test_payout",
            api_secret="sk_test_secret",
            timestamp="1700000000",
            method="GET",
            path="/v1/invoices",
        )

    # Reject percent-encoded C0 / DEL control characters in raw query strings.
    for bad_query in ("?a=%00", "?a=%0a", "?a=%0D", "?a=%1f", "?a=%7f"):
        with pytest.raises(ValueError, match="control"):
            normalize_raw_query(bad_query)

    # Reject occurred_at above MAX_PAYMOS_UNIX_TIMESTAMP in webhook envelope.
    secret = "whsec_bounds_test"
    ts = 1700000000
    over_body = json.dumps(
        {
            "event_id": "evt_over",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": MAX_PAYMOS_UNIX_TIMESTAMP + 1,
            "data": {"invoice_id": "inv_1"},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    over_hdr = build_webhook_signature_header(secret, ts, over_body)
    with pytest.raises(PaymosWebhookPayloadError) as exc_info:
        parse_webhook_event(over_body, over_hdr, secret, now_seconds=ts)
    assert exc_info.value.reason == "invalid_payload"
