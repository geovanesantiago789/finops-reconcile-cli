"""Deterministic realistic dataset generator for demonstrations and integration testing."""

import csv
import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from finops_reconcile.models import quantize_money


def generate_sample_datasets(output_dir: Path) -> tuple[Path, Path]:
    """Create realistic ERP Ledger (CSV) and Payment Gateway Settlement (JSON) datasets."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = output_dir / "erp_ledger_sample.csv"
    gateway_path = output_dir / "gateway_settlements_sample.json"

    base_dt = datetime(2026, 11, 10, 14, 0, tzinfo=UTC)
    methods = [
        ("CREDIT", Decimal("2.49"), 30),
        ("PIX", Decimal("0.59"), 0),
        ("DEBIT", Decimal("1.19"), 1),
    ]

    ledger_rows: list[dict[str, str]] = []
    gateway_rows: list[dict[str, Any]] = []

    for idx in range(1, 13):
        method, mdr_pct, settle_days = methods[idx % len(methods)]
        gross = quantize_money(Decimal("120.00") + Decimal(idx * 17))
        fee = quantize_money(gross * (mdr_pct / Decimal("100")))
        net = quantize_money(gross - fee)
        captured = base_dt + timedelta(hours=idx)
        settled = captured + timedelta(days=settle_days, hours=4)

        tx_id = f"TX-2026-{idx:04d}"
        order_ref = f"ORD-{9000 + idx}"
        ledger_rows.append(
            {
                "transaction_id": tx_id,
                "order_ref": order_ref,
                "customer_id": f"CUST-{200 + idx}",
                "payment_method": method,
                "gross_amount": f"{gross:.2f}",
                "currency": "BRL",
                "captured_at": captured.isoformat(),
            }
        )
        gateway_rows.append(
            {
                "settlement_id": f"SET-{idx:04d}",
                "transaction_id": tx_id,
                "order_ref": order_ref,
                "payment_method": method,
                "gross_amount": f"{gross:.2f}",
                "fee_amount": f"{fee:.2f}",
                "net_amount": f"{net:.2f}",
                "currency": "BRL",
                "captured_at": captured.isoformat(),
                "settled_at": settled.isoformat(),
            }
        )

    t_miss = base_dt + timedelta(hours=20)
    ledger_rows.append(
        {
            "transaction_id": "TX-2026-0101",
            "order_ref": "ORD-9101",
            "customer_id": "CUST-301",
            "payment_method": "PIX",
            "gross_amount": "489.90",
            "currency": "BRL",
            "captured_at": t_miss.isoformat(),
        }
    )

    t_fee = base_dt + timedelta(hours=22)
    gross_fee = Decimal("1000.00")
    abusive_fee = Decimal("42.00")
    ledger_rows.append(
        {
            "transaction_id": "TX-2026-0102",
            "order_ref": "ORD-9102",
            "customer_id": "CUST-302",
            "payment_method": "CREDIT",
            "gross_amount": f"{gross_fee:.2f}",
            "currency": "BRL",
            "captured_at": t_fee.isoformat(),
        }
    )
    gateway_rows.append(
        {
            "settlement_id": "SET-0102",
            "transaction_id": "TX-2026-0102",
            "order_ref": "ORD-9102",
            "payment_method": "CREDIT",
            "gross_amount": f"{gross_fee:.2f}",
            "fee_amount": f"{abusive_fee:.2f}",
            "net_amount": f"{gross_fee - abusive_fee:.2f}",
            "currency": "BRL",
            "captured_at": t_fee.isoformat(),
            "settled_at": (t_fee + timedelta(days=30)).isoformat(),
        }
    )

    t_amt = base_dt + timedelta(hours=25)
    ledger_rows.append(
        {
            "transaction_id": "TX-2026-0103",
            "order_ref": "ORD-9103",
            "customer_id": "CUST-303",
            "payment_method": "DEBIT",
            "gross_amount": "350.00",
            "currency": "BRL",
            "captured_at": t_amt.isoformat(),
        }
    )
    gateway_rows.append(
        {
            "settlement_id": "SET-0103",
            "transaction_id": "TX-2026-0103",
            "order_ref": "ORD-9103",
            "payment_method": "DEBIT",
            "gross_amount": "300.00",
            "fee_amount": "3.57",
            "net_amount": "296.43",
            "currency": "BRL",
            "captured_at": t_amt.isoformat(),
            "settled_at": (t_amt + timedelta(days=1)).isoformat(),
        }
    )

    dup_captured = base_dt + timedelta(hours=3, minutes=5)
    gateway_rows.append(
        {
            "settlement_id": "SET-9903",
            "transaction_id": "TX-2026-DUP3",
            "order_ref": "ORD-9003",
            "payment_method": "CREDIT",
            "gross_amount": "171.00",
            "fee_amount": "4.26",
            "net_amount": "166.74",
            "currency": "BRL",
            "captured_at": dup_captured.isoformat(),
            "settled_at": (dup_captured + timedelta(days=30)).isoformat(),
        }
    )

    t_outlier = base_dt + timedelta(hours=28)
    outlier_gross = Decimal("9850.00")
    outlier_fee = quantize_money(outlier_gross * Decimal("0.0059"))
    ledger_rows.append(
        {
            "transaction_id": "TX-2026-0104",
            "order_ref": "ORD-9104",
            "customer_id": "CUST-VIP-99",
            "payment_method": "PIX",
            "gross_amount": f"{outlier_gross:.2f}",
            "currency": "BRL",
            "captured_at": t_outlier.isoformat(),
        }
    )
    gateway_rows.append(
        {
            "settlement_id": "SET-0104",
            "transaction_id": "TX-2026-0104",
            "order_ref": "ORD-9104",
            "payment_method": "PIX",
            "gross_amount": f"{outlier_gross:.2f}",
            "fee_amount": f"{outlier_fee:.2f}",
            "net_amount": f"{outlier_gross - outlier_fee:.2f}",
            "currency": "BRL",
            "captured_at": t_outlier.isoformat(),
            "settled_at": (t_outlier + timedelta(days=4)).isoformat(),
        }
    )

    t_orphan = base_dt + timedelta(hours=30)
    gateway_rows.append(
        {
            "settlement_id": "SET-0999",
            "transaction_id": "TX-2026-ORPHAN",
            "order_ref": "ORD-GHOST-77",
            "payment_method": "PIX",
            "gross_amount": "210.00",
            "fee_amount": "1.24",
            "net_amount": "208.76",
            "currency": "BRL",
            "captured_at": t_orphan.isoformat(),
            "settled_at": (t_orphan + timedelta(hours=6)).isoformat(),
        }
    )

    with ledger_path.open("w", encoding="utf-8", newline="") as csv_handle:
        writer = csv.DictWriter(csv_handle, fieldnames=list(ledger_rows[0].keys()))
        writer.writeheader()
        writer.writerows(ledger_rows)

    with gateway_path.open("w", encoding="utf-8") as json_handle:
        json.dump({"records": gateway_rows}, json_handle, indent=2, ensure_ascii=False)

    return ledger_path, gateway_path
