"""Unit and CLI integration tests for FinOps Reconcile CLI Engine."""

import csv
import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from typer.testing import CliRunner

from finops_reconcile.cli import app
from finops_reconcile.config import AuditConfig
from finops_reconcile.engine import reconcile_datasets
from finops_reconcile.exporters import (
    export_csv_findings,
    export_html_report,
    sanitize_csv_cell,
)
from finops_reconcile.models import (
    DiscrepancyKind,
    GatewaySettlementRecord,
    LedgerRecord,
    PaymentMethod,
    quantize_money,
)
from finops_reconcile.parsers import (
    DatasetValidationError,
    load_gateway_records,
    load_ledger_records,
)

runner = CliRunner()


def _default_config() -> AuditConfig:
    return AuditConfig(
        organization_name="Unit Test Fintech",
        currency="BRL",
        mdr_rates_pct={
            PaymentMethod.CREDIT: Decimal("2.49"),
            PaymentMethod.DEBIT: Decimal("1.19"),
            PaymentMethod.PIX: Decimal("0.59"),
        },
        fee_tolerance=Decimal("0.03"),
        sla_max_days={
            PaymentMethod.CREDIT: 31,
            PaymentMethod.DEBIT: 2,
            PaymentMethod.PIX: 1,
        },
        duplicate_window_minutes=30,
        mad_zscore_threshold=Decimal("3.5"),
        max_file_size_mb=10,
    )


def test_decimal_bankers_rounding_precision() -> None:
    total = quantize_money(Decimal("0.10") + Decimal("0.20"))
    assert total == Decimal("0.30")
    assert quantize_money(Decimal("10.005")) == Decimal("10.00")
    assert quantize_money(Decimal("10.015")) == Decimal("10.02")


@pytest.mark.parametrize(
    ("malicious_payload", "expected_safe"),
    [
        ("=CMD|'/C calc'!A0", "'=CMD|'/C calc'!A0"),
        ("+SUM(A1:A10)", "'+SUM(A1:A10)"),
        ("-100+200", "'-100+200"),
        ("@IMPORTXML(url)", "'@IMPORTXML(url)"),
        ("ORD-9001", "ORD-9001"),
    ],
)
def test_owasp_csv_formula_injection_defense(
    malicious_payload: str,
    expected_safe: str,
) -> None:
    assert sanitize_csv_cell(malicious_payload) == expected_safe


def test_reconciliation_engine_detects_all_discrepancy_classes() -> None:
    cfg = _default_config()
    t0 = datetime(2026, 11, 15, 10, 0, tzinfo=UTC)

    ledger = [
        LedgerRecord("TX-1", "ORD-1", "C-1", PaymentMethod.PIX, Decimal("100.00"), "BRL", t0),
        LedgerRecord("TX-2", "ORD-2", "C-2", PaymentMethod.PIX, Decimal("250.00"), "BRL", t0),
        LedgerRecord("TX-3", "ORD-3", "C-3", PaymentMethod.CREDIT, Decimal("300.00"), "BRL", t0),
        LedgerRecord("TX-4", "ORD-4", "C-4", PaymentMethod.DEBIT, Decimal("200.00"), "BRL", t0),
        LedgerRecord("TX-5", "ORD-5", "C-5", PaymentMethod.PIX, Decimal("110.00"), "BRL", t0),
        LedgerRecord("TX-6", "ORD-6", "C-6", PaymentMethod.PIX, Decimal("8500.00"), "BRL", t0),
    ]

    gateway = [
        GatewaySettlementRecord(
            "S-1",
            "TX-1",
            "ORD-1",
            PaymentMethod.PIX,
            Decimal("100.00"),
            Decimal("0.59"),
            Decimal("99.41"),
            "BRL",
            t0,
            t0 + timedelta(hours=2),
        ),
        GatewaySettlementRecord(
            "S-1-DUP",
            "TX-1-DUP",
            "ORD-1",
            PaymentMethod.PIX,
            Decimal("100.00"),
            Decimal("0.59"),
            Decimal("99.41"),
            "BRL",
            t0 + timedelta(minutes=4),
            t0 + timedelta(hours=2),
        ),
        GatewaySettlementRecord(
            "S-3",
            "TX-3",
            "ORD-3",
            PaymentMethod.CREDIT,
            Decimal("300.00"),
            Decimal("15.00"),
            Decimal("285.00"),
            "BRL",
            t0,
            t0 + timedelta(days=30),
        ),
        GatewaySettlementRecord(
            "S-4",
            "TX-4",
            "ORD-4",
            PaymentMethod.DEBIT,
            Decimal("180.00"),
            Decimal("2.14"),
            Decimal("177.86"),
            "BRL",
            t0,
            t0 + timedelta(days=6),
        ),
        GatewaySettlementRecord(
            "S-5",
            "TX-5",
            "ORD-5",
            PaymentMethod.PIX,
            Decimal("110.00"),
            Decimal("0.65"),
            Decimal("109.35"),
            "BRL",
            t0,
            t0 + timedelta(hours=1),
        ),
        GatewaySettlementRecord(
            "S-6",
            "TX-6",
            "ORD-6",
            PaymentMethod.PIX,
            Decimal("8500.00"),
            Decimal("50.15"),
            Decimal("8449.85"),
            "BRL",
            t0,
            t0 + timedelta(hours=1),
        ),
        GatewaySettlementRecord(
            "S-ORPHAN",
            "TX-999",
            "ORD-GHOST",
            PaymentMethod.PIX,
            Decimal("90.00"),
            Decimal("0.53"),
            Decimal("89.47"),
            "BRL",
            t0,
            t0 + timedelta(hours=3),
        ),
    ]

    report = reconcile_datasets(ledger, gateway, cfg)
    kinds = {finding.kind for finding in report.findings}
    assert DiscrepancyKind.MISSING_IN_GATEWAY in kinds
    assert DiscrepancyKind.DUPLICATE_CHARGE in kinds
    assert DiscrepancyKind.FEE_DIVERGENCE in kinds
    assert DiscrepancyKind.AMOUNT_MISMATCH in kinds
    assert DiscrepancyKind.SLA_BREACH in kinds
    assert DiscrepancyKind.ORPHAN_IN_GATEWAY in kinds
    assert DiscrepancyKind.STATISTICAL_OUTLIER in kinds
    assert report.matched_clean_count == 3
    assert report.excess_fees_charged == Decimal("7.53")
    assert report.revenue_at_risk == Decimal("377.53")


def test_html_and_csv_exporters_escape_xss_and_formula_injection(tmp_path: Path) -> None:
    cfg = AuditConfig(
        organization_name="<script>alert('xss')</script>",
        currency="BRL",
        mdr_rates_pct=_default_config().mdr_rates_pct,
        fee_tolerance=Decimal("0.03"),
        sla_max_days=_default_config().sla_max_days,
        duplicate_window_minutes=30,
        mad_zscore_threshold=Decimal("3.5"),
        max_file_size_mb=10,
    )
    t0 = datetime(2026, 11, 15, 10, 0, tzinfo=UTC)
    ledger = [
        LedgerRecord(
            "TX-XSS",
            '=HYPERLINK("http://evil")',
            "CUST-1",
            PaymentMethod.PIX,
            Decimal("50.00"),
            "BRL",
            t0,
        )
    ]
    report = reconcile_datasets(ledger, [], cfg)

    html_file = export_html_report(report, tmp_path / "report.html")
    html_text = html_file.read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in html_text
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_text

    csv_file = export_csv_findings(report, tmp_path / "findings.csv")
    with csv_file.open("r", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["order_ref"].startswith("'=HYPERLINK")


def test_parser_rejects_inconsistent_accounting_and_bad_extensions(tmp_path: Path) -> None:
    bad_ext = tmp_path / "ledger.txt"
    bad_ext.write_text("invalid", encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="Unsupported file format"):
        load_ledger_records(bad_ext)

    bad_accounting = tmp_path / "gateway_bad.json"
    bad_accounting.write_text(
        json.dumps(
            [
                {
                    "settlement_id": "S-1",
                    "transaction_id": "TX-1",
                    "order_ref": "ORD-1",
                    "payment_method": "PIX",
                    "gross_amount": "100.00",
                    "fee_amount": "5.00",
                    "net_amount": "50.00",
                    "currency": "BRL",
                    "captured_at": "2026-11-10T10:00:00Z",
                    "settled_at": "2026-11-10T12:00:00Z",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(DatasetValidationError, match="inconsistent accounting"):
        load_gateway_records(bad_accounting)


def test_cli_end_to_end_generate_audit_and_ci_gate(tmp_path: Path) -> None:
    sample_dir = tmp_path / "samples"
    out_dir = tmp_path / "reports"

    gen_result = runner.invoke(app, ["generate-sample", "--output-dir", str(sample_dir)])
    assert gen_result.exit_code == 0

    ledger_path = sample_dir / "erp_ledger_sample.csv"
    gateway_path = sample_dir / "gateway_settlements_sample.json"
    assert ledger_path.is_file()
    assert gateway_path.is_file()

    audit_ok = runner.invoke(
        app,
        [
            "audit",
            "--ledger",
            str(ledger_path),
            "--gateway",
            str(gateway_path),
            "--output-dir",
            str(out_dir),
        ],
    )
    assert audit_ok.exit_code == 0
    assert (out_dir / "audit_report.html").is_file()
    assert (out_dir / "audit_summary.json").is_file()
    assert (out_dir / "audit_discrepancies.csv").is_file()

    summary_json = json.loads((out_dir / "audit_summary.json").read_text(encoding="utf-8"))
    assert summary_json["critical_count"] >= 3

    audit_gate = runner.invoke(
        app,
        [
            "audit",
            "--ledger",
            str(ledger_path),
            "--gateway",
            str(gateway_path),
            "--output-dir",
            str(out_dir),
            "--fail-on-critical",
        ],
    )
    assert audit_gate.exit_code == 2

    rules_res = runner.invoke(app, ["rules"])
    assert rules_res.exit_code == 0
