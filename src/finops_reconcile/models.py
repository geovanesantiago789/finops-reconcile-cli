"""Domain models with exact Decimal monetary arithmetic."""

from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_HALF_EVEN, Decimal
from enum import StrEnum

CENT = Decimal("0.01")


def quantize_money(value: Decimal) -> Decimal:
    """Round monetary Decimal to 2 decimal places using Banker's Rounding (ROUND_HALF_EVEN)."""
    return value.quantize(CENT, rounding=ROUND_HALF_EVEN)


class PaymentMethod(StrEnum):
    CREDIT = "CREDIT"
    DEBIT = "DEBIT"
    PIX = "PIX"


class DiscrepancyKind(StrEnum):
    FEE_DIVERGENCE = "FEE_DIVERGENCE"
    AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
    MISSING_IN_GATEWAY = "MISSING_IN_GATEWAY"
    ORPHAN_IN_GATEWAY = "ORPHAN_IN_GATEWAY"
    DUPLICATE_CHARGE = "DUPLICATE_CHARGE"
    SLA_BREACH = "SLA_BREACH"
    STATISTICAL_OUTLIER = "STATISTICAL_OUTLIER"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    WARNING = "WARNING"
    INFO = "INFO"


@dataclass(frozen=True)
class LedgerRecord:
    """Internal ERP / Order Ledger expected payment record."""

    transaction_id: str
    order_ref: str
    customer_id: str
    payment_method: PaymentMethod
    gross_amount: Decimal
    currency: str
    captured_at: datetime


@dataclass(frozen=True)
class GatewaySettlementRecord:
    """Acquirer / Payment Gateway settled transaction record."""

    settlement_id: str
    transaction_id: str
    order_ref: str
    payment_method: PaymentMethod
    gross_amount: Decimal
    fee_amount: Decimal
    net_amount: Decimal
    currency: str
    captured_at: datetime
    settled_at: datetime


@dataclass(frozen=True)
class AuditFinding:
    """Single reconciliation discrepancy or statistical anomaly."""

    reference_id: str
    order_ref: str
    payment_method: str
    kind: DiscrepancyKind
    severity: Severity
    expected_amount: Decimal
    actual_amount: Decimal
    financial_impact: Decimal
    detail: str


@dataclass(frozen=True)
class ReconciliationReport:
    """Aggregated executive KPIs and itemized audit findings."""

    organization_name: str
    currency: str
    generated_at: datetime
    total_ledger_records: int
    total_gateway_records: int
    matched_clean_count: int
    discrepancy_count: int
    critical_count: int
    warning_count: int
    info_count: int
    total_ledger_gross: Decimal
    total_gateway_gross: Decimal
    total_gateway_fees: Decimal
    total_expected_fees: Decimal
    total_gateway_net: Decimal
    excess_fees_charged: Decimal
    revenue_at_risk: Decimal
    match_rate_pct: Decimal
    findings: list[AuditFinding]
