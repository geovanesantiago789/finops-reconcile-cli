"""Core financial reconciliation, MDR fee audit, SLA verification, and MAD outlier engine."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from finops_reconcile.config import AuditConfig
from finops_reconcile.models import (
    AuditFinding,
    DiscrepancyKind,
    GatewaySettlementRecord,
    LedgerRecord,
    ReconciliationReport,
    Severity,
    quantize_money,
)

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.WARNING: 1,
    Severity.INFO: 2,
}


def _decimal_median(values: list[Decimal]) -> Decimal:
    ordered = sorted(values)
    count = len(ordered)
    mid = count // 2
    if count % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / Decimal("2")


def _detect_mad_outliers(
    ledger_records: list[LedgerRecord],
    threshold: Decimal,
) -> list[AuditFinding]:
    """Detect high-value statistical outliers using Robust Z-Score (Median Absolute Deviation)."""
    if len(ledger_records) < 5:
        return []

    amounts = [rec.gross_amount for rec in ledger_records]
    median_val = _decimal_median(amounts)
    abs_deviations = [abs(val - median_val) for val in amounts]
    mad = _decimal_median(abs_deviations)
    if mad == Decimal("0"):
        return []

    outliers: list[AuditFinding] = []
    scale = Decimal("0.6745")
    for rec in ledger_records:
        if rec.gross_amount <= median_val:
            continue
        modified_z = (scale * (rec.gross_amount - median_val)) / mad
        if modified_z >= threshold:
            z_rounded = quantize_money(modified_z)
            outliers.append(
                AuditFinding(
                    reference_id=rec.transaction_id,
                    order_ref=rec.order_ref,
                    payment_method=rec.payment_method.value,
                    kind=DiscrepancyKind.STATISTICAL_OUTLIER,
                    severity=Severity.INFO,
                    expected_amount=quantize_money(median_val),
                    actual_amount=rec.gross_amount,
                    financial_impact=Decimal("0.00"),
                    detail=(
                        f"High-value outlier (Robust MAD Z-Score={z_rounded} >= {threshold}; "
                        f"dataset median={quantize_money(median_val)})."
                    ),
                )
            )
    return outliers


def reconcile_datasets(
    ledger_records: list[LedgerRecord],
    gateway_records: list[GatewaySettlementRecord],
    config: AuditConfig,
    *,
    generated_at: datetime | None = None,
) -> ReconciliationReport:
    """Execute deterministic multi-stage financial reconciliation and anomaly audit."""
    now = generated_at or datetime.now(UTC)
    findings: list[AuditFinding] = []

    duplicate_settlement_ids: set[str] = set()
    dup_window = timedelta(minutes=config.duplicate_window_minutes)
    grouped_by_order: dict[tuple[str, Decimal, str], list[GatewaySettlementRecord]] = defaultdict(
        list
    )

    for gw in gateway_records:
        grouped_by_order[(gw.order_ref, gw.gross_amount, gw.payment_method.value)].append(gw)

    for (_order_ref, _gross, _method), bucket in grouped_by_order.items():
        if len(bucket) < 2:
            continue
        ordered_bucket = sorted(bucket, key=lambda item: item.captured_at)
        anchor = ordered_bucket[0]
        for candidate in ordered_bucket[1:]:
            if (candidate.captured_at - anchor.captured_at) <= dup_window:
                duplicate_settlement_ids.add(candidate.settlement_id)
                findings.append(
                    AuditFinding(
                        reference_id=candidate.settlement_id,
                        order_ref=candidate.order_ref,
                        payment_method=candidate.payment_method.value,
                        kind=DiscrepancyKind.DUPLICATE_CHARGE,
                        severity=Severity.CRITICAL,
                        expected_amount=Decimal("0.00"),
                        actual_amount=candidate.gross_amount,
                        financial_impact=candidate.gross_amount,
                        detail=(
                            f"Duplicate charge for order '{candidate.order_ref}' settled within "
                            f"{config.duplicate_window_minutes}m of '{anchor.settlement_id}'."
                        ),
                    )
                )
            else:
                anchor = candidate

    gateway_by_tx: dict[str, GatewaySettlementRecord] = {}
    for gw in gateway_records:
        if gw.settlement_id in duplicate_settlement_ids:
            continue
        if gw.transaction_id not in gateway_by_tx:
            gateway_by_tx[gw.transaction_id] = gw

    matched_gateway_tx_ids: set[str] = set()
    matched_clean_count = 0
    revenue_at_risk = sum(
        (f.financial_impact for f in findings if f.kind == DiscrepancyKind.DUPLICATE_CHARGE),
        start=Decimal("0.00"),
    )
    excess_fees_charged = Decimal("0.00")
    total_expected_fees = Decimal("0.00")

    for ledger in ledger_records:
        gw_match = gateway_by_tx.get(ledger.transaction_id)
        if gw_match is None:
            revenue_at_risk += ledger.gross_amount
            findings.append(
                AuditFinding(
                    reference_id=ledger.transaction_id,
                    order_ref=ledger.order_ref,
                    payment_method=ledger.payment_method.value,
                    kind=DiscrepancyKind.MISSING_IN_GATEWAY,
                    severity=Severity.CRITICAL,
                    expected_amount=ledger.gross_amount,
                    actual_amount=Decimal("0.00"),
                    financial_impact=ledger.gross_amount,
                    detail=(
                        f"Paid ERP order '{ledger.order_ref}' missing from gateway settlement."
                    ),
                )
            )
            continue

        matched_gateway_tx_ids.add(gw_match.transaction_id)
        pair_has_discrepancy = False

        if gw_match.gross_amount != ledger.gross_amount:
            pair_has_discrepancy = True
            diff = abs(ledger.gross_amount - gw_match.gross_amount)
            if gw_match.gross_amount < ledger.gross_amount:
                revenue_at_risk += ledger.gross_amount - gw_match.gross_amount
            findings.append(
                AuditFinding(
                    reference_id=ledger.transaction_id,
                    order_ref=ledger.order_ref,
                    payment_method=ledger.payment_method.value,
                    kind=DiscrepancyKind.AMOUNT_MISMATCH,
                    severity=Severity.CRITICAL,
                    expected_amount=ledger.gross_amount,
                    actual_amount=gw_match.gross_amount,
                    financial_impact=diff,
                    detail=(
                        f"Gross amount mismatch: ERP={ledger.gross_amount} vs "
                        f"Gateway={gw_match.gross_amount}."
                    ),
                )
            )

        contract_mdr_pct = config.mdr_rates_pct[gw_match.payment_method]
        expected_fee = quantize_money(
            gw_match.gross_amount * (contract_mdr_pct / Decimal("100"))
        )
        total_expected_fees += expected_fee
        fee_overcharge = gw_match.fee_amount - expected_fee

        if fee_overcharge > config.fee_tolerance:
            pair_has_discrepancy = True
            excess_fees_charged += fee_overcharge
            revenue_at_risk += fee_overcharge
            actual_pct = quantize_money((gw_match.fee_amount / gw_match.gross_amount) * 100)
            findings.append(
                AuditFinding(
                    reference_id=ledger.transaction_id,
                    order_ref=ledger.order_ref,
                    payment_method=gw_match.payment_method.value,
                    kind=DiscrepancyKind.FEE_DIVERGENCE,
                    severity=Severity.WARNING,
                    expected_amount=expected_fee,
                    actual_amount=gw_match.fee_amount,
                    financial_impact=fee_overcharge,
                    detail=(
                        f"MDR fee overcharge: charged {gw_match.fee_amount} ({actual_pct}%) vs "
                        f"contractual {expected_fee} ({contract_mdr_pct}%)."
                    ),
                )
            )

        settlement_days = (gw_match.settled_at.date() - gw_match.captured_at.date()).days
        allowed_days = config.sla_max_days[gw_match.payment_method]
        if settlement_days > allowed_days:
            pair_has_discrepancy = True
            findings.append(
                AuditFinding(
                    reference_id=ledger.transaction_id,
                    order_ref=ledger.order_ref,
                    payment_method=gw_match.payment_method.value,
                    kind=DiscrepancyKind.SLA_BREACH,
                    severity=Severity.WARNING,
                    expected_amount=Decimal(allowed_days),
                    actual_amount=Decimal(settlement_days),
                    financial_impact=Decimal("0.00"),
                    detail=(
                        f"Settlement SLA breached: D+{settlement_days} exceeded "
                        f"contractual D+{allowed_days} limit."
                    ),
                )
            )

        if not pair_has_discrepancy:
            matched_clean_count += 1

    for gw in gateway_records:
        if gw.settlement_id in duplicate_settlement_ids:
            continue
        if gw.transaction_id not in matched_gateway_tx_ids:
            contract_pct = config.mdr_rates_pct[gw.payment_method]
            total_expected_fees += quantize_money(
                gw.gross_amount * (contract_pct / Decimal("100"))
            )
            findings.append(
                AuditFinding(
                    reference_id=gw.settlement_id,
                    order_ref=gw.order_ref,
                    payment_method=gw.payment_method.value,
                    kind=DiscrepancyKind.ORPHAN_IN_GATEWAY,
                    severity=Severity.WARNING,
                    expected_amount=Decimal("0.00"),
                    actual_amount=gw.gross_amount,
                    financial_impact=gw.gross_amount,
                    detail=(
                        f"Gateway settlement '{gw.settlement_id}' (tx '{gw.transaction_id}') "
                        "has no matching order in internal ERP ledger."
                    ),
                )
            )

    findings.extend(_detect_mad_outliers(ledger_records, config.mad_zscore_threshold))
    findings.sort(
        key=lambda item: (
            _SEVERITY_ORDER[item.severity],
            -item.financial_impact,
            item.reference_id,
        )
    )

    critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    warning_count = sum(1 for f in findings if f.severity == Severity.WARNING)
    info_count = sum(1 for f in findings if f.severity == Severity.INFO)
    discrepancy_count = critical_count + warning_count

    total_ledger_gross = quantize_money(
        sum((r.gross_amount for r in ledger_records), start=Decimal("0.00"))
    )
    total_gateway_gross = quantize_money(
        sum((r.gross_amount for r in gateway_records), start=Decimal("0.00"))
    )
    total_gateway_fees = quantize_money(
        sum((r.fee_amount for r in gateway_records), start=Decimal("0.00"))
    )
    total_gateway_net = quantize_money(
        sum((r.net_amount for r in gateway_records), start=Decimal("0.00"))
    )

    match_rate = (
        quantize_money((Decimal(matched_clean_count) / Decimal(len(ledger_records))) * 100)
        if ledger_records
        else Decimal("100.00")
    )

    return ReconciliationReport(
        organization_name=config.organization_name,
        currency=config.currency,
        generated_at=now,
        total_ledger_records=len(ledger_records),
        total_gateway_records=len(gateway_records),
        matched_clean_count=matched_clean_count,
        discrepancy_count=discrepancy_count,
        critical_count=critical_count,
        warning_count=warning_count,
        info_count=info_count,
        total_ledger_gross=total_ledger_gross,
        total_gateway_gross=total_gateway_gross,
        total_gateway_fees=total_gateway_fees,
        total_expected_fees=quantize_money(total_expected_fees),
        total_gateway_net=total_gateway_net,
        excess_fees_charged=quantize_money(excess_fees_charged),
        revenue_at_risk=quantize_money(revenue_at_risk),
        match_rate_pct=match_rate,
        findings=findings,
    )
