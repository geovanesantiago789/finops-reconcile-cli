"""Safe CSV and JSON dataset parsers with strict schema and file-size validation."""

import csv
import json
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from finops_reconcile.models import (
    GatewaySettlementRecord,
    LedgerRecord,
    PaymentMethod,
    quantize_money,
)

_ALLOWED_EXTENSIONS = frozenset({".csv", ".json"})


class DatasetValidationError(ValueError):
    """Raised when an input financial file fails security or schema validation."""


def _validate_input_file(path: Path, max_file_size_mb: int) -> Path:
    resolved = path.resolve()
    if not resolved.exists() or not resolved.is_file():
        raise DatasetValidationError(f"Input dataset not found or not a regular file: {path}")

    if resolved.suffix.lower() not in _ALLOWED_EXTENSIONS:
        raise DatasetValidationError(
            f"Unsupported file format '{resolved.suffix}'. Only .csv and .json are accepted."
        )

    max_bytes = max_file_size_mb * 1024 * 1024
    size_bytes = resolved.stat().st_size
    if size_bytes > max_bytes:
        raise DatasetValidationError(
            f"File '{resolved.name}' exceeds maximum allowed size of {max_file_size_mb} MB."
        )
    if size_bytes == 0:
        raise DatasetValidationError(f"File '{resolved.name}' is empty.")
    return resolved


def _read_raw_rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise DatasetValidationError(f"CSV file '{path.name}' is missing headers.")
            return [dict(row) for row in reader]

    with path.open("r", encoding="utf-8") as handle:
        try:
            payload = json.load(handle)
        except json.JSONDecodeError as exc:
            raise DatasetValidationError(f"Malformed JSON in '{path.name}': {exc.msg}") from exc

    if isinstance(payload, dict) and isinstance(payload.get("records"), list):
        raw_list = payload["records"]
    elif isinstance(payload, list):
        raw_list = payload
    else:
        raise DatasetValidationError(
            f"JSON file '{path.name}' must contain an array of objects or a 'records' array."
        )

    if not all(isinstance(item, dict) for item in raw_list):
        raise DatasetValidationError(f"Every record in '{path.name}' must be a JSON object.")
    return raw_list


def _parse_money(raw: Any, field_name: str, row_num: int, *, allow_zero: bool = False) -> Decimal:
    if raw is None or str(raw).strip() == "":
        raise DatasetValidationError(f"Row {row_num}: missing required field '{field_name}'.")
    try:
        dec = Decimal(str(raw).strip())
    except InvalidOperation as exc:
        raise DatasetValidationError(
            f"Row {row_num}: invalid monetary value '{raw}' in '{field_name}'."
        ) from exc

    if not dec.is_finite():
        raise DatasetValidationError(f"Row {row_num}: non-finite monetary value in '{field_name}'.")
    min_allowed = Decimal("0.00") if allow_zero else Decimal("0.01")
    if dec < min_allowed:
        raise DatasetValidationError(
            f"Row {row_num}: '{field_name}' must be >= {min_allowed} (got {dec})."
        )
    return quantize_money(dec)


def _parse_iso_datetime(raw: Any, field_name: str, row_num: int) -> datetime:
    if raw is None or str(raw).strip() == "":
        raise DatasetValidationError(f"Row {row_num}: missing timestamp field '{field_name}'.")
    text = str(raw).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise DatasetValidationError(
            f"Row {row_num}: invalid ISO-8601 timestamp '{raw}' in '{field_name}'."
        ) from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_method(raw: Any, row_num: int) -> PaymentMethod:
    normalized = str(raw or "").strip().upper()
    try:
        return PaymentMethod(normalized)
    except ValueError as exc:
        allowed = ", ".join(m.value for m in PaymentMethod)
        raise DatasetValidationError(
            f"Row {row_num}: unsupported payment_method '{raw}'. Allowed: {allowed}."
        ) from exc


def _require_text(row: dict[str, Any], field_name: str, row_num: int) -> str:
    val = str(row.get(field_name) or "").strip()
    if not val:
        raise DatasetValidationError(f"Row {row_num}: empty or missing '{field_name}'.")
    if len(val) > 128:
        raise DatasetValidationError(f"Row {row_num}: '{field_name}' exceeds 128 characters.")
    return val


def load_ledger_records(
    path: Path,
    *,
    expected_currency: str = "BRL",
    max_file_size_mb: int = 25,
) -> list[LedgerRecord]:
    """Load and validate internal ERP ledger transactions from CSV or JSON."""
    safe_path = _validate_input_file(path, max_file_size_mb)
    rows = _read_raw_rows(safe_path)
    records: list[LedgerRecord] = []
    seen_tx_ids: set[str] = set()

    for idx, row in enumerate(rows, start=1):
        tx_id = _require_text(row, "transaction_id", idx)
        if tx_id in seen_tx_ids:
            raise DatasetValidationError(
                f"Ledger row {idx}: duplicate primary transaction_id '{tx_id}'."
            )
        seen_tx_ids.add(tx_id)

        currency = _require_text(row, "currency", idx).upper()
        if currency != expected_currency.upper():
            raise DatasetValidationError(
                f"Ledger row {idx}: currency '{currency}' does not match '{expected_currency}'."
            )

        records.append(
            LedgerRecord(
                transaction_id=tx_id,
                order_ref=_require_text(row, "order_ref", idx),
                customer_id=_require_text(row, "customer_id", idx),
                payment_method=_parse_method(row.get("payment_method"), idx),
                gross_amount=_parse_money(row.get("gross_amount"), "gross_amount", idx),
                currency=currency,
                captured_at=_parse_iso_datetime(row.get("captured_at"), "captured_at", idx),
            )
        )
    return records


def load_gateway_records(
    path: Path,
    *,
    expected_currency: str = "BRL",
    max_file_size_mb: int = 25,
) -> list[GatewaySettlementRecord]:
    """Load and validate acquirer / payment gateway settlements from CSV or JSON."""
    safe_path = _validate_input_file(path, max_file_size_mb)
    rows = _read_raw_rows(safe_path)
    records: list[GatewaySettlementRecord] = []
    seen_settlement_ids: set[str] = set()

    for idx, row in enumerate(rows, start=1):
        settlement_id = _require_text(row, "settlement_id", idx)
        if settlement_id in seen_settlement_ids:
            raise DatasetValidationError(
                f"Gateway row {idx}: duplicate settlement_id '{settlement_id}'."
            )
        seen_settlement_ids.add(settlement_id)

        currency = _require_text(row, "currency", idx).upper()
        if currency != expected_currency.upper():
            raise DatasetValidationError(
                f"Gateway row {idx}: currency '{currency}' does not match '{expected_currency}'."
            )

        gross = _parse_money(row.get("gross_amount"), "gross_amount", idx)
        fee = _parse_money(row.get("fee_amount"), "fee_amount", idx, allow_zero=True)
        net = _parse_money(row.get("net_amount"), "net_amount", idx, allow_zero=True)
        if abs((gross - fee) - net) > Decimal("0.01"):
            raise DatasetValidationError(
                f"Gateway row {idx}: inconsistent accounting "
                f"(gross {gross} - fee {fee} != net {net})."
            )

        captured_at = _parse_iso_datetime(row.get("captured_at"), "captured_at", idx)
        settled_at = _parse_iso_datetime(row.get("settled_at"), "settled_at", idx)
        if settled_at < captured_at:
            raise DatasetValidationError(
                f"Gateway row {idx}: settled_at cannot precede captured_at."
            )

        records.append(
            GatewaySettlementRecord(
                settlement_id=settlement_id,
                transaction_id=_require_text(row, "transaction_id", idx),
                order_ref=_require_text(row, "order_ref", idx),
                payment_method=_parse_method(row.get("payment_method"), idx),
                gross_amount=gross,
                fee_amount=fee,
                net_amount=net,
                currency=currency,
                captured_at=captured_at,
                settled_at=settled_at,
            )
        )
    return records
