"""Environment-backed contractual parameters and validation thresholds."""

import os
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path

from dotenv import load_dotenv

from finops_reconcile.models import PaymentMethod

_CURRENCY_REGEX = re.compile(r"^[A-Z]{3}$")


def _parse_decimal_env(key: str, default: str, *, min_val: Decimal = Decimal("0")) -> Decimal:
    raw = os.getenv(key, default).strip()
    try:
        val = Decimal(raw)
    except InvalidOperation as exc:
        msg = f"Environment variable {key}='{raw}' is not a valid Decimal."
        raise ValueError(msg) from exc
    if not val.is_finite() or val < min_val:
        msg = f"Environment variable {key} must be a finite Decimal >= {min_val}."
        raise ValueError(msg)
    return val


def _parse_int_env(key: str, default: int, *, min_val: int = 0, max_val: int = 10_000) -> int:
    raw = os.getenv(key, str(default)).strip()
    try:
        val = int(raw)
    except ValueError as exc:
        msg = f"Environment variable {key}='{raw}' is not a valid integer."
        raise ValueError(msg) from exc
    if not (min_val <= val <= max_val):
        msg = f"Environment variable {key} must be between {min_val} and {max_val}."
        raise ValueError(msg)
    return val


@dataclass(frozen=True)
class AuditConfig:
    """Validated contractual rules for financial reconciliation."""

    organization_name: str
    currency: str
    mdr_rates_pct: dict[PaymentMethod, Decimal]
    fee_tolerance: Decimal
    sla_max_days: dict[PaymentMethod, int]
    duplicate_window_minutes: int
    mad_zscore_threshold: Decimal
    max_file_size_mb: int

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "AuditConfig":
        """Load configuration from `.env` (if present) and OS environment variables."""
        if env_file is not None and env_file.is_file():
            load_dotenv(dotenv_path=env_file, override=False)
        else:
            load_dotenv(override=False)

        org_name = os.getenv("FINOPS_ORGANIZATION_NAME", "Acme Commerce S.A.").strip()
        if not org_name:
            msg = "FINOPS_ORGANIZATION_NAME cannot be empty."
            raise ValueError(msg)

        currency = os.getenv("FINOPS_CURRENCY", "BRL").strip().upper()
        if not _CURRENCY_REGEX.match(currency):
            msg = f"Invalid FINOPS_CURRENCY '{currency}'. Expected 3-letter ISO code (e.g. BRL)."
            raise ValueError(msg)

        mdr_rates = {
            PaymentMethod.CREDIT: _parse_decimal_env("FINOPS_CONTRACT_MDR_CREDIT_PCT", "2.49"),
            PaymentMethod.DEBIT: _parse_decimal_env("FINOPS_CONTRACT_MDR_DEBIT_PCT", "1.19"),
            PaymentMethod.PIX: _parse_decimal_env("FINOPS_CONTRACT_MDR_PIX_PCT", "0.59"),
        }
        sla_days = {
            PaymentMethod.CREDIT: _parse_int_env("FINOPS_SLA_MAX_DAYS_CREDIT", 31, max_val=365),
            PaymentMethod.DEBIT: _parse_int_env("FINOPS_SLA_MAX_DAYS_DEBIT", 2, max_val=365),
            PaymentMethod.PIX: _parse_int_env("FINOPS_SLA_MAX_DAYS_PIX", 1, max_val=365),
        }

        return cls(
            organization_name=org_name,
            currency=currency,
            mdr_rates_pct=mdr_rates,
            fee_tolerance=_parse_decimal_env("FINOPS_FEE_TOLERANCE_BRL", "0.03"),
            sla_max_days=sla_days,
            duplicate_window_minutes=_parse_int_env(
                "FINOPS_DUPLICATE_WINDOW_MINUTES", 30, min_val=1, max_val=1440
            ),
            mad_zscore_threshold=_parse_decimal_env(
                "FINOPS_MAD_ZSCORE_THRESHOLD", "3.5", min_val=Decimal("1.5")
            ),
            max_file_size_mb=_parse_int_env("FINOPS_MAX_FILE_SIZE_MB", 25, min_val=1, max_val=500),
        )
