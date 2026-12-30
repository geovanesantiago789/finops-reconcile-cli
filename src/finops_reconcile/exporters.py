"""Multi-format audit report exporters (JSON, OWASP-safe CSV, and XSS-safe Executive HTML)."""

import csv
import html
import json
from dataclasses import asdict
from decimal import Decimal
from pathlib import Path
from typing import Any

from finops_reconcile.models import ReconciliationReport, Severity

_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula payloads (OWASP CSV Formula Injection defense)."""
    text = str(value)
    if text.startswith(_DANGEROUS_CSV_PREFIXES):
        return f"'{text}"
    return text


def _json_default(obj: Any) -> str:
    if isinstance(obj, Decimal):
        return f"{obj:.2f}"
    if hasattr(obj, "isoformat"):
        return str(obj.isoformat())
    return str(obj)


def export_json_report(report: ReconciliationReport, destination: Path) -> Path:
    """Write machine-readable JSON audit report for data pipelines and CI/CD."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = asdict(report)
    with destination.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False, default=_json_default)
    return destination


def export_csv_findings(report: ReconciliationReport, destination: Path) -> Path:
    """Write itemized audit discrepancies to a formula-injection-safe CSV file."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    headers = [
        "severity",
        "kind",
        "reference_id",
        "order_ref",
        "payment_method",
        "expected_amount",
        "actual_amount",
        "financial_impact",
        "detail",
    ]
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        for item in report.findings:
            writer.writerow(
                [
                    sanitize_csv_cell(item.severity.value),
                    sanitize_csv_cell(item.kind.value),
                    sanitize_csv_cell(item.reference_id),
                    sanitize_csv_cell(item.order_ref),
                    sanitize_csv_cell(item.payment_method),
                    f"{item.expected_amount:.2f}",
                    f"{item.actual_amount:.2f}",
                    f"{item.financial_impact:.2f}",
                    sanitize_csv_cell(item.detail),
                ]
            )
    return destination


def export_html_report(report: ReconciliationReport, destination: Path) -> Path:
    """Render a self-contained, XSS-escaped Executive HTML Audit Report."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    org = html.escape(report.organization_name)
    cur = html.escape(report.currency)
    gen_ts = html.escape(report.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"))

    badge_colors = {
        Severity.CRITICAL: ("#FEE2E2", "#991B1B"),
        Severity.WARNING: ("#FEF3C7", "#92400E"),
        Severity.INFO: ("#DBEAFE", "#1E40AF"),
    }

    rows_html: list[str] = []
    for item in report.findings:
        bg, fg = badge_colors[item.severity]
        rows_html.append(
            "<tr>"
            f"<td><span class='badge' style='background:{bg};color:{fg}'>"
            f"{html.escape(item.severity.value)}</span></td>"
            f"<td><code>{html.escape(item.kind.value)}</code></td>"
            f"<td><code>{html.escape(item.reference_id)}</code></td>"
            f"<td>{html.escape(item.order_ref)}</td>"
            f"<td>{html.escape(item.payment_method)}</td>"
            f"<td class='num'>{cur} {item.expected_amount:,.2f}</td>"
            f"<td class='num'>{cur} {item.actual_amount:,.2f}</td>"
            f"<td class='num impact'>{cur} {item.financial_impact:,.2f}</td>"
            f"<td>{html.escape(item.detail)}</td>"
            "</tr>"
        )

    findings_body = (
        "\n".join(rows_html)
        if rows_html
        else "<tr><td colspan='9' style='text-align:center'>No discrepancies detected.</td></tr>"
    )

    document = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>FinOps Audit Report — {org}</title>
  <style>
    :root {{ --bg:#0f172a; --card:#1e293b; --text:#f8fafc; --muted:#94a3b8; --border:#334155; }}
    body {{ font-family: system-ui, -apple-system, sans-serif; background:var(--bg);
           color:var(--text); margin:0; padding:2rem; line-height:1.5; }}
    .container {{ max-width: 1240px; margin: 0 auto; }}
    header {{ display:flex; justify-content:space-between; align-items:baseline;
              border-bottom:1px solid var(--border); padding-bottom:1rem; margin-bottom:1.5rem; }}
    h1 {{ margin:0; font-size:1.5rem; }}
    .meta {{ color:var(--muted); font-size:0.9rem; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr));
             gap:1rem; margin-bottom:2rem; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px;
             padding:1.1rem; }}
    .card .label {{ color:var(--muted); font-size:0.8rem; text-transform:uppercase; }}
    .card .val {{ font-size:1.45rem; font-weight:700; margin-top:0.35rem; }}
    .danger {{ color:#f87171; }}
    .ok {{ color:#4ade80; }}
    table {{ width:100%; border-collapse:collapse; background:var(--card);
             border-radius:10px; overflow:hidden; font-size:0.88rem; }}
    th, td {{ padding:0.75rem; border-bottom:1px solid var(--border); text-align:left; }}
    th {{ background:#0b1120; color:var(--muted); font-weight:600; }}
    td.num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }}
    td.impact {{ font-weight:600; }}
    .badge {{ padding:0.2rem 0.55rem; border-radius:999px; font-weight:700; font-size:0.74rem; }}
    code {{ font-family: ui-monospace, monospace; font-size:0.82rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Relatório Executivo de Conciliação Financeira — {org}</h1>
        <div class="meta">Gerado em {gen_ts} | Moeda Base: {cur}</div>
      </div>
      <div class="meta">Motor: FinOps Reconcile CLI v1.0</div>
    </header>
    <section class="grid">
      <div class="card">
        <div class="label">Taxa de Conciliação Limpa</div>
        <div class="val ok">{report.match_rate_pct:.2f}%</div>
        <div class="meta">{report.matched_clean_count} de {report.total_ledger_records} vendas</div>
      </div>
      <div class="card">
        <div class="label">Receita Bruta ERP vs Gateway</div>
        <div class="val">{cur} {report.total_ledger_gross:,.2f}</div>
        <div class="meta">Liquidado bruto: {cur} {report.total_gateway_gross:,.2f}</div>
      </div>
      <div class="card">
        <div class="label">Receita em Risco / Vazamento</div>
        <div class="val danger">{cur} {report.revenue_at_risk:,.2f}</div>
        <div class="meta">{report.critical_count} alertas críticos</div>
      </div>
      <div class="card">
        <div class="label">Excesso de Taxas MDR Cobradas</div>
        <div class="val danger">{cur} {report.excess_fees_charged:,.2f}</div>
        <div class="meta">Taxas totais: {cur} {report.total_gateway_fees:,.2f}</div>
      </div>
    </section>
    <table>
      <thead>
        <tr>
          <th>Severidade</th>
          <th>Categoria</th>
          <th>Referência</th>
          <th>Pedido</th>
          <th>Método</th>
          <th>Esperado</th>
          <th>Realizado</th>
          <th>Impacto</th>
          <th>Detalhamento de Auditoria</th>
        </tr>
      </thead>
      <tbody>
        {findings_body}
      </tbody>
    </table>
  </div>
</body>
</html>
"""
    destination.write_text(document, encoding="utf-8")
    return destination
