"""Typer + Rich CLI entrypoint for FinOps Reconcile Engine."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from finops_reconcile.config import AuditConfig
from finops_reconcile.engine import reconcile_datasets
from finops_reconcile.exporters import (
    export_csv_findings,
    export_html_report,
    export_json_report,
)
from finops_reconcile.generator import generate_sample_datasets
from finops_reconcile.models import ReconciliationReport, Severity
from finops_reconcile.parsers import (
    DatasetValidationError,
    load_gateway_records,
    load_ledger_records,
)

app = typer.Typer(
    name="finops-reconcile",
    help=(
        "Motor CLI de conciliação financeira, auditoria de taxas MDR, "
        "detecção estatística de anomalias (MAD) e geração de relatórios executivos."
    ),
    add_completion=False,
    no_args_is_help=True,
)
console = Console()


def _render_terminal_summary(report: ReconciliationReport) -> None:
    cur = report.currency
    header_text = (
        f"[bold cyan]{report.organization_name}[/bold cyan]  |  "
        f"Taxa Limpa: [bold green]{report.match_rate_pct:.2f}%[/bold green] "
        f"({report.matched_clean_count}/{report.total_ledger_records})  |  "
        f"Receita em Risco: [bold red]{cur} {report.revenue_at_risk:,.2f}[/bold red]  |  "
        f"Excesso MDR: [bold yellow]{cur} {report.excess_fees_charged:,.2f}[/bold yellow]"
    )
    console.print(Panel(header_text, title="FinOps Executive Reconciliation Summary"))

    if not report.findings:
        console.print("[bold green]Nenhuma divergência financeira encontrada.[/bold green]")
        return

    table = Table(title="Divergências & Anomalias Auditadas", show_lines=False)
    table.add_column("Severidade", style="bold")
    table.add_column("Categoria")
    table.add_column("Referência")
    table.add_column("Pedido")
    table.add_column("Método")
    table.add_column("Impacto", justify="right")
    table.add_column("Detalhe")

    sev_styles = {
        Severity.CRITICAL: "bold red",
        Severity.WARNING: "yellow",
        Severity.INFO: "cyan",
    }
    for item in report.findings:
        style = sev_styles[item.severity]
        table.add_row(
            f"[{style}]{item.severity.value}[/{style}]",
            item.kind.value,
            item.reference_id,
            item.order_ref,
            item.payment_method,
            f"{cur} {item.financial_impact:,.2f}",
            item.detail,
        )
    console.print(table)


@app.command("generate-sample")
def generate_sample_cmd(
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", "-o", help="Diretório onde os datasets serão gerados."),
    ] = Path("sample_data"),
) -> None:
    """Gera massa sintética realista (ERP CSV + Gateway JSON) contendo anomalias de teste."""
    ledger_file, gateway_file = generate_sample_datasets(output_dir)
    console.print(
        Panel(
            f"[green]Datasets gerados com sucesso:[/green]\n"
            f"• ERP Ledger (CSV): [bold]{ledger_file}[/bold]\n"
            f"• Gateway Settlements (JSON): [bold]{gateway_file}[/bold]",
            title="Massa de Demonstração FinOps",
        )
    )


@app.command("rules")
def show_rules_cmd(
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Arquivo .env opcional com regras contratuais."),
    ] = None,
) -> None:
    """Exibe os parâmetros contratuais de MDR, SLA e tolerâncias carregados do ambiente."""
    try:
        cfg = AuditConfig.from_env(env_file)
    except ValueError as exc:
        console.print(f"[bold red]Erro de configuração:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Regras Contratuais Ativas — {cfg.organization_name} ({cfg.currency})")
    table.add_column("Parâmetro")
    table.add_column("Valor", justify="right")

    for method, pct in cfg.mdr_rates_pct.items():
        table.add_row(f"MDR Máximo {method.value}", f"{pct:.2f}%")
    for method, days in cfg.sla_max_days.items():
        table.add_row(f"SLA Liquidação {method.value}", f"D+{days}")
    table.add_row("Tolerância de Tarifa", f"{cfg.currency} {cfg.fee_tolerance:.2f}")
    table.add_row("Janela Anti-Duplicidade", f"{cfg.duplicate_window_minutes} min")
    table.add_row("Limiar Outlier (MAD Z-Score)", f"{cfg.mad_zscore_threshold}")
    console.print(table)


@app.command("audit")
def run_audit_cmd(
    ledger: Annotated[
        Path,
        typer.Option("--ledger", "-l", help="Caminho do arquivo ERP Ledger (.csv ou .json)."),
    ],
    gateway: Annotated[
        Path,
        typer.Option("--gateway", "-g", help="Caminho do arquivo do Gateway (.csv ou .json)."),
    ],
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", "-o", help="Diretório de saída dos relatórios HTML/JSON/CSV."),
    ] = Path("reports_out"),
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Arquivo .env opcional com parâmetros contratuais."),
    ] = None,
    fail_on_critical: Annotated[
        bool,
        typer.Option(
            "--fail-on-critical",
            help="Retorna exit code 2 caso existam divergências CRITICAL (ideal para CI/Airflow).",
        ),
    ] = False,
) -> None:
    """Executa conciliação completa entre ERP e Gateway e exporta relatórios HTML, JSON e CSV."""
    try:
        cfg = AuditConfig.from_env(env_file)
        ledger_records = load_ledger_records(
            ledger,
            expected_currency=cfg.currency,
            max_file_size_mb=cfg.max_file_size_mb,
        )
        gateway_records = load_gateway_records(
            gateway,
            expected_currency=cfg.currency,
            max_file_size_mb=cfg.max_file_size_mb,
        )
    except (DatasetValidationError, ValueError) as exc:
        console.print(f"[bold red]Falha na validação de entrada:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    report = reconcile_datasets(ledger_records, gateway_records, cfg)
    _render_terminal_summary(report)

    html_out = export_html_report(report, output_dir / "audit_report.html")
    json_out = export_json_report(report, output_dir / "audit_summary.json")
    csv_out = export_csv_findings(report, output_dir / "audit_discrepancies.csv")

    console.print(
        f"\n[bold green]Relatórios exportados:[/bold green]\n"
        f"  • HTML Executivo: [underline]{html_out}[/underline]\n"
        f"  • JSON Pipeline:  [underline]{json_out}[/underline]\n"
        f"  • CSV Seguro:     [underline]{csv_out}[/underline]"
    )

    if fail_on_critical and report.critical_count > 0:
        console.print(
            f"[bold red]Pipeline gate acionado:[/bold red] "
            f"{report.critical_count} divergência(s) CRITICAL detectada(s)."
        )
        raise typer.Exit(code=2)


if __name__ == "__main__":
    app()
