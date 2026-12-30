# FinOps Reconcile CLI — Financial Reconciliation & Anomaly Audit Engine

[![CI](https://github.com/geovanesantiago789/finops-reconcile-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/geovanesantiago789/finops-reconcile-cli/actions/workflows/ci.yml)
[![Live Audit Report](https://img.shields.io/badge/Live%20Demo-Relat%C3%B3rio%20Executivo%20HTML-0EA5E9?logo=githubpages&logoColor=white)](https://geovanesantiago789.github.io/finops-reconcile-cli/)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Typer + Rich](https://img.shields.io/badge/CLI-Typer%20%2B%20Rich-009485)
![Financial Math](https://img.shields.io/badge/Precision-Decimal%20ROUND__HALF__EVEN-success)
![Security](https://img.shields.io/badge/Security-OWASP%20CSV%20%26%20XSS%20Safe-blue)
![Tests](https://img.shields.io/badge/Pytest-100%25%20Passing-2EA44F)

> **Preview Interativo (Zero Instalação):** Inspecione um exemplo real do relatório executivo HTML gerado pela engine em **[geovanesantiago789.github.io/finops-reconcile-cli](https://geovanesantiago789.github.io/finops-reconcile-cli/)**

## 1. Problema de Negócio e Diferenciais Técnicos

Equipes de **FinOps, Controladoria e Engenharia de Dados** em varejistas, marketplaces e SaaS enfrentam diariamente o desafio de conciliar o razão interno de pedidos (ERP) com os arquivos de liquidação enviados por adquirentes e gateways de pagamento (PIX, Cartão de Crédito e Débito). Pequenas divergências passam despercebidas em planilhas manuais e geram perdas financeiras recorrentes:

- **Vazamento de receita (*Missing Settlement*):** Pedidos baixados como pagos no ERP que nunca foram liquidados pela adquirente.
- **Cobrança abusiva de MDR (*Fee Divergence*):** Taxas descontadas acima do percentual contratado por bandeira/modalidade.
- **Cobranças duplicadas (*Duplicate Charges*):** Dupla captura sobre o mesmo pedido dentro de poucos minutos.
- **Atraso contratual (*SLA Breach*):** Liquidações realizadas após o prazo acordado (`D+1` no PIX, `D+2` no Débito, `D+31` no Crédito).

O **FinOps Reconcile CLI** automatiza essa auditoria ponta a ponta com rigor de engenharia financeira:

- **Zero Ponto Flutuante (`Decimal` + *Banker's Rounding*):** Todos os cálculos monetários utilizam `decimal.Decimal` com `ROUND_HALF_EVEN`, eliminando erros clássicos de precisão binária (`float`).
- **Estatística Robusta contra Outliers (MAD Z-Score):** Identifica transações atípicas de alto valor usando *Median Absolute Deviation (MAD)* — resistente à distorção causada pelos próprios outliers, diferente da média/desvio-padrão tradicional.
- **Segurança Aplicada a Relatórios (Defesa contra CSV Injection & Stored XSS):** Neutraliza payloads de *Spreadsheet Formula Injection* (`=`, `+`, `-`, `@` segundo recomendações OWASP) no CSV exportado e aplica escape HTML estrito no relatório executivo.
- **Pronto para Pipelines CI/CD e Airflow (`--fail-on-critical`):** Exporta artefatos simultâneos em **HTML Executivo**, **JSON estruturado** e **CSV auditável**, retornando `exit code 2` opcional quando há divergências críticas.

---

## 2. Stack e Arquitetura

- **Linguagem:** Python 3.12+
- **Interface CLI & UX de Terminal:** Typer + Rich (painéis executivos e tabelas formatadas)
- **Precisão Monetária & Parsing:** `decimal.Decimal`, `csv` (UTF-8-SIG), `json`
- **Configuração:** `python-dotenv` (`.env` com taxas MDR, SLAs e tolerâncias contratuais)
- **Qualidade & Segurança:** Pytest + `CliRunner` + Ruff (com regras `flake8-bandit`)

### Pipeline de Conciliação e Auditoria

```mermaid
flowchart TD
    ERP["Arquivo ERP Ledger\n(.csv ou .json)"] --> Parser["Parser & Validador Estrito\n(Schema, Tamanho Máx, Contabilidade)"]
    GW["Arquivo Gateway / Adquirente\n(.csv ou .json)"] --> Parser
    ENV["Regras Contratuais (.env)\nMDR %, Tolerância R$, SLA D+N"] --> Engine["Motor de Conciliação\n(Decimal ROUND_HALF_EVEN)"]
    Parser --> Engine
    Engine --> Stage1["1. Anti-Duplicidade\n(Mesmo pedido/valor na janela)"]
    Engine --> Stage2["2. Pareamento ERP x Gateway\n(Faltantes, Órfãos, Divergência Bruta)"]
    Engine --> Stage3["3. Auditoria Contratual\n(Excesso de MDR & Violação SLA D+N)"]
    Engine --> Stage4["4. Detecção Estatística\n(Outliers via Robust MAD Z-Score)"]
    Stage1 & Stage2 & Stage3 & Stage4 --> Exporters["Exportadores Seguros"]
    Exporters --> HTML["audit_report.html\n(Dashboard Executivo XSS-Safe)"]
    Exporters --> JSON["audit_summary.json\n(Integração Airflow / Data Lake)"]
    Exporters --> CSV["audit_discrepancies.csv\n(OWASP CSV-Injection Safe)"]
```

---

## 3. Instalação e Execução Local

### Pré-requisitos
- Python **3.12+**

### Passo a passo (Windows PowerShell)

```powershell
# 1. Acesse o diretório do projeto
git clone https://github.com/geovanesantiago789/finops-reconcile-cli.git
cd finops-reconcile-cli

# 2. Crie e ative o ambiente virtual
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Instale as dependências fixadas e o pacote CLI em modo editável
pip install -r requirements.txt
pip install --no-build-isolation --no-deps -e .

# 4. Configure as regras contratuais locais
Copy-Item .env.example .env
```

---

## 4. Exemplos de Uso e Comandos

### 1) Consultar regras contratuais carregadas
```powershell
finops-reconcile rules
```

### 2) Gerar massa realista de demonstração (ERP CSV + Gateway JSON)
```powershell
finops-reconcile generate-sample --output-dir sample_data
```

### 3) Executar auditoria completa e gerar relatórios HTML, JSON e CSV
```powershell
finops-reconcile audit `
  --ledger sample_data/erp_ledger_sample.csv `
  --gateway sample_data/gateway_settlements_sample.json `
  --output-dir sample_data/reports
```

### 4) Executar como *Quality Gate* em pipeline automatizado (retorna código `2` se houver falhas `CRITICAL`)
```powershell
finops-reconcile audit `
  --ledger sample_data/erp_ledger_sample.csv `
  --gateway sample_data/gateway_settlements_sample.json `
  --output-dir sample_data/reports `
  --fail-on-critical
```

### 5) Rodar suíte de testes e lint de segurança
```powershell
pytest -v
ruff check .
```

---

## 5. Estrutura do Projeto

```text
finops-reconcile-cli/
├── src/finops_reconcile/
│   ├── cli.py          # Interface de linha de comando Typer + tabelas executivas Rich
│   ├── config.py       # Carregamento validado de regras MDR, SLA e limiares via .env
│   ├── engine.py       # Algoritmo de conciliação Decimal, auditoria MDR/SLA e MAD Z-Score
│   ├── exporters.py    # Geradores HTML (XSS-safe), CSV (Formula-Injection safe) e JSON
│   ├── generator.py    # Gerador determinístico de datasets realistas com anomalias
│   ├── models.py       # Modelos de domínio imutáveis e arredondamento ROUND_HALF_EVEN
│   └── parsers.py      # Leitura segura CSV/JSON com validação contábil e limite de tamanho
├── sample_data/        # Datasets de exemplo prontos para inspeção imediata
├── tests/              # Testes unitários e de integração ponta a ponta via CliRunner
├── .env.example        # Parâmetros contratuais de referência
├── pyproject.toml      # Metadados do pacote, script CLI, Pytest e Ruff
└── requirements.txt    # Dependências fixadas
```
