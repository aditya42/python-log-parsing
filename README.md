# SDET Log Analyzer

A GitHub-ready Python toolkit for analyzing application, automation, API, CI/CD, and microservice logs.

It is designed as an **SDET / Quality Engineering portfolio project** rather than a one-off parsing script.

## What it demonstrates

- Python package design
- CLI development
- regular expressions
- structured and unstructured log parsing
- JSON log parsing
- HTTP/access-log parsing
- Selenium / Playwright / pytest failure classification
- exception extraction
- root-cause classification
- trace/correlation-ID reconstruction
- sensitive-data detection and sanitization
- JSON and HTML reporting
- unit testing with pytest
- GitHub Actions CI
- configuration-driven rules

## Architecture

```text
sdet-log-analyzer/
├── src/sdet_log_analyzer/
│   ├── analyzers/
│   │   ├── correlation.py
│   │   ├── errors.py
│   │   ├── failure_classifier.py
│   │   └── summary.py
│   ├── parsers/
│   │   ├── application.py
│   │   ├── base.py
│   │   ├── http_access.py
│   │   └── json_log.py
│   ├── reporters/
│   │   ├── html_reporter.py
│   │   └── json_reporter.py
│   ├── security/
│   │   └── sanitizer.py
│   ├── cli.py
│   └── models.py
├── config/
│   └── rules.json
├── sample_logs/
├── tests/
├── .github/workflows/tests.yml
└── pyproject.toml
```

## Supported use cases

### Application logs

```text
2026-08-13 10:01:03 ERROR [PaymentService] traceId=abc123 Payment authorization failed
```

### JSON logs

```json
{"timestamp":"2026-08-13T10:01:03Z","level":"ERROR","service":"payment","traceId":"abc123","message":"Payment authorization failed"}
```

### HTTP access logs

```text
10.0.0.8 - - [13/Aug/2026:10:01:04 +0000] "POST /api/payment HTTP/1.1" 500 384
```

## Installation

Clone the repository:

```bash
git clone https://github.com/<your-user>/sdet-log-analyzer.git
cd sdet-log-analyzer
```

Create a virtual environment:

```bash
python -m venv .venv
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install:

```bash
pip install -e ".[dev]"
```

## CLI

### Analyze an application log

```bash
sdet-log analyze sample_logs/application.log
```

### Analyze JSON logs

```bash
sdet-log analyze sample_logs/application.jsonl --type json
```

### Analyze HTTP access logs

```bash
sdet-log analyze sample_logs/access.log --type http
```

### Filter by severity

```bash
sdet-log analyze sample_logs/application.log --level ERROR
```

### Show only errors/exceptions

```bash
sdet-log errors sample_logs/application.log
```

### Correlate a distributed transaction

```bash
sdet-log correlate sample_logs --trace-id abc123
```

### Classify likely test failure root cause

```bash
sdet-log classify sample_logs/playwright.log
```

Possible classifications:

```text
APPLICATION_DEFECT
AUTOMATION_DEFECT
AUTHENTICATION
ENVIRONMENT
NETWORK
TEST_DATA
TIMEOUT
DEPENDENCY_FAILURE
UNKNOWN
```

### Scan logs for secrets or PII

```bash
sdet-log scan-secrets sample_logs/security.log
```

### Sanitize logs

```bash
sdet-log sanitize sample_logs/security.log --output reports/sanitized.log
```

### Generate JSON report

```bash
sdet-log report sample_logs/application.log --format json --output reports/report.json
```

### Generate HTML report

```bash
sdet-log report sample_logs/application.log --format html --output reports/report.html
```

## Example output

```text
Log Analysis Summary
--------------------
Total records : 8
ERROR         : 3
WARN          : 1
INFO          : 4

Top services:
payment       : 3
checkout      : 2
auth          : 2
gateway       : 1

Root-cause hints:
APPLICATION_DEFECT : 2
AUTHENTICATION     : 1
```

## Testing

```bash
pytest
```

With coverage:

```bash
pytest --cov=sdet_log_analyzer --cov-report=term-missing
```

## Lint

```bash
ruff check .
```

## Suggested GitHub enhancements

Good next iterations:

1. Add pytest/JUnit XML parsers.
2. Add native Playwright JSON-report parsing.
3. Add Selenium/TestNG XML parsing.
4. Add flaky-test history analysis.
5. Add log diffing between passing/failing builds.
6. Add Kubernetes pod collection.
7. Add GitHub Actions artifact ingestion.
8. Add optional LLM-assisted root-cause summaries behind a feature flag.

## Resume bullet

> Built a Python-based SDET log-analysis framework capable of parsing structured and unstructured application/API/automation logs, correlating distributed transactions by trace ID, classifying test failures, detecting sensitive data, and producing CI-friendly JSON/HTML diagnostics.

## License

MIT
