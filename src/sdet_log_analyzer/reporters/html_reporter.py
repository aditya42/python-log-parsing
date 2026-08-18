from __future__ import annotations

from html import escape
from pathlib import Path


def _rows(mapping: dict) -> str:
    if not mapping:
        return "<tr><td colspan='2'>No data</td></tr>"
    return "".join(
        f"<tr><td>{escape(str(key))}</td><td>{escape(str(value))}</td></tr>"
        for key, value in mapping.items()
    )


def write_html_report(report: dict, output: str | Path) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)

    summary = report.get("summary", {})
    classification = report.get("classification", {})

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SDET Log Analyzer Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 40px; line-height: 1.5; }}
h1, h2 {{ margin-bottom: 8px; }}
table {{ border-collapse: collapse; width: 100%; margin: 12px 0 28px; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
th {{ background: #f4f4f4; }}
code {{ background: #f3f3f3; padding: 2px 5px; }}
</style>
</head>
<body>
<h1>SDET Log Analyzer</h1>
<p>Total records: <strong>{summary.get("total_records", 0)}</strong></p>

<h2>Severity</h2>
<table>
<tr><th>Level</th><th>Count</th></tr>
{_rows(summary.get("levels", {}))}
</table>

<h2>Services</h2>
<table>
<tr><th>Service</th><th>Count</th></tr>
{_rows(summary.get("services", {}))}
</table>

<h2>HTTP Statuses</h2>
<table>
<tr><th>Status</th><th>Count</th></tr>
{_rows(summary.get("http_statuses", {}))}
</table>

<h2>Failure Classification</h2>
<p>Primary: <strong>{escape(str(classification.get("primary_classification", "UNKNOWN")))}</strong></p>
<table>
<tr><th>Category</th><th>Count</th></tr>
{_rows(classification.get("classification_counts", {}))}
</table>
</body>
</html>
"""
    path.write_text(html, encoding="utf-8")
    return path
