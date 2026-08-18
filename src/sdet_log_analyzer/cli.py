from __future__ import annotations

import argparse
import json
from pathlib import Path

from sdet_log_analyzer.analyzers import (
    FailureClassifier,
    build_summary,
    correlate_records,
    extract_errors,
)
from sdet_log_analyzer.models import LogRecord
from sdet_log_analyzer.parsers import (
    ApplicationLogParser,
    HttpAccessLogParser,
    JsonLogParser,
)
from sdet_log_analyzer.reporters import write_html_report, write_json_report
from sdet_log_analyzer.security import find_sensitive_data, sanitize_text


def _parser_for(log_type: str):
    parsers = {
        "application": ApplicationLogParser,
        "json": JsonLogParser,
        "http": HttpAccessLogParser,
    }
    return parsers[log_type]()


def _parse(path: str, log_type: str = "application") -> list[LogRecord]:
    return _parser_for(log_type).parse_file(path)


def _discover_files(path: str) -> list[Path]:
    candidate = Path(path)
    if candidate.is_file():
        return [candidate]
    return sorted(p for p in candidate.rglob("*") if p.is_file())


def _print_summary(summary: dict) -> None:
    print("Log Analysis Summary")
    print("-" * 40)
    print(f"Total records : {summary['total_records']}")

    for level, count in summary["levels"].items():
        print(f"{level:<13}: {count}")

    if summary["services"]:
        print("\nServices")
        for service, count in summary["services"].items():
            print(f"{service:<20}: {count}")

    if summary["http_statuses"]:
        print("\nHTTP statuses")
        for status, count in summary["http_statuses"].items():
            print(f"{status:<6}: {count}")

    print(f"\nUnique trace IDs: {summary['unique_trace_ids']}")


def command_analyze(args) -> int:
    records = _parse(args.path, args.type)
    if args.level:
        requested = args.level.upper()
        records = [record for record in records if record.level == requested]

    _print_summary(build_summary(records))

    if args.show:
        print("\nRecords")
        print("-" * 40)
        for record in records:
            print(record.raw)

    return 0


def command_errors(args) -> int:
    records = _parse(args.path, args.type)
    errors = extract_errors(records)

    if not errors:
        print("No error records detected.")
        return 0

    for record in errors:
        print(record.raw)
    print(f"\nDetected error records: {len(errors)}")
    return 1 if args.fail_on_error else 0


def command_correlate(args) -> int:
    all_records: list[LogRecord] = []

    for path in _discover_files(args.path):
        try:
            all_records.extend(_parse(str(path), args.type))
        except (OSError, UnicodeError):
            continue

    records = correlate_records(all_records, args.trace_id)
    if not records:
        print(f"No records found for trace ID: {args.trace_id}")
        return 1

    for record in records:
        service = record.service or "UNKNOWN"
        print(f"{record.timestamp or '-'} | {service:<16} | {record.message or record.raw}")

    return 0


def command_classify(args) -> int:
    records = _parse(args.path, args.type)
    classifier = FailureClassifier(args.rules)
    result = classifier.classify_records(records)

    print(f"Primary classification: {result['primary_classification']}")
    for category, count in result["classification_counts"].items():
        print(f"{category:<22}: {count}")

    return 0


def command_scan(args) -> int:
    text = Path(args.path).read_text(encoding="utf-8", errors="replace")
    findings = find_sensitive_data(text)

    if not findings:
        print("No sensitive-data patterns detected.")
        return 0

    for finding in findings:
        print(f"{finding['type']:<15} {finding['preview']}")
    print(f"\nFindings: {len(findings)}")
    return 1 if args.fail_on_findings else 0


def command_sanitize(args) -> int:
    source = Path(args.path)
    output = Path(args.output)
    text = source.read_text(encoding="utf-8", errors="replace")
    sanitized = sanitize_text(text)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(sanitized, encoding="utf-8")
    print(f"Sanitized log written to: {output}")
    return 0


def command_report(args) -> int:
    records = _parse(args.path, args.type)
    classifier = FailureClassifier(args.rules)
    report = {
        "source": args.path,
        "summary": build_summary(records),
        "classification": classifier.classify_records(records),
        "errors": [record.to_dict() for record in extract_errors(records)],
    }

    if args.format == "json":
        path = write_json_report(report, args.output)
    else:
        path = write_html_report(report, args.output)

    print(f"Report written to: {path}")
    return 0


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sdet-log",
        description="SDET-oriented Python log parser and diagnostics toolkit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="Parse and summarize a log file.")
    analyze.add_argument("path")
    analyze.add_argument("--type", choices=["application", "json", "http"], default="application")
    analyze.add_argument("--level")
    analyze.add_argument("--show", action="store_true")
    analyze.set_defaults(func=command_analyze)

    errors = sub.add_parser("errors", help="Extract errors and exceptions.")
    errors.add_argument("path")
    errors.add_argument("--type", choices=["application", "json", "http"], default="application")
    errors.add_argument("--fail-on-error", action="store_true")
    errors.set_defaults(func=command_errors)

    correlate = sub.add_parser("correlate", help="Reconstruct a transaction by trace ID.")
    correlate.add_argument("path")
    correlate.add_argument("--trace-id", required=True)
    correlate.add_argument("--type", choices=["application", "json", "http"], default="application")
    correlate.set_defaults(func=command_correlate)

    classify = sub.add_parser("classify", help="Classify likely failure root cause.")
    classify.add_argument("path")
    classify.add_argument("--type", choices=["application", "json", "http"], default="application")
    classify.add_argument("--rules")
    classify.set_defaults(func=command_classify)

    scan = sub.add_parser("scan-secrets", help="Find sensitive-data patterns.")
    scan.add_argument("path")
    scan.add_argument("--fail-on-findings", action="store_true")
    scan.set_defaults(func=command_scan)

    sanitize = sub.add_parser("sanitize", help="Redact sensitive log data.")
    sanitize.add_argument("path")
    sanitize.add_argument("--output", required=True)
    sanitize.set_defaults(func=command_sanitize)

    report = sub.add_parser("report", help="Generate a diagnostics report.")
    report.add_argument("path")
    report.add_argument("--type", choices=["application", "json", "http"], default="application")
    report.add_argument("--format", choices=["json", "html"], required=True)
    report.add_argument("--output", required=True)
    report.add_argument("--rules")
    report.set_defaults(func=command_report)

    return parser


def main() -> None:
    parser = build_cli()
    args = parser.parse_args()
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()
