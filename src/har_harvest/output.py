"""Output rendering: plain-text tables, JSON, CSV, and Markdown."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
from collections.abc import Sequence
from typing import TextIO

from har_harvest.findings import SEVERITY_RANK, Finding, finding_key

__all__ = [
    "format_csv",
    "format_json",
    "format_markdown",
    "format_sarif",
    "format_table",
    "pairs_text",
    "print_json",
    "print_table",
    "render_human",
    "sarif_payload",
]

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _cell(value: object) -> str:
    if value is None:
        return ""
    return _one_line(value)


def _control_spaces(text: str) -> str:
    return "".join(
        " " if ord(char) < 32 or ord(char) == 127 else char for char in text
    )


def _one_line(value: object) -> str:
    return _control_spaces(str(value))


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Render headers + rows as an aligned plain-text table (no borders)."""
    header_cells = [_cell(header) for header in headers]
    body = [[_cell(value) for value in row] for row in rows]
    widths = [len(header) for header in header_cells]
    for row in body:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))

    def render(cells: Sequence[str]) -> str:
        padded = [
            cells[index].ljust(widths[index]) if index < len(widths) else cells[index]
            for index in range(max(len(widths), len(cells)))
        ]
        return "  ".join(padded).rstrip()

    lines = [render(header_cells), "  ".join("-" * width for width in widths)]
    lines.extend(render(row) for row in body)
    return "\n".join(lines)


def format_json(payload: object) -> str:
    """Render a payload as indented JSON text."""
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def print_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    file: TextIO | None = None,
) -> None:
    print(format_table(headers, rows), file=file or sys.stdout)


def print_json(payload: object, file: TextIO | None = None) -> None:
    print(format_json(payload), file=file or sys.stdout)


def pairs_text(mapping: dict) -> str:
    return ", ".join(f"{key}x{value}" for key, value in mapping.items())


def _auth_text(auth: dict) -> str:
    return pairs_text(auth) or "-"


def _status_text(statuses: dict) -> str:
    return pairs_text(statuses) or "-"


def _operation_rows(operations: list[dict]) -> list[list[str]]:
    return [
        [
            op["method"],
            op["host"],
            op["path"],
            str(op["count"]),
            _status_text(op["status_codes"]),
            _auth_text(op["auth"]),
        ]
        for op in operations
    ]


def _severity_summary(findings: list[Finding]) -> str:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts.get(s)]
    return f" ({', '.join(parts)})" if parts else ""


def _diff_dict(diff: dict | None) -> dict | None:
    if diff is None:
        return None
    return {
        "baseline": diff["baseline"],
        "added": diff["added"],
        "removed": diff["removed"],
        "unchanged": diff["unchanged"],
        "findings": _findings_diff(diff),
    }


def _findings_diff(diff: dict | None) -> dict:
    empty = {"added": [], "resolved": [], "persisting": 0, "escalated": []}
    if not diff:
        return empty
    raw = diff.get("findings") or {}
    return {
        "added": list(raw.get("added", [])),
        "resolved": list(raw.get("resolved", [])),
        "persisting": int(raw.get("persisting", 0)),
        "escalated": list(raw.get("escalated", [])),
    }


def _verdict_line(
    operations: list[dict], findings: list[Finding], diff: dict | None = None
) -> str:
    op_count = len(operations)
    op_word = "operation" if op_count == 1 else "operations"
    if not findings:
        line = f"Verdict: no findings in {op_count} {op_word}."
        findings_diff = _findings_diff(diff)
        if findings_diff["resolved"]:
            resolved = len(findings_diff["resolved"])
            line += f" {resolved} baseline finding(s) resolved."
        return line
    count = len(findings)
    word = "finding needs" if count == 1 else "findings need"
    line = f"Verdict: {count} {word} attention{_severity_summary(findings)}."
    findings_diff = _findings_diff(diff)
    if findings_diff["added"]:
        line += f" {len(findings_diff['added'])} new since baseline."
    if findings_diff["escalated"]:
        line += f" {len(findings_diff['escalated'])} escalated since baseline."
    return line


def render_human(
    operations: list[dict],
    findings: list[Finding],
    *,
    totals: dict,
    hosts: list[dict],
    skipped_reasons: dict[str, int],
    inputs: list[dict],
    diff: dict | None = None,
) -> str:
    lines: list[str] = []
    lines.append(_verdict_line(operations, findings, diff))
    file_text = ", ".join(item["file"] for item in inputs)
    filtered_text = (
        f", {totals['filtered']} filtered by host filter" if totals.get("filtered") else ""
    )
    lines.append(
        f"Files: {file_text} - {totals['parsed']} entries parsed, "
        f"{totals['skipped']} skipped{filtered_text}"
    )
    if hosts:
        host_text = ", ".join(f"{h['host']} ({h['count']})" for h in hosts)
        lines.append(f"Hosts: {host_text}")
    lines.append(
        "Note: HAR captures are sensitive. Values are redacted in all "
        "output; keep captures local."
    )
    lines.append("")
    lines.append(f"OPERATIONS ({len(operations)})")
    if operations:
        lines.append(
            format_table(
                ["METHOD", "HOST", "PATH", "COUNT", "STATUS CODES", "AUTH"],
                _operation_rows(operations),
            )
        )
    else:
        lines.append("(none)")
    lines.append("")
    lines.append(f"FINDINGS ({len(findings)}){_severity_summary(findings)}")
    if findings:
        for finding in findings:
            lines.append(
                f"[{finding.severity}] {finding.rule_id} - "
                f"{finding.method} {finding.host}{finding.path}: {_one_line(finding.title)}"
            )
            lines.append(f"  evidence: {_evidence_text(finding.evidence)}")
            lines.append(f"  why: {finding.why}")
            lines.append(f"  next step: {finding.remediation}")
    else:
        lines.append("No findings.")
    if skipped_reasons:
        lines.append("")
        lines.append(
            "SKIPPED ENTRIES: "
            + pairs_text(skipped_reasons)
            + " - entries that fail minimal parsing are excluded from "
            "operations and findings."
        )
    if diff is not None:
        lines.append("")
        lines.append(f"DIFF vs {diff['baseline']}")
        lines.append(f"  added ({len(diff['added'])}):")
        for op in diff["added"]:
            ref = f"{op['method']} {op['host']}{op['path']}"
            lines.append(f"    + {_one_line(ref)}")
        lines.append(f"  removed ({len(diff['removed'])}):")
        for op in diff["removed"]:
            ref = f"{op['method']} {op['host']}{op['path']}"
            lines.append(f"    - {_one_line(ref)}")
        lines.append(f"  unchanged: {diff['unchanged']}")
        findings_diff = _findings_diff(diff)
        lines.append(f"  findings added ({len(findings_diff['added'])}):")
        for ref in findings_diff["added"]:
            lines.append(f"    + {_finding_ref_text(ref)}")
        lines.append(f"  findings resolved ({len(findings_diff['resolved'])}):")
        for ref in findings_diff["resolved"]:
            lines.append(f"    - {_finding_ref_text(ref)}")
        if findings_diff["escalated"]:
            lines.append(f"  findings escalated ({len(findings_diff['escalated'])}):")
            for ref in findings_diff["escalated"]:
                lines.append(f"    {_one_line(_escalated_ref_text(ref))}")
        lines.append(f"  findings unchanged: {findings_diff['persisting']}")
    return "\n".join(lines)


def _finding_ref_text(ref: dict) -> str:
    op = ref.get("operation") or {}
    operation = f"{op.get('method', '')} {op.get('host', '')}{op.get('path', '')}".strip()
    text = f"[{ref.get('severity', '')}] {ref.get('id', '')} - {operation}: {ref.get('title', '')}"
    return _one_line(text)


def _escalated_ref_text(ref: dict) -> str:
    op = ref.get("operation") or {}
    operation = f"{op.get('method', '')} {op.get('host', '')}{op.get('path', '')}".strip()
    return (
        f"[{ref.get('to', '')}] {ref.get('id', '')} - {operation}: "
        f"{ref.get('from', '')} -> {ref.get('to', '')} - {ref.get('title', '')}"
    )


def _evidence_text(evidence: dict) -> str:
    parts = []
    for key in sorted(evidence):
        value = evidence[key]
        if isinstance(value, dict):
            parts.append(f"{key}={pairs_text(value)}")
        elif isinstance(value, (list, tuple)):
            parts.append(f"{key}={', '.join(str(v) for v in value)}")
        else:
            parts.append(f"{key}={value}")
    return _one_line("; ".join(parts))


def _csv_safe(value: object) -> str:
    text = _control_spaces(str(value))
    # A cell starting with =, +, - or @ is read as a formula by
    # spreadsheets; HAR fields are attacker-controlled text here.
    # Spreadsheets skip leading spaces, so judge the first significant
    # character, not the first byte.
    if text.lstrip(" ")[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text


def format_csv(operations: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "method",
            "host",
            "schemes",
            "path",
            "count",
            "concrete_paths",
            "status_codes",
            "auth",
            "query_parameters",
            "header_parameters",
            "request_content_types",
            "response_content_types",
            "first_seen",
            "last_seen",
            "sources",
        ]
    )
    for op in operations:
        row = [
            op["method"],
            op["host"],
            ";".join(op["schemes"]),
            op["path"],
            op["count"],
            op["concrete_paths"],
            ";".join(f"{k}:{v}" for k, v in op["status_codes"].items()),
            ";".join(f"{k}:{v}" for k, v in op["auth"].items()),
            ";".join(p["name"] for p in op["query_parameters"]),
            ";".join(p["name"] for p in op["header_parameters"]),
            ";".join(f"{k}:{v}" for k, v in op["request_content_types"].items()),
            ";".join(f"{k}:{v}" for k, v in op["response_content_types"].items()),
            op["first_seen"] or "",
            op["last_seen"] or "",
            ";".join(f"{k}:{v}" for k, v in op["sources"].items()),
        ]
        writer.writerow([_csv_safe(value) for value in row])
    return buffer.getvalue().rstrip("\n")


def _md_escape(text: object) -> str:
    escaped = str(text).replace("|", "\\|").replace("`", "\\`")
    return _control_spaces(escaped)


def format_markdown(
    operations: list[dict],
    findings: list[Finding],
    *,
    totals: dict,
    skipped_reasons: dict[str, int],
    inputs: list[dict],
    diff: dict | None = None,
) -> str:
    lines: list[str] = []
    lines.append("# HAR inventory")
    lines.append("")
    lines.append(
        "Built offline from HAR traffic by har-harvest. Values are "
        "redacted; keep the capture itself local and out of tickets."
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    for item in inputs:
        filtered_note = (
            f", {item['filtered']} filtered by host filter" if item.get("filtered") else ""
        )
        lines.append(
            f"- `{_md_escape(item['file'])}`: {item['parsed']} parsed, "
            f"{item['skipped']} skipped{filtered_note} of {item['entries']} entries"
        )
    lines.append(f"- Operations: {len(operations)}")
    lines.append(f"- Findings: {len(findings)}{_severity_summary(findings)}")
    if skipped_reasons:
        lines.append("")
        lines.append(
            "Skipped entries (excluded from operations and findings): "
            + pairs_text(skipped_reasons)
        )
    lines.append("")
    lines.append("## Operations")
    lines.append("")
    lines.append(
        "| Method | Host | Path | Count | Status codes | Auth | Query parameters |"
    )
    lines.append("|---|---|---|---:|---|---|---|")
    for op in operations:
        lines.append(
            "| "
            + " | ".join(
                _md_escape(part)
                for part in [
                    op["method"],
                    op["host"],
                    op["path"],
                    op["count"],
                    _status_text(op["status_codes"]),
                    _auth_text(op["auth"]),
                    ", ".join(p["name"] for p in op["query_parameters"]) or "-",
                ]
            )
            + " |"
        )
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if findings:
        for finding in findings:
            lines.append(
                f"### [{finding.severity}] {finding.rule_id}: {_md_escape(finding.title)}"
            )
            lines.append("")
            lines.append(
                f"- Operation: `{_md_escape(finding.method + ' ' + finding.host + finding.path)}`"
            )
            lines.append(f"- Why it matters: {finding.why}")
            lines.append(f"- Remediation: {finding.remediation}")
            lines.append(f"- Evidence: {_md_escape(_evidence_text(finding.evidence))}")
            lines.append("")
    else:
        lines.append("No findings.")
        lines.append("")
    if diff is not None:
        lines.append(f"## Diff vs {_md_escape(diff['baseline'])}")
        lines.append("")
        lines.append(f"Unchanged operations: {diff['unchanged']}")
        lines.append("")
        lines.append("### Added")
        lines.append("")
        if diff["added"]:
            for op in diff["added"]:
                ref = f"{op['method']} {op['host']}{op['path']}"
                lines.append(f"- `{_md_escape(ref)}`")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("### Removed")
        lines.append("")
        if diff["removed"]:
            for op in diff["removed"]:
                ref = f"{op['method']} {op['host']}{op['path']}"
                lines.append(f"- `{_md_escape(ref)}`")
        else:
            lines.append("- (none)")
        lines.append("")
        findings_diff = _findings_diff(diff)
        lines.append("### Findings added")
        lines.append("")
        lines.append(f"Findings unchanged since baseline: {findings_diff['persisting']}")
        lines.append("")
        if findings_diff["added"]:
            for ref in findings_diff["added"]:
                lines.append(f"- `{_md_escape(_finding_ref_text(ref))}`")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("### Findings resolved")
        lines.append("")
        if findings_diff["resolved"]:
            for ref in findings_diff["resolved"]:
                lines.append(f"- `{_md_escape(_finding_ref_text(ref))}`")
        else:
            lines.append("- (none)")
        lines.append("")
        if findings_diff["escalated"]:
            lines.append("### Findings escalated")
            lines.append("")
            for ref in findings_diff["escalated"]:
                lines.append(f"- `{_md_escape(_escalated_ref_text(ref))}`")
            lines.append("")
    return "\n".join(lines).rstrip("\n")


_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def sarif_payload(findings: list[Finding], *, version: str = "") -> dict:
    """SARIF 2.1.0 log for the findings, fingerprint evidence omitted.

    Token fingerprints stay out of this format on purpose: a SARIF file
    is meant to be uploaded to a code scanning service, and the other
    fields (rule, severity, operation, counts) carry the finding
    without them. The partial fingerprint is derived from the finding
    key (rule, operation, parameter or cookie name), never from a value.
    """
    rules_by_id: dict[str, dict] = {}
    worst_severity: dict[str, str] = {}
    results: list[dict] = []
    for finding in findings:
        level = _SARIF_LEVEL.get(finding.severity, "warning")
        seen = worst_severity.get(finding.rule_id)
        if seen is None or SEVERITY_RANK.get(finding.severity, 9) < SEVERITY_RANK.get(
            seen, 9
        ):
            worst_severity[finding.rule_id] = finding.severity
        rule = rules_by_id.get(finding.rule_id)
        if rule is None:
            rule = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": _one_line(finding.title)},
                "fullDescription": {"text": _one_line(finding.why)},
                "help": {"text": _one_line(finding.remediation)},
                "defaultConfiguration": {"level": level},
            }
            rules_by_id[finding.rule_id] = rule
        evidence = {
            key: value
            for key, value in finding.evidence.items()
            if key != "fingerprints"
        }
        key_text = "|".join(finding_key(finding))
        fingerprint = hashlib.sha256(key_text.encode("utf-8")).hexdigest()[:32]
        uri = _one_line(f"{finding.host}{finding.path}")
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {
                    "text": _one_line(
                        f"{finding.severity} {finding.rule_id} "
                        f"{finding.method} {finding.host}{finding.path}: {finding.title}"
                    )
                },
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": uri}}}
                ],
                "partialFingerprints": {"harHarvestFinding/v1": fingerprint},
                "properties": {
                    "severity": finding.severity,
                    "operation": {
                        "method": finding.method,
                        "host": finding.host,
                        "path": finding.path,
                    },
                    "evidence": evidence,
                },
            }
        )
    for rule_id, severity in worst_severity.items():
        rules_by_id[rule_id]["defaultConfiguration"] = {
            "level": _SARIF_LEVEL.get(severity, "warning")
        }
    rules = sorted(
        rules_by_id.values(),
        key=lambda r: (
            SEVERITY_RANK.get(worst_severity.get(r["id"], ""), 9),
            r["id"],
        ),
    )
    driver: dict = {
        "name": "har-harvest",
        "informationUri": "https://github.com/kayal-cyber/har-harvest-api-inventory",
    }
    if version:
        driver["version"] = version
    driver["rules"] = rules
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def format_sarif(findings: list[Finding], *, version: str = "") -> str:
    """Render findings as a SARIF 2.1.0 JSON document."""
    return format_json(sarif_payload(findings, version=version))


def json_payload(
    operations: list[dict],
    findings: list[Finding],
    *,
    totals: dict,
    hosts: list[dict],
    skipped_reasons: dict[str, int],
    inputs: list[dict],
    version: str,
    diff: dict | None = None,
) -> dict:
    payload: dict = {
        "tool": "har-harvest",
        "version": version,
        "redaction": "secret values omitted; names, types, counts, and fingerprints only",
        "inputs": inputs,
        "totals": totals,
        "hosts": hosts,
        "skipped_reasons": skipped_reasons,
        "operations": operations,
        "findings": [finding.to_dict() for finding in findings],
    }
    diff_payload = _diff_dict(diff)
    if diff_payload is not None:
        payload["diff"] = diff_payload
    return payload
