"""Command-line interface for har-harvest."""

from __future__ import annotations

import argparse
import glob
import sys
from collections.abc import Sequence
from pathlib import Path

from har_harvest import __version__
from har_harvest.findings import SEVERITY_RANK, Finding, finding_key
from har_harvest.har import HarDocument, HarFormatError, load_har_file
from har_harvest.inventory import build_inventory
from har_harvest.openapi import build_openapi
from har_harvest.output import (
    format_csv,
    format_json,
    format_markdown,
    format_sarif,
    json_payload,
    render_human,
)
from har_harvest.scope import Scope


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="har-harvest",
        description=(
            "Turn HAR captures into a deduplicated API inventory with "
            "cookie, CORS, token-in-URL, and cleartext findings, plus an "
            "optional OpenAPI 3.0 spec built from observed traffic. "
            "Fully offline: the tool sends no requests and replays nothing."
        ),
        epilog=(
            "Examples:\n"
            "  har-harvest capture.har\n"
            "  har-harvest capture.har --json\n"
            "  har-harvest capture.har --openapi openapi.json "
            "--markdown inventory.md --csv inventory.csv --sarif findings.sarif\n"
            "  har-harvest retest.har --compare baseline.har --fail-on-diff\n"
            "  har-harvest *.har --exclude-host static.example.invalid\n\n"
            "Secret values (Authorization, cookies, query values, bodies) "
            "never appear in output: names, types, counts, and truncated "
            "fingerprints only (SARIF output omits even those). "
            "Keep HAR captures local - they are credential-bearing evidence.\n"
            "Exit codes: 0 = no findings, 1 = findings present "
            "(or diff requested with --fail-on-diff when operations differ "
            "or a new or escalated HIGH finding appears), "
            "2 = usage or parse error. Use --exit-zero to "
            "always exit 0 on success, e.g. when only generating a spec."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="HAR",
        help="HAR file(s) to inventory. Multiple files are merged into one inventory",
    )
    parser.add_argument(
        "--compare",
        metavar="BASELINE_HAR",
        default=None,
        help=(
            "Baseline HAR to diff against: reports added/removed operations "
            "and findings added, resolved, or escalated since the baseline"
        ),
    )
    parser.add_argument(
        "--format",
        choices=["table", "json", "markdown", "csv", "openapi", "sarif"],
        default="table",
        help="Primary output format on stdout (default: table)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout (shortcut for --format json)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        default=None,
        help="Write the primary format to FILE instead of stdout",
    )
    parser.add_argument(
        "--openapi",
        metavar="FILE",
        default=None,
        help="Also write an OpenAPI 3.0 spec built from observed traffic to FILE",
    )
    parser.add_argument(
        "--markdown",
        metavar="FILE",
        default=None,
        help="Also write a Markdown inventory report to FILE",
    )
    parser.add_argument(
        "--csv",
        metavar="FILE",
        default=None,
        help="Also write a CSV operation inventory to FILE",
    )
    parser.add_argument(
        "--sarif",
        metavar="FILE",
        default=None,
        help=(
            "Also write findings as SARIF 2.1.0 to FILE (for code scanning "
            "tools; token fingerprints are omitted from this format)"
        ),
    )
    parser.add_argument(
        "--host",
        action="append",
        metavar="HOST",
        default=[],
        help=(
            "Only include this host (exact, *.domain wildcard, host:port, "
            "URL, or CIDR). May be repeated; repeatable with --exclude-host"
        ),
    )
    parser.add_argument(
        "--exclude-host",
        action="append",
        metavar="HOST",
        default=[],
        help=(
            "Exclude this host from the inventory (exact, *.domain, "
            "host:port, URL, or CIDR). May be repeated; useful for "
            "dropping analytics/static hosts"
        ),
    )
    parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        help=(
            "Exit 1 when --compare shows added or removed operations, or a "
            "new or escalated HIGH finding, even with no other findings"
        ),
    )
    parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always exit 0 on success (suppresses findings/diff exit codes)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _expand_paths(paths: Sequence[str]) -> list[str]:
    # Unix shells expand "*" before argv reaches us; Windows shells do not,
    # so the "*.har" form from the README must be expanded here as well.
    # A literal file that exists wins, and a pattern with no matches is
    # passed through so the usual clean "cannot read" error reports it.
    expanded: list[str] = []
    for path in paths:
        if Path(path).exists() or not any(char in path for char in "*?["):
            expanded.append(path)
            continue
        matches = sorted(glob.glob(path))
        expanded.extend(matches if matches else [path])
    return expanded


def _load_inputs(paths: Sequence[str]) -> list[HarDocument]:
    documents: list[HarDocument] = []
    for path in paths:
        documents.append(load_har_file(path))
    return documents


def _input_meta(documents: Sequence[HarDocument]) -> list[dict]:
    return [
        {
            "file": document.source,
            "entries": document.total_entries + document.filtered,
            "parsed": len(document.entries),
            "skipped": document.skipped,
            "filtered": document.filtered,
        }
        for document in documents
    ]


def _filter_hosts(
    documents: list[HarDocument],
    *,
    include: Scope | None,
    exclude: Scope | None,
) -> None:
    if include is None and exclude is None:
        return
    for document in documents:
        kept = []
        for entry in document.entries:
            if include is not None and not include.is_in_scope(entry.host):
                continue
            if exclude is not None and exclude.is_in_scope(entry.host):
                continue
            kept.append(entry)
        document.filtered += len(document.entries) - len(kept)
        document.entries = kept
        document.total_entries = len(kept) + document.skipped


def _op_key(op: dict) -> tuple[str, str, str]:
    return (op["method"], op["host"], op["path"])


def _op_ref(op: dict) -> dict:
    return {"method": op["method"], "host": op["host"], "path": op["path"]}


def _findings_diff(current: list[Finding], baseline: list[Finding]) -> dict:
    """Findings added, resolved, or escalated between two captures.

    Identity is rule + operation + parameter/cookie name (see
    finding_key), so the same cookie gap on a new operation counts as
    added, and two different cookies on one operation stay distinct.
    Order follows the severity-sorted findings lists.
    """
    baseline_by_key = {finding_key(f): f for f in baseline}
    current_by_key = {finding_key(f): f for f in current}
    added = [f.to_dict() for f in current if finding_key(f) not in baseline_by_key]
    resolved = [f.to_dict() for f in baseline if finding_key(f) not in current_by_key]
    escalated = []
    for finding in current:
        key = finding_key(finding)
        before = baseline_by_key.get(key)
        if before is None:
            continue
        if SEVERITY_RANK.get(finding.severity, 9) < SEVERITY_RANK.get(before.severity, 9):
            entry = finding.to_dict()
            entry["from"] = before.severity
            entry["to"] = finding.severity
            escalated.append(entry)
    persisting = len(set(current_by_key) & set(baseline_by_key))
    return {
        "added": added,
        "resolved": resolved,
        "persisting": persisting,
        "escalated": escalated,
    }


def _diff_has_new_high(findings_diff: dict) -> bool:
    if any(ref.get("severity") == "HIGH" for ref in findings_diff["added"]):
        return True
    return any(
        ref.get("to") == "HIGH" for ref in findings_diff["escalated"]
    )


def _write_file(path_text: str, content: str) -> None:
    path = Path(path_text)
    if path.parent and str(path.parent) not in {"", "."}:
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", errors="replace", newline="\n") as handle:
        handle.write(content)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.fail_on_diff and not args.compare:
        parser.error("--fail-on-diff requires --compare")
    try:
        # errors="replace": a stray undecodable character in captured
        # text must degrade to a replacement glyph, not a traceback.
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    output_format = "json" if args.json_output else args.format

    try:
        include_scope = Scope(args.host) if args.host else None
        exclude_scope = Scope(args.exclude_host) if args.exclude_host else None
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        documents = _load_inputs(_expand_paths(args.inputs))
        baseline_documents = _load_inputs([args.compare]) if args.compare else []
    except HarFormatError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read HAR file: {exc}", file=sys.stderr)
        return 2

    _filter_hosts(documents, include=include_scope, exclude=exclude_scope)
    _filter_hosts(baseline_documents, include=include_scope, exclude=exclude_scope)

    inventory = build_inventory(
        documents,
        shared_template_documents=baseline_documents if args.compare else None,
    )
    operation_dicts = inventory.operation_dicts()

    diff: dict | None = None
    if args.compare:
        baseline = build_inventory(
            baseline_documents, shared_template_documents=documents
        )
        baseline_ops = {_op_key(op): op for op in baseline.operation_dicts()}
        current_ops = {_op_key(op): op for op in operation_dicts}
        added = [current_ops[key] for key in sorted(set(current_ops) - set(baseline_ops))]
        removed = [baseline_ops[key] for key in sorted(set(baseline_ops) - set(current_ops))]
        diff = {
            "baseline": baseline_documents[0].source if baseline_documents else "",
            "added": [_op_ref(op) for op in added],
            "removed": [_op_ref(op) for op in removed],
            "unchanged": len(set(current_ops) & set(baseline_ops)),
            "findings": _findings_diff(inventory.findings, baseline.findings),
        }

    inputs_meta = _input_meta(documents)

    try:
        if args.openapi:
            _write_file(args.openapi, format_json(build_openapi(inventory)) + "\n")
        if args.markdown:
            _write_file(
                args.markdown,
                format_markdown(
                    operation_dicts,
                    inventory.findings,
                    totals=inventory.totals,
                    skipped_reasons=inventory.skipped_reasons,
                    inputs=inputs_meta,
                    diff=diff,
                )
                + "\n",
            )
        if args.csv:
            _write_file(args.csv, format_csv(operation_dicts) + "\n")
        if args.sarif:
            _write_file(
                args.sarif,
                format_sarif(inventory.findings, version=__version__) + "\n",
            )
    except OSError as exc:
        print(f"error: cannot write output file: {exc}", file=sys.stderr)
        return 2

    if output_format == "json":
        rendered = format_json(
            json_payload(
                operation_dicts,
                inventory.findings,
                totals=inventory.totals,
                hosts=inventory.hosts,
                skipped_reasons=inventory.skipped_reasons,
                inputs=inputs_meta,
                version=__version__,
                diff=diff,
            )
        )
    elif output_format == "markdown":
        rendered = format_markdown(
            operation_dicts,
            inventory.findings,
            totals=inventory.totals,
            skipped_reasons=inventory.skipped_reasons,
            inputs=inputs_meta,
            diff=diff,
        )
    elif output_format == "csv":
        rendered = format_csv(operation_dicts)
    elif output_format == "openapi":
        rendered = format_json(build_openapi(inventory))
    elif output_format == "sarif":
        rendered = format_sarif(inventory.findings, version=__version__)
    else:
        rendered = render_human(
            operation_dicts,
            inventory.findings,
            totals=inventory.totals,
            hosts=inventory.hosts,
            skipped_reasons=inventory.skipped_reasons,
            inputs=inputs_meta,
            diff=diff,
        )

    try:
        if args.output:
            _write_file(args.output, rendered + "\n")
        else:
            print(rendered)
    except OSError as exc:
        print(f"error: cannot write output file: {exc}", file=sys.stderr)
        return 2

    if args.exit_zero:
        return 0
    if inventory.findings:
        return 1
    if args.fail_on_diff and diff is not None:
        if diff["added"] or diff["removed"]:
            return 1
        if _diff_has_new_high(diff.get("findings") or {}):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
