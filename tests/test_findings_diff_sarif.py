import json

from conftest import FAKE_JWT, PLANTED_SECRETS, har_entry, inventory_from_entries

from har_harvest.cli import main
from har_harvest.output import format_markdown, format_sarif, sarif_payload


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def assert_no_secrets(text):
    for secret in PLANTED_SECRETS:
        assert secret not in text


def write_har(tmp_path, name, entries):
    path = tmp_path / name
    payload = {"log": {"version": "1.2", "entries": entries}}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def token_entry(value):
    return har_entry(
        url="https://api.example.invalid/v1/reports?access_token=placeholder",
        query=[{"name": "access_token", "value": value}],
    )


def cookie_entry(name):
    return har_entry(
        url="https://api.example.invalid/v1/auth/login",
        response_cookies=[{"name": name, "value": "FAKE_COOKIE_VALUE", "secure": False}],
    )


# -- findings diff -------------------------------------------------------


def test_compare_reports_findings_added_against_clean_baseline(capsys, sample_har, clean_har):
    code, out, _err = run(capsys, str(sample_har), "--compare", str(clean_har), "--json")
    assert code == 1
    payload = json.loads(out)
    findings_diff = payload["diff"]["findings"]
    assert len(findings_diff["added"]) == 8
    assert findings_diff["resolved"] == []
    assert findings_diff["persisting"] == 0
    assert findings_diff["escalated"] == []
    assert {ref["id"] for ref in findings_diff["added"]} >= {"TOKEN_IN_URL", "COOKIE_NO_SECURE"}
    assert_no_secrets(out)


def test_compare_reports_findings_resolved_in_clean_retest(capsys, sample_har, clean_har):
    code, out, _err = run(capsys, str(clean_har), "--compare", str(sample_har), "--json")
    assert code == 0
    payload = json.loads(out)
    findings_diff = payload["diff"]["findings"]
    assert findings_diff["added"] == []
    assert len(findings_diff["resolved"]) == 8
    assert findings_diff["persisting"] == 0
    assert_no_secrets(out)


def test_compare_identical_capture_has_no_finding_changes(capsys, sample_har):
    code, out, _err = run(capsys, str(sample_har), "--compare", str(sample_har), "--json")
    assert code == 1  # findings are still present in the current capture
    findings_diff = json.loads(out)["diff"]["findings"]
    assert findings_diff["added"] == []
    assert findings_diff["resolved"] == []
    assert findings_diff["escalated"] == []
    assert findings_diff["persisting"] == 8


def test_compare_finding_escalation_is_reported(capsys, tmp_path):
    baseline = write_har(tmp_path, "baseline.har", [token_entry("abc123")])
    current = write_har(tmp_path, "current.har", [token_entry(FAKE_JWT)])
    code, out, _err = run(
        capsys, str(current), "--compare", str(baseline), "--json", "--fail-on-diff"
    )
    assert code == 1
    diff = json.loads(out)["diff"]["findings"]
    assert diff["added"] == []
    assert diff["resolved"] == []
    assert diff["persisting"] == 1
    assert len(diff["escalated"]) == 1
    escalated = diff["escalated"][0]
    assert escalated["id"] == "TOKEN_IN_URL"
    assert escalated["from"] == "MEDIUM"
    assert escalated["to"] == "HIGH"
    assert escalated["operation"]["path"] == "/v1/reports"
    assert_no_secrets(out)


def test_compare_distinguishes_cookie_names_on_one_operation(capsys, tmp_path):
    baseline = write_har(tmp_path, "baseline.har", [cookie_entry("session_id")])
    current = write_har(
        tmp_path,
        "current.har",
        [
            har_entry(
                url="https://api.example.invalid/v1/auth/login",
                response_cookies=[
                    {"name": "session_id", "value": "FAKE_COOKIE_VALUE", "secure": False},
                    {"name": "auth_token", "value": "FAKE_COOKIE_VALUE", "secure": False},
                ],
            )
        ],
    )
    code, out, _err = run(capsys, str(current), "--compare", str(baseline), "--json")
    assert code == 1
    diff = json.loads(out)["diff"]["findings"]
    added_cookies = {ref["evidence"]["cookie"] for ref in diff["added"]}
    assert added_cookies == {"auth_token"}


def test_human_diff_shows_findings_added_and_resolved(capsys, sample_har, clean_har):
    _code, out, _err = run(capsys, str(clean_har), "--compare", str(sample_har))
    assert "findings resolved (8)" in out
    assert "findings added (0)" in out
    assert "findings unchanged: 0" in out
    assert "TOKEN_IN_URL" in out


def test_markdown_diff_has_findings_sections(capsys, sample_har, clean_har):
    code, out, _err = run(
        capsys, str(sample_har), "--compare", str(clean_har), "--format", "markdown"
    )
    assert code == 1
    assert "### Findings added" in out
    assert "### Findings resolved" in out
    assert "TOKEN_IN_URL" in out
    assert_no_secrets(out)


def test_markdown_renderer_accepts_legacy_diff_without_findings():
    inventory = inventory_from_entries([har_entry()])
    diff = {
        "baseline": "old.har",
        "added": [{"method": "GET", "host": "api.example.invalid", "path": "/v1/new"}],
        "removed": [],
        "unchanged": 0,
    }
    text = format_markdown(
        inventory.operation_dicts(),
        inventory.findings,
        totals=inventory.totals,
        skipped_reasons={},
        inputs=[{"file": "new.har", "entries": 1, "parsed": 1, "skipped": 0}],
        diff=diff,
    )
    json_diff = json.loads(
        json.dumps(
            {
                "findings": diff.get("findings", []),
            }
        )
    )
    assert "### Findings added" in text
    assert "### Findings resolved" in text
    assert json_diff == {"findings": []}


# -- SARIF -----------------------------------------------------------------


def test_sarif_shape_levels_and_no_token_fingerprints(sample_har):
    inventory = inventory_from_entries(
        json.loads(sample_har.read_text(encoding="utf-8"))["log"]["entries"]
    )
    payload = sarif_payload(inventory.findings, version="0.1.0")
    text = format_sarif(inventory.findings, version="0.1.0")
    assert payload["version"] == "2.1.0"
    run0 = payload["runs"][0]
    assert run0["tool"]["driver"]["name"] == "har-harvest"
    assert run0["tool"]["driver"]["version"] == "0.1.0"
    rule_ids = {rule["id"] for rule in run0["tool"]["driver"]["rules"]}
    assert rule_ids == {finding.rule_id for finding in inventory.findings}
    assert len(run0["results"]) == len(inventory.findings)
    for rule in run0["tool"]["driver"]["rules"]:
        assert rule["shortDescription"]["text"]
        assert rule["help"]["text"]
    for result in run0["results"]:
        assert result["level"] in {"error", "warning", "note"}
        expected = {
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }
        assert result["level"] == expected[result["properties"]["severity"]]
        assert "fingerprints" not in result["properties"]["evidence"]
        assert result["partialFingerprints"]["harHarvestFinding/v1"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert '"fingerprints"' not in text
    assert_no_secrets(text)


def test_sarif_clean_capture_is_empty_but_valid(clean_har):
    from har_harvest.har import load_har_file
    from har_harvest.inventory import build_inventory

    inventory = build_inventory([load_har_file(str(clean_har))])
    payload = sarif_payload(inventory.findings)
    assert payload["runs"][0]["results"] == []
    assert payload["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_format_and_aux_file_via_cli(capsys, sample_har, tmp_path):
    code, out, _err = run(capsys, str(sample_har), "--format", "sarif")
    assert code == 1
    payload = json.loads(out)
    assert payload["runs"][0]["tool"]["driver"]["name"] == "har-harvest"
    assert len(payload["runs"][0]["results"]) == 8
    assert_no_secrets(out)

    target = tmp_path / "findings.sarif"
    code, out, _err = run(capsys, str(sample_har), "--sarif", str(target))
    assert code == 1
    assert "OPERATIONS" in out
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["version"] == "2.1.0"
    assert_no_secrets(target.read_text(encoding="utf-8"))


def test_sarif_clean_exits_zero(capsys, clean_har):
    code, out, _err = run(capsys, str(clean_har), "--format", "sarif")
    assert code == 0
    assert json.loads(out)["runs"][0]["results"] == []


# -- verdict line and finding labels ---------------------------------------


def test_human_output_starts_with_verdict(capsys, example_har):
    code, out, _err = run(capsys, str(example_har))
    assert code == 1
    first = out.splitlines()[0]
    assert first.startswith("Verdict: 3 findings need attention")
    assert "2 HIGH" in first
    assert "  next step: " in out
    assert "  fix: " not in out
    assert_no_secrets(out)


def test_human_output_clean_verdict(capsys, clean_har):
    code, out, _err = run(capsys, str(clean_har))
    assert code == 0
    assert out.splitlines()[0].startswith("Verdict: no findings")
