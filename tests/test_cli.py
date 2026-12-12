import csv
import io
import json

import pytest
from conftest import PLANTED_SECRETS, har_entry

from har_harvest.cli import main


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def assert_no_secrets(text):
    for secret in PLANTED_SECRETS:
        assert secret not in text


def test_human_output_exit_1_with_findings(capsys, sample_har):
    code, out, err = run(capsys, str(sample_har))
    assert code == 1
    assert "OPERATIONS (15)" in out
    assert "FINDINGS (8)" in out
    assert "/v1/users/{userId}" in out
    assert "TOKEN_IN_URL" in out
    # Offline file parser: no network banner on either stream.
    assert "Authorized use only" not in err
    assert "Authorized use only" not in out
    assert_no_secrets(out)
    assert_no_secrets(err)


def test_json_output(capsys, sample_har):
    code, out, _err = run(capsys, str(sample_har), "--json")
    assert code == 1
    payload = json.loads(out)
    assert payload["tool"] == "har-harvest"
    assert payload["totals"]["parsed"] == 22
    assert payload["totals"]["operations"] == 15
    assert len(payload["findings"]) == 8
    assert payload["skipped_reasons"] == {"missing_method": 1, "missing_request": 1}
    assert_no_secrets(out)


def test_clean_capture_exits_0(capsys, clean_har):
    code, out, _err = run(capsys, str(clean_har))
    assert code == 0
    assert "FINDINGS (0)" in out


def test_missing_file_exits_2(capsys, tmp_path):
    code, out, err = run(capsys, str(tmp_path / "nope.har"))
    assert code == 2
    assert out == ""
    assert "error" in err


def test_invalid_json_exits_2(capsys, tmp_path):
    bad = tmp_path / "bad.har"
    bad.write_text("{not json", encoding="utf-8")
    code, _out, err = run(capsys, str(bad))
    assert code == 2
    assert "invalid JSON" in err


def test_overlong_integer_is_invalid_json_not_a_crash(capsys, tmp_path):
    # json raises a bare ValueError for integers over sys.get_int_max_str_digits().
    bad = tmp_path / "bad.har"
    bad.write_text('{"log": {"entries": [], "n": ' + "1" * 5000 + "}}", encoding="utf-8")
    code, _out, err = run(capsys, str(bad))
    assert code == 2
    assert "invalid JSON" in err


def test_non_har_json_exits_2(capsys, tmp_path):
    bad = tmp_path / "bad.har"
    bad.write_text('{"hello": "world"}', encoding="utf-8")
    code, _out, err = run(capsys, str(bad))
    assert code == 2
    assert "not a HAR" in err


def test_auxiliary_files_written(capsys, sample_har, tmp_path):
    openapi_path = tmp_path / "spec.json"
    markdown_path = tmp_path / "inventory.md"
    csv_path = tmp_path / "inventory.csv"
    code, out, _err = run(
        capsys,
        str(sample_har),
        "--openapi",
        str(openapi_path),
        "--markdown",
        str(markdown_path),
        "--csv",
        str(csv_path),
    )
    assert code == 1
    assert "OPERATIONS" in out  # primary table still on stdout

    spec = json.loads(openapi_path.read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.0.")
    assert "/v1/users/{userId}" in spec["paths"]

    markdown = markdown_path.read_text(encoding="utf-8")
    assert "# HAR inventory" in markdown
    assert "TOKEN_IN_URL" in markdown

    rows = list(csv.reader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
    assert rows[0][0] == "method"
    assert any("/v1/users/{userId}" in row for row in rows)

    for text in (
        openapi_path.read_text(encoding="utf-8"),
        markdown,
        csv_path.read_text(encoding="utf-8"),
    ):
        assert_no_secrets(text)


def test_format_openapi_to_output_file(capsys, sample_har, tmp_path):
    target = tmp_path / "spec.json"
    code, out, _err = run(
        capsys, str(sample_har), "--format", "openapi", "-o", str(target), "--exit-zero"
    )
    assert code == 0
    assert out == ""
    spec = json.loads(target.read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.0.")


def test_format_csv_stdout(capsys, clean_har):
    code, out, _err = run(capsys, str(clean_har), "--format", "csv")
    assert code == 0
    assert out.splitlines()[0].startswith("method,host,")


def test_diff_mode_json(capsys, sample_har, second_har):
    code, out, _err = run(
        capsys, str(second_har), "--compare", str(sample_har), "--json"
    )
    assert code == 0  # second.har itself is clean
    payload = json.loads(out)
    diff = payload["diff"]
    assert diff["baseline"] == "sample.har"
    added = {(op["method"], op["path"]) for op in diff["added"]}
    removed = {(op["method"], op["path"]) for op in diff["removed"]}
    assert ("GET", "/v1/admin/audit-log") in added
    assert ("GET", "/v1/legacy") in removed
    assert diff["unchanged"] == 2


def test_compare_slug_templating_is_shared_between_captures(capsys, tmp_path):
    def write_har(name, slugs):
        path = tmp_path / name
        entries = [
            har_entry(url=f"https://api.example.invalid/v1/posts/{slug}") for slug in slugs
        ]
        path.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
        return path

    baseline = write_har("slugbase.har", ["hello-world"])
    current = write_har(
        "slugcur.har", ["hello-world", "second-post", "third-post"]
    )
    code, out, _err = run(
        capsys, str(current), "--compare", str(baseline), "--json"
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["diff"]["added"] == []
    assert payload["diff"]["removed"] == []
    assert payload["diff"]["unchanged"] == 1
    assert [op["path"] for op in payload["operations"]] == ["/v1/posts/{postId}"]

    code, _out, _err = run(
        capsys, str(current), "--compare", str(baseline), "--fail-on-diff"
    )
    assert code == 0


def test_fail_on_diff_without_findings(capsys, sample_har, second_har):
    code, _out, _err = run(
        capsys, str(second_har), "--compare", str(sample_har), "--fail-on-diff"
    )
    assert code == 1


def test_host_filters(capsys, sample_har):
    code, out, _err = run(
        capsys, str(sample_har), "--json", "--exclude-host", "cdn.example.invalid"
    )
    assert code == 1
    payload = json.loads(out)
    assert all(op["host"] != "cdn.example.invalid" for op in payload["operations"])

    code, out, _err = run(
        capsys, str(sample_har), "--json", "--host", "*.example.invalid"
    )
    payload = json.loads(out)
    assert {op["host"] for op in payload["operations"]} == {
        "api.example.invalid",
        "cdn.example.invalid",
    }


def test_multiple_inputs_merge(capsys, sample_har, clean_har):
    code, out, _err = run(capsys, str(sample_har), str(clean_har), "--json")
    payload = json.loads(out)
    assert payload["totals"]["parsed"] == 24
    assert [item["file"] for item in payload["inputs"]] == ["sample.har", "clean.har"]


def test_exit_zero_suppresses_findings_code(capsys, sample_har):
    code, out, _err = run(capsys, str(sample_har), "--exit-zero")
    assert code == 0
    assert "FINDINGS (8)" in out


def test_help_lists_key_options(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--openapi" in out
    assert "--compare" in out
    assert "--exclude-host" in out


def test_invalid_utf8_exits_2_without_traceback(capsys, tmp_path):
    bad = tmp_path / "bad.har"
    bad.write_bytes(b"\xff\xfe{}")
    code, out, err = run(capsys, str(bad))
    assert code == 2
    assert out == ""
    assert "error" in err
    assert "Traceback" not in err


def test_fail_on_diff_without_compare_is_a_usage_error(capsys, sample_har):
    with pytest.raises(SystemExit) as excinfo:
        main([str(sample_har), "--fail-on-diff"])
    assert excinfo.value.code == 2


def test_host_filter_reports_filtered_counts(capsys, sample_har):
    code, out, _err = run(
        capsys, str(sample_har), "--json", "--exclude-host", "cdn.example.invalid"
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["totals"]["filtered"] == 2
    assert payload["totals"]["entries"] == 24
    assert payload["totals"]["parsed"] == 20
    assert payload["totals"]["skipped"] == 2
    assert payload["inputs"][0]["filtered"] == 2

    code, out, _err = run(
        capsys, str(sample_har), "--exclude-host", "cdn.example.invalid"
    )
    assert code == 1
    assert "2 filtered by host filter" in out


def test_example_fixture_matches_readme_counts(capsys, example_har):
    code, out, _err = run(capsys, str(example_har))
    assert code == 1
    assert "OPERATIONS (3)" in out
    assert "FINDINGS (3) (2 HIGH, 1 LOW)" in out
    assert_no_secrets(out)


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "har-harvest" in capsys.readouterr().out


def test_wildcard_input_expands_without_shell(capsys, tmp_path, monkeypatch, clean_har):
    # Windows shells pass "*.har" through literally; the README form must
    # still merge every matching file (in sorted order).
    for name in ("b.har", "a.har"):
        (tmp_path / name).write_text(clean_har.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    code, out, err = run(capsys, "*.har", "--json")
    assert code == 0
    assert err == ""
    payload = json.loads(out)
    assert [item["file"] for item in payload["inputs"]] == ["a.har", "b.har"]
    assert payload["totals"]["parsed"] == 4


def test_wildcard_input_without_matches_exits_2(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, err = run(capsys, "*.har")
    assert code == 2
    assert out == ""
    assert "error" in err
    assert "Traceback" not in err
