from conftest import PLANTED_SECRETS, bearer_headers, har_entry, inventory_from_entries

from har_harvest.output import format_csv, format_markdown, format_table


def test_format_table_alignment():
    text = format_table(["A", "BB"], [["1", "22"], ["333", "4"]])
    lines = text.splitlines()
    assert lines[0] == "A    BB"
    assert lines[1] == "---  --"
    assert lines[2] == "1    22"
    assert lines[3].startswith("333")


def test_markdown_escapes_pipe_and_backtick_in_path():
    inventory = inventory_from_entries(
        [har_entry(url="https://api.example.invalid/v1/a%7Cb%60c")]
    )
    text = format_markdown(
        inventory.operation_dicts(),
        inventory.findings,
        totals=inventory.totals,
        skipped_reasons={},
        inputs=[{"file": "x.har", "entries": 1, "parsed": 1, "skipped": 0, "filtered": 0}],
    )
    assert "\\|" in text
    assert "\\`" in text


def test_format_table_handles_none_and_newlines():
    text = format_table(["X"], [[None], ["a\nb"]])
    assert "a b" in text


def test_csv_shape_and_no_values():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/things/42?q=FAKE_QUERY_VALUE",
                headers=bearer_headers(),
            )
        ]
    )
    text = format_csv(inventory.operation_dicts())
    lines = text.splitlines()
    assert lines[0].startswith("method,host,schemes,path,count")
    assert "/v1/things/{thingId}" in lines[1]
    assert "FAKE_QUERY_VALUE" not in text
    for secret in PLANTED_SECRETS:
        assert secret not in text


def test_markdown_sections_diff_and_no_values():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/things/42?access_token=FAKE_JWT_VALUE_HERE",
                query=[{"name": "access_token", "value": "FAKE_JWT_VALUE_HERE"}],
            )
        ]
    )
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
    assert "# HAR inventory" in text
    assert "## Operations" in text
    assert "TOKEN_IN_URL" in text
    assert "## Diff vs old.har" in text
    assert "/v1/new" in text
    assert "FAKE_JWT_VALUE_HERE" not in text
