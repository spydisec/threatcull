# SPDX-License-Identifier: AGPL-3.0-only
"""The Lookup page and ``/api/v1/lookup``, seeded through file:// Sources."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.clock import utcnow
from threatcull.datadir import outputs_dir
from threatcull.store.allowlist import add_entry
from threatcull.store.db import open_database
from threatcull.store.outputs import OutputSpec, create_output, ensure_default_outputs
from threatcull.store.source_pairs import answer_pair
from threatcull.store.sources import set_enabled, sync_catalog
from threatcull.web.jobs import PipelineRunner


@pytest.fixture
def seeded(tmp_path: Path) -> None:
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    (feeds / "a.txt").write_text("45.9.20.1\n45.9.21.7\n")
    (feeds / "b.txt").write_text("45.9.20.1\n")
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                make_entry(
                    id="a", url=(feeds / "a.txt").as_uri(), default_enabled=True, name="Source A"
                ),
                make_entry(
                    id="b", url=(feeds / "b.txt").as_uri(), default_enabled=True, name="Source B"
                ),
            ],
        )
        ensure_default_outputs(conn)
        add_entry(conn, "45.9.21.7", "our <b>partner</b>", now=utcnow())
    finally:
        conn.close()
    result = PipelineRunner(tmp_path).run()  # real fetcher, file:// only: no network
    assert result.status == "ok", result


def test_lookup_page_shows_sources_score_and_outputs(
    client: TestClient, logged_in: str, seeded: None
) -> None:
    page = client.get("/lookup", params={"q": " 45.9.20.1 "})
    assert page.status_code == 200
    assert "Source A" in page.text
    assert "Source B" in page.text
    assert "score 2" in page.text
    assert "current" in page.text


def test_lookup_page_shows_the_allowlist_reason_escaped(
    client: TestClient, logged_in: str, seeded: None
) -> None:
    page = client.get("/lookup", params={"q": "45.9.21.7"})
    assert page.status_code == 200
    assert "our &lt;b&gt;partner&lt;/b&gt;" in page.text
    assert "<b>partner</b>" not in page.text
    assert "Source A" in page.text


def test_lookup_page_shows_the_cap_like_the_cli(
    client: TestClient, logged_in: str, seeded: None
) -> None:
    # Two Sources: score 2, Tier medium, so the capped default ip-medium Output.
    page = client.get("/lookup", params={"q": "45.9.20.1"}).text
    assert "ip-medium (cap 25000)" in page


@pytest.mark.parametrize("value", ["192.168.1.10", "not a thing"])
def test_lookup_page_is_friendly_about_bad_values(
    client: TestClient, logged_in: str, value: str
) -> None:
    page = client.get("/lookup", params={"q": value})
    assert page.status_code == 200
    assert "is not a public IP, CIDR or domain" in page.text


def test_lookup_page_without_query_shows_the_form(client: TestClient, logged_in: str) -> None:
    page = client.get("/lookup")
    assert page.status_code == 200
    assert 'name="q"' in page.text
    assert "is not a public IP" not in page.text


def test_lookup_page_needs_login(client: TestClient) -> None:
    response = client.get("/lookup", params={"q": "45.9.20.1"}, follow_redirects=False)
    assert response.status_code == 303


def test_api_lookup(client: TestClient, logged_in: str, seeded: None) -> None:
    body = client.get("/api/v1/lookup", params={"q": "45.9.20.1"}).json()
    assert body["value"] == "45.9.20.1"
    assert body["kind"] == "ip"
    assert body["score"] == 2
    assert body["counted_as_one"] == []
    assert [s["source_name"] for s in body["sightings"]] == ["Source A", "Source B"]
    assert body["allowlisted_by"] is None
    assert all(set(o) == {"name", "max_entries"} for o in body["eligible_outputs"])

    allowed = client.get("/api/v1/lookup", params={"q": "45.9.21.7"}).json()
    assert allowed["allowlisted_by"]["note"] == "our <b>partner</b>"
    assert allowed["eligible_outputs"] == []


def test_api_lookup_rejects_bad_values(client: TestClient, logged_in: str) -> None:
    response = client.get("/api/v1/lookup", params={"q": "10.0.0.1"})
    assert response.status_code == 400


def test_api_lookup_needs_login(client: TestClient) -> None:
    assert client.get("/api/v1/lookup", params={"q": "45.9.20.1"}).status_code == 401


def test_lookup_page_caps_the_query_length_like_the_api(client: TestClient, logged_in: str) -> None:
    long_value = "a" * 501 + ".example.com"  # 513 characters
    page = client.get("/lookup", params={"q": long_value})
    assert page.status_code == 200
    assert "too long" in page.text
    assert "512" in page.text
    assert client.get("/api/v1/lookup", params={"q": long_value}).status_code == 422


@pytest.fixture
def seeded_roles(tmp_path: Path) -> None:
    """Source A (blocklist) lists two addresses, Vendor (allowlist) lists a range."""
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    (feeds / "a.txt").write_text("45.9.20.1\n45.9.23.3\n")
    (feeds / "b.txt").write_text("45.9.20.1\n")
    (feeds / "vendor.txt").write_text("45.9.40.0/24\n")
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                make_entry(
                    id="a", url=(feeds / "a.txt").as_uri(), default_enabled=True, name="Source A"
                ),
                make_entry(
                    id="b", url=(feeds / "b.txt").as_uri(), default_enabled=True, name="Source B"
                ),
                make_entry(
                    id="vendor",
                    url=(feeds / "vendor.txt").as_uri(),
                    default_enabled=True,
                    name="Vendor ranges",
                    role="allowlist",
                    category="infrastructure",
                ),
            ],
        )
        ensure_default_outputs(conn)
        create_output(
            conn, OutputSpec("ip-low", "ip", frozenset({"malicious"}), "low", None, "plain")
        )
        add_entry(conn, "45.9.22.8", "", now=utcnow())
    finally:
        conn.close()
    result = PipelineRunner(tmp_path).run()  # real fetcher, file:// only: no network
    assert result.status == "ok", result


def _row_of(page: str, source_name: str) -> str:
    rows = page.rsplit("<tbody>", maxsplit=1)[-1].split("<tr>")
    return next(row for row in rows if source_name in row)


def test_lookup_page_does_not_call_an_unpublished_output_published(
    client: TestClient, logged_in: str, seeded_roles: None, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        create_output(
            conn, OutputSpec("ip-new", "ip", frozenset({"malicious"}), "low", None, "plain")
        )
    finally:
        conn.close()
    page = client.get("/lookup", params={"q": "45.9.23.3"}).text
    # ip-low is published and holds it; ip-new qualifies but has never been published.
    assert "Published in 1 Output<" in page
    assert "ip-new (not published yet)" in page


def test_lookup_page_next_compile_promise_allows_for_a_cap(
    client: TestClient, logged_in: str, seeded_roles: None, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        create_output(
            conn, OutputSpec("ip-new", "ip", frozenset({"malicious"}), "low", 10, "plain")
        )
    finally:
        conn.close()
    page = client.get("/lookup", params={"q": "45.9.23.3"}).text
    assert "It qualifies for ip-new (cap 10, not published yet), but a cap" in page
    assert "adds it to" not in page


def test_lookup_page_with_only_unpublished_outputs_says_not_published_yet(
    client: TestClient, logged_in: str, tmp_path: Path, seeded_roles: None
) -> None:
    conn = open_database(tmp_path)
    try:
        conn.execute("UPDATE outputs SET last_published_at = NULL, last_count = NULL")
        conn.commit()
    finally:
        conn.close()
    for file in outputs_dir(tmp_path).iterdir():
        file.unlink()
    page = client.get("/lookup", params={"q": "45.9.23.3"}).text
    assert "Published in" not in page
    assert "Qualifies, not published yet" in page


def test_lookup_page_mutes_a_current_sighting_of_a_disabled_source(
    client: TestClient, logged_in: str, seeded_roles: None, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        set_enabled(conn, "b", False)
    finally:
        conn.close()
    page = client.get("/lookup", params={"q": "45.9.20.1"}).text
    disabled = _row_of(page, "Source B")
    assert "pill-bad" not in disabled
    assert "not counted" in disabled
    assert "pill-bad" in _row_of(page, "Source A")


def test_lookup_page_shows_an_allowlist_source_as_allowlisting(
    client: TestClient, logged_in: str, seeded_roles: None
) -> None:
    page = client.get("/lookup", params={"q": "45.9.40.0/24"}).text
    assert "Allowlisted" in page
    row = _row_of(page, "Vendor ranges")
    assert "pill-bad" not in row
    assert "allowlists it" in row
    # The "a blocklisted range could block many innocent hosts" note is for listed ranges.
    assert "innocent hosts" not in page


def test_lookup_page_allowlist_entry_without_a_note_has_no_trailing_colon(
    client: TestClient, logged_in: str, seeded_roles: None
) -> None:
    page = client.get("/lookup", params={"q": "45.9.22.8"}).text
    assert "allowlisted by 45.9.22.8<" in page


def test_lookup_page_has_no_cap_note_when_the_capped_output_holds_it(
    client: TestClient, logged_in: str, seeded_roles: None
) -> None:
    page = client.get("/lookup", params={"q": "45.9.20.1"}).text
    assert "ip-medium (cap 25000)" in page
    assert "a cap keeps the highest scores" not in page


def test_lookup_page_does_not_count_an_output_whose_cap_left_it_out(
    client: TestClient, logged_in: str, seeded_roles: None, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        create_output(conn, OutputSpec("ip-one", "ip", frozenset({"malicious"}), "low", 1, "plain"))
    finally:
        conn.close()
    assert PipelineRunner(tmp_path).run().status == "ok"
    kept = client.get("/lookup", params={"q": "45.9.20.1"}).text  # the highest score
    assert "ip-one (cap 1)" in kept
    assert "but a cap" not in kept
    left_out = client.get("/lookup", params={"q": "45.9.23.3"}).text
    assert "Published in 1 Output<" in left_out
    assert "It qualifies for ip-one (cap 1), but a cap" in left_out


def test_lookup_page_after_a_blocked_compile_says_what_devices_get(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    feed = tmp_path / "feed.txt"
    feed.write_text("".join(f"45.9.20.{i}\n" for i in range(1, 101)))
    conn = open_database(tmp_path)
    try:
        sync_catalog(conn, [make_entry(id="a", url=feed.as_uri(), default_enabled=True)])
        create_output(
            conn, OutputSpec("ip-all", "ip", frozenset({"malicious"}), "low", None, "plain")
        )
    finally:
        conn.close()
    runner = PipelineRunner(tmp_path)
    assert runner.run().status == "ok"
    feed.write_text("45.9.20.1\n45.9.99.1\n")
    assert runner.run().status == "blocked"
    guard = "The Shrink Guard blocked the last Compile"
    gone = client.get("/lookup", params={"q": "45.9.20.50"}).text
    assert "Published in 1 Output<" in gone
    assert "publishes removes it from ip-all." in gone
    assert guard in gone
    new = client.get("/lookup", params={"q": "45.9.99.1"}).text
    assert "Published in 1 Output<" not in new
    assert "Qualifies, not published yet" in new
    assert "publishes adds it to ip-all." in new
    assert guard in new
    assert guard not in client.get("/lookup", params={"q": "45.9.20.1"}).text


def test_lookup_page_shows_a_newly_allowlisted_value_is_still_published(
    client: TestClient, logged_in: str, seeded_roles: None, tmp_path: Path
) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "45.9.23.3"})
    page = client.get("/lookup", params={"q": "45.9.23.3"}).text
    assert ">Allowlisted</span>" in page
    assert "publishes removes it from ip-low." in page


def test_lookup_page_treats_whitespace_as_no_value(client: TestClient, logged_in: str) -> None:
    page = client.get("/lookup", params={"q": "   "}).text
    assert "&#39;&#39; is not" not in page
    assert "'' is not" not in page
    assert "Enter an IP, CIDR or domain." in page
    assert 'role="alert"' in page


def test_lookup_page_and_api_explain_lists_counted_as_one(
    client: TestClient, logged_in: str, seeded: None, tmp_path: Path
) -> None:
    assert "counted as" not in client.get("/lookup", params={"q": "45.9.20.1"}).text
    conn = open_database(tmp_path)
    try:
        answer_pair(conn, "a", "b", "one")
    finally:
        conn.close()
    page = client.get("/lookup", params={"q": "45.9.20.1"}).text
    assert "score 1" in page
    assert "In 2 lists, counted as 1: Source A and Source B count as one" in page
    body = client.get("/api/v1/lookup", params={"q": "45.9.20.1"}).json()
    assert body["score"] == 1
    assert body["counted_as_one"] == [["Source A", "Source B"]]
