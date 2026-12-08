# SPDX-License-Identifier: AGPL-3.0-only
"""What the Allowlist page tells the operator: duplicates, errors, Detect results, labels."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path

from fastapi.testclient import TestClient

from tests.factories import apply_listing, make_entry
from tests.web.conftest import replace_services
from threatcull.clock import utcnow
from threatcull.fetcher import FetchError, FetchResult
from threatcull.home_detect import Candidate
from threatcull.indicators import Indicator
from threatcull.source_key import SourceKey
from threatcull.store.allowlist import AllowlistEntry, operator_entries
from threatcull.store.api_tokens import create_api_token
from threatcull.store.db import open_database
from threatcull.store.sources import sync_catalog


def _entries(tmp_path: Path) -> list[tuple[str, str, bool]]:
    conn = open_database(tmp_path)
    try:
        return [(e.value, e.note, e.mine) for e in operator_entries(conn)]
    finally:
        conn.close()


def _detector(candidates: list[Candidate]) -> object:
    def detect(
        *, existing: Sequence[AllowlistEntry] = (), extra_hosts: Iterable[str] = ()
    ) -> list[Candidate]:
        return list(candidates)

    return detect


def _public(answer: str) -> object:
    def fetch(
        url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        return FetchResult("ok", answer)

    return lambda: fetch


# --- Add -----------------------------------------------------------------------------


def test_adding_a_value_already_on_the_allowlist_keeps_the_entry(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    client.post(
        "/allowlist",
        data={"csrf": logged_in, "value": "8.8.8.8", "note": "google dns", "mine": "true"},
    )
    response = client.post(
        "/allowlist",
        data={"csrf": logged_in, "value": "8.8.8.8", "note": ""},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "8.8.8.8 is already on the allowlist" in response.text
    assert _entries(tmp_path) == [("8.8.8.8", "google dns", True)]


def test_add_confirms_with_a_flash(client: TestClient, logged_in: str) -> None:
    page = client.post("/allowlist", data={"csrf": logged_in, "value": "8.8.8.8"})
    assert "Added 8.8.8.8 to the allowlist." in page.text


def test_an_add_error_keeps_the_my_network_tick(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/allowlist",
        data={"csrf": logged_in, "value": "not a value!", "note": "n1", "mine": "true"},
    )
    assert response.status_code == 400
    assert 'name="mine" value="true" checked' in response.text
    assert 'aria-invalid="true"' in response.text


def test_a_whitespace_value_asks_for_a_value(client: TestClient, logged_in: str) -> None:
    response = client.post("/allowlist", data={"csrf": logged_in, "value": "   "})
    assert response.status_code == 400
    assert "Enter a value." in response.text
    assert "&#39;&#39; is not" not in response.text


# --- Remove and the My network button --------------------------------------------------


def test_removing_an_entry_that_is_gone_redirects_with_a_notice(
    client: TestClient, logged_in: str
) -> None:
    response = client.post(
        "/allowlist/remove",
        data={"csrf": logged_in, "value": "example.com"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/allowlist"
    page = client.get("/allowlist").text
    assert "example.com is not on the Allowlist" in page
    assert 'value="example.com"' not in page  # the Add form stays empty


def test_flagging_an_entry_that_is_gone_redirects_with_a_notice(
    client: TestClient, logged_in: str
) -> None:
    response = client.post(
        "/allowlist/mine",
        data={"csrf": logged_in, "value": "example.com", "mine": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "example.com is not on the Allowlist" in client.get("/allowlist").text


def test_row_buttons_name_their_entry(client: TestClient, logged_in: str) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "8.8.8.8"})
    client.post("/allowlist", data={"csrf": logged_in, "value": "1.1.1.1", "mine": "true"})
    page = client.get("/allowlist").text
    assert ">Mark as my network</button>" in page
    assert ">Unmark my network</button>" in page
    assert 'aria-label="Remove 8.8.8.8"' in page
    assert 'aria-label="Mark 8.8.8.8 as my network"' in page
    assert 'aria-label="Unmark 1.1.1.1 as my network"' in page


# --- Import ------------------------------------------------------------------------------


def test_import_as_my_network_flags_values_already_present(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "1.1.1.1", "note": "dns"})
    page = client.post(
        "/allowlist/import",
        data={"csrf": logged_in, "mine": "true"},
        files={"file": ("mine.txt", b"1.1.1.1\n", "text/plain")},
    ).text
    assert _entries(tmp_path) == [("1.1.1.1", "dns", True)]
    assert "1 already present (1 marked as my network)" in page


def test_import_summary_gives_reasons_and_counts_file_duplicates(
    client: TestClient, logged_in: str
) -> None:
    upload = b"10.0.0.1\ngarbage line\nfoo.example.org\nfoo.example.org\n"
    page = client.post(
        "/allowlist/import",
        data={"csrf": logged_in},
        files={"file": ("list.txt", upload, "text/plain")},
    ).text
    assert "Imported 1 new entry, 0 already present." in page
    assert "1 repeated line ignored." in page
    assert "no allowlist entry is needed" in page
    assert "not a public IP, CIDR or domain" in page


def test_import_of_an_empty_file_says_so(client: TestClient, logged_in: str) -> None:
    page = client.post(
        "/allowlist/import",
        data={"csrf": logged_in},
        files={"file": ("list.txt", b"# nothing here\n", "text/plain")},
    ).text
    assert "The file had no values to import." in page


def test_import_file_input_carries_the_size_limit(client: TestClient, logged_in: str) -> None:
    assert 'data-max-bytes="1048576"' in client.get("/allowlist").text


# --- Detect ------------------------------------------------------------------------------


def test_detect_with_no_public_address_says_none_was_found(
    client: TestClient, logged_in: str
) -> None:
    replace_services(client, home_detector=_detector([]))
    page = client.post("/allowlist/detect", data={"csrf": logged_in}).text
    assert "No public addresses found on this host." in page
    assert "every public address found" not in page


def test_detect_with_every_address_covered_says_so(client: TestClient, logged_in: str) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "45.9.20.0/24"})
    replace_services(client, home_detector=_detector([Candidate("45.9.20.1", "gateway")]))
    page = client.post("/allowlist/detect", data={"csrf": logged_in}).text
    assert "every public address found is already on the allowlist" in page
    assert "Add as my network" not in page


def test_detect_results_scroll_into_view(client: TestClient, logged_in: str) -> None:
    page = client.get("/allowlist").text
    assert 'id="find-addresses"' in page
    assert 'action="/allowlist/detect#find-addresses"' in page
    assert 'action="/allowlist/detect-public#find-addresses"' in page


def test_failed_public_ip_lookup_shows_only_the_error(client: TestClient, logged_in: str) -> None:
    def offline(
        url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        raise FetchError("offline")

    replace_services(client, public_ip_fetcher_factory=lambda: offline)
    page = client.post("/allowlist/detect-public", data={"csrf": logged_in}).text
    assert '<p class="error" role="alert">Could not learn the public IP' in page
    assert "every public address found" not in page
    assert "No public addresses found" not in page


def test_public_ip_already_covered_is_named(client: TestClient, logged_in: str) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "45.9.20.99"})
    replace_services(client, public_ip_fetcher_factory=_public("45.9.20.99"))
    page = client.post("/allowlist/detect-public", data={"csrf": logged_in}).text
    assert "Your public IP 45.9.20.99 is already on the allowlist." in page


def test_candidates_can_be_added_with_or_without_the_flag(
    client: TestClient, logged_in: str
) -> None:
    replace_services(
        client,
        home_detector=_detector([Candidate("45.9.21.53", "DNS resolver in /etc/resolv.conf")]),
    )
    page = client.post("/allowlist/detect", data={"csrf": logged_in}).text
    assert '<button type="submit" name="mine" value="false"' in page
    assert '<button type="submit" name="mine" value="true"' in page


def test_adding_a_candidate_with_htmx_swaps_only_its_row(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    response = client.post(
        "/allowlist",
        data={"csrf": logged_in, "value": "45.9.20.1", "note": "gateway", "mine": "true"},
        headers={"HX-Request": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 200
    assert response.text.lstrip().startswith("<tr")
    assert "Added as my network" in response.text
    assert _entries(tmp_path) == [("45.9.20.1", "gateway", True)]
    # No flash left behind for the next page.
    assert "Added 45.9.20.1" not in client.get("/allowlist").text


def test_a_candidate_add_error_with_htmx_stays_in_its_row(
    client: TestClient, logged_in: str
) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "45.9.20.1"})
    response = client.post(
        "/allowlist",
        data={"csrf": logged_in, "value": "45.9.20.1", "mine": "true"},
        headers={"HX-Request": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 200
    assert response.text.lstrip().startswith("<tr")
    assert "45.9.20.1 is already on the allowlist" in response.text


# --- Allowlist Sources -------------------------------------------------------------------


def test_allowlist_sources_show_unfetched_and_unused_lists(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                make_entry(
                    id=source_id,
                    name=name,
                    role="allowlist",
                    category="infrastructure",
                    business_use="unknown",
                    default_enabled=enabled,
                )
                for source_id, name, enabled in [
                    ("cdn", "Fetched CDN", True),
                    ("fresh", "Fresh CDN", True),
                    ("off", "Off CDN", False),
                ]
            ],
        )
        apply_listing(conn, "cdn", {Indicator("104.16.0.0/13", "cidr")}, now=utcnow())
    finally:
        conn.close()
    page = client.get("/allowlist").text
    assert 'href="/sources#source-row-cdn"' in page
    assert "not fetched yet" in page
    assert "not used" in page


def _api_detect(client: TestClient, tmp_path: Path) -> dict[str, object]:
    conn = open_database(tmp_path)
    try:
        token = create_api_token(conn, "script", "admin", now=utcnow())
    finally:
        conn.close()
    response = client.post(
        "/api/v1/allowlist/detect?public_ip=true", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    body: dict[str, object] = response.json()
    return body


def test_api_detect_says_when_the_public_ip_lookup_failed(
    client: TestClient, admin: str, tmp_path: Path
) -> None:
    def offline(
        url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        raise FetchError("offline")

    replace_services(client, public_ip_fetcher_factory=lambda: offline)
    assert _api_detect(client, tmp_path)["public_ip"] is None


def test_api_detect_names_a_public_ip_already_covered(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    client.post("/allowlist", data={"csrf": logged_in, "value": "45.9.20.99"})
    replace_services(client, public_ip_fetcher_factory=_public("45.9.20.99"))
    body = _api_detect(client, tmp_path)
    assert body["public_ip"] == "45.9.20.99"
    assert all(c["value"] != "45.9.20.99" for c in body["candidates"])  # type: ignore[attr-defined]
