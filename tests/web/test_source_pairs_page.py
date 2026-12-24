# SPDX-License-Identifier: AGPL-3.0-only
"""The Sources page asks about near-identical lists and applies the operator's answer."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.catalog import CatalogEntry
from threatcull.clock import utcnow
from threatcull.store.db import open_database
from threatcull.store.runs import CompileStats, SourceShare, finish_run, start_run
from threatcull.store.source_pairs import PairQuestion, answer_pair, list_pairs
from threatcull.store.sources import sync_catalog

SAVED = "Saved. It applies from the next Compile."


def _entry(source_id: str, name: str, **overrides: object) -> CatalogEntry:
    return make_entry(
        id=source_id,
        name=name,
        url=f"https://{source_id}.example/1",
        default_enabled=True,
        **overrides,
    )


def _seed(
    tmp_path: Path,
    *questions: tuple[str, str, float],
    answers: tuple[tuple[str, str, str], ...] = (),
    name_a: str = "List A",
) -> None:
    """IP lists a, b and c, a domain list and an allowlist, with these questions open."""
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                _entry("a", name_a),
                _entry("b", "List B"),
                _entry("c", "List C"),
                _entry("dom", "Domains", kind="domain"),
                _entry("vendor", "Vendor", role="allowlist"),
            ],
        )
        for a, b, overlap in questions:
            conn.execute("INSERT INTO source_pairs VALUES (?, ?, NULL, ?)", (a, b, overlap))
        for a, b, answer in answers:
            answer_pair(conn, a, b, answer)  # type: ignore[arg-type]
    finally:
        conn.close()


def _record_sizes(tmp_path: Path, **entries: int) -> None:
    conn = open_database(tmp_path)
    try:
        run_id = start_run(conn, "compile", now=utcnow())
        stats = CompileStats(
            listed=0,
            unique=0,
            rejected=0,
            allowlisted=0,
            home=0,
            sources={sid: SourceShare(count, 0) for sid, count in entries.items()},
        )
        finish_run(conn, run_id, "ok", now=utcnow(), compile_stats=stats)
    finally:
        conn.close()


def _pairs(tmp_path: Path) -> list[PairQuestion]:
    conn = open_database(tmp_path)
    try:
        return list_pairs(conn)
    finally:
        conn.close()


def _page(client: TestClient) -> str:
    return " ".join(client.get("/sources").text.split())


def test_no_card_without_questions_or_answers(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    page = _page(client)
    assert "/sources/pairs" not in page
    assert "Lists you compared" not in page


def test_an_open_question_names_the_smaller_list_first(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("a", "b", 0.959))
    _record_sizes(tmp_path, a=900, b=200)
    page = _page(client)
    assert (
        '<strong>95% of "List B" is already in List A.</strong> They probably share the same '
        "data. Count them as one list?"
    ) in page
    assert ">Count as one</button>" in page
    assert ">Keep separate</button>" in page
    assert "These would all count as one" not in page
    assert page.index("/sources/pairs") < page.index('id="sources-table"')


def test_without_sizes_the_question_uses_the_stored_order(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("a", "b", 1.0))
    assert '100% of "List A" is already in List B.' in _page(client)


def test_a_stale_list_keeps_the_smaller_list_first(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("a", "b", 0.95))
    _record_sizes(tmp_path, a=900, b=200)
    _record_sizes(tmp_path, a=900)  # b is Stale, so this Compile left it out
    assert '95% of "List B" is already in List A.' in _page(client)


def test_a_join_of_more_than_two_lists_names_them_all(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("a", "b", 0.95), answers=(("b", "c", "one"),))
    assert "These would all count as one: List A, List B, List C." in _page(client)


def test_source_names_are_escaped(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    _seed(tmp_path, ("a", "b", 0.95), answers=(("a", "c", "separate"),), name_a="<script>x")
    page = client.get("/sources").text
    assert "<script>x" not in page
    assert '95% of "&lt;script&gt;x"' in page


@pytest.mark.parametrize(
    ("answer", "opposite", "button"),
    [("one", "separate", "Count separately"), ("separate", "one", "Count as one")],
)
def test_an_answer_is_saved_and_can_be_changed(
    client: TestClient, logged_in: str, tmp_path: Path, *, answer: str, opposite: str, button: str
) -> None:
    _seed(tmp_path, ("a", "b", 0.95))
    data = {"csrf": logged_in, "a": "b", "b": "a", "answer": answer}
    response = client.post("/sources/pairs", data=data)
    assert response.status_code == 200
    assert SAVED in response.text
    assert [p.answer for p in _pairs(tmp_path)] == [answer]
    page = " ".join(response.text.split())
    assert "Lists you compared" in page
    assert "is already in" not in page
    assert f'value="{opposite}"' in page
    assert f'value="{answer}"' not in page
    assert f">{button}</button>" in page

    client.post("/sources/pairs", data=data | {"answer": opposite})
    assert [p.answer for p in _pairs(tmp_path)] == [opposite]


def test_a_separate_pair_joined_another_way_says_so(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, answers=(("a", "c", "separate"), ("a", "b", "one"), ("b", "c", "one")))
    assert "They still count as one" in _page(client)


def test_lists_that_stopped_matching_are_not_said_to_count_as_one(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, answers=(("a", "b", "one"),))
    assert "count as one list." in _page(client)

    conn = open_database(tmp_path)
    try:
        conn.execute("UPDATE sources SET kind = 'domain' WHERE id = 'b'")
    finally:
        conn.close()
    page = _page(client)
    assert "count as one list." not in page
    assert "They count separately now" in page


@pytest.mark.parametrize(
    ("a", "b", "answer", "status"),
    [
        ("a", "missing", "one", 404),
        ("a", "", "one", 404),
        ("a", "a", "one", 400),
        ("a", "dom", "one", 400),
        ("a", "vendor", "separate", 400),
        ("a", "b", "maybe", 400),
        ("a", "b", "", 400),
    ],
)
def test_an_unusable_answer_is_refused(
    client: TestClient, logged_in: str, tmp_path: Path, *, a: str, b: str, answer: str, status: int
) -> None:
    _seed(tmp_path)
    response = client.post(
        "/sources/pairs", data={"csrf": logged_in, "a": a, "b": b, "answer": answer}
    )
    assert response.status_code == status
    assert 'role="alert"' in response.text
    assert _pairs(tmp_path) == []


def test_an_answer_without_csrf_is_refused(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.post("/sources/pairs", data={"a": "a", "b": "b", "answer": "one"})
    assert response.status_code == 403
    assert _pairs(tmp_path) == []


def test_an_answer_needs_a_login(client: TestClient, admin: str, tmp_path: Path) -> None:
    _seed(tmp_path)
    client.post(
        "/sources/pairs", data={"a": "a", "b": "b", "answer": "one"}, follow_redirects=False
    )
    assert _pairs(tmp_path) == []
