# SPDX-License-Identifier: AGPL-3.0-only
"""The pages fit and work in a real browser."""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser.conftest import NewPage, log_in

pytestmark = pytest.mark.browser

PAGES = {
    "/": "Dashboard",
    "/sources": "Sources",
    "/allowlist": "Allowlist",
    "/outputs": "Outputs",
    "/runs": "Runs",
    "/lookup?q=45.9.20.1": "Lookup",
    "/settings": "Settings",
}
PHONE, TABLET, DESKTOP = 390, 820, 1440

# Text whose contrast with the nearest solid background is below 4.5:1 (WCAG AA).
LOW_CONTRAST = """() => {
  const canvas = document.createElement("canvas").getContext("2d", {willReadFrequently: true});
  const rgba = (colour) => {
    canvas.clearRect(0, 0, 1, 1);
    canvas.fillStyle = colour;
    canvas.fillRect(0, 0, 1, 1);
    return [...canvas.getImageData(0, 0, 1, 1).data];
  };
  const luminance = (colour) => {
    const [r, g, b] = colour.slice(0, 3).map((value) => {
      const part = value / 255;
      return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const found = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const text = walker.currentNode.textContent.trim();
    const element = walker.currentNode.parentElement;
    if (!text || !element.getClientRects().length) continue;
    if (element.closest(".sr-only, .skip-link, script, option, :disabled")) continue;
    let background = [255, 255, 255, 255];
    for (let box = element; box; box = box.parentElement) {
      const colour = rgba(getComputedStyle(box).backgroundColor);
      if (colour[3] > 250) { background = colour; break; }
    }
    const style = getComputedStyle(element);
    const front = luminance(rgba(element.closest("svg") ? style.fill : style.color));
    const back = luminance(background);
    const ratio = (Math.max(front, back) + 0.05) / (Math.min(front, back) + 0.05);
    if (ratio < 4.5) found.push(`${text.slice(0, 40)} (${ratio.toFixed(2)})`);
  }
  return found;
}"""


def _sideways(page: Page) -> int:
    """How many pixels the page scrolls sideways."""
    return int(page.evaluate("document.documentElement.scrollWidth - window.innerWidth"))


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [PHONE, TABLET, DESKTOP])
@pytest.mark.parametrize("path", PAGES)
def test_page_fits_and_reads_well(new_page: NewPage, path: str, width: int, scheme: str) -> None:
    page = new_page(width=width, scheme=scheme)
    response = page.goto(path)
    assert response is not None
    assert response.status == 200
    expect(page.get_by_role("heading", level=1)).to_contain_text(PAGES[path])
    assert _sideways(page) <= 0
    assert page.evaluate(LOW_CONTRAST) == []


@pytest.mark.parametrize("path", PAGES)
def test_page_works_without_javascript(new_page: NewPage, path: str) -> None:
    page = new_page(scripts=False)
    page.goto(path)
    expect(page.get_by_role("heading", level=1)).to_contain_text(PAGES[path])


def test_login_without_javascript(new_page: NewPage) -> None:
    page = new_page(scripts=False, logged_in=False)
    log_in(page)
    expect(page.get_by_role("heading", level=1)).to_contain_text("Dashboard")


def test_phone_menu_leads_to_every_page(new_page: NewPage) -> None:
    page = new_page(width=PHONE)
    page.goto("/")
    menu = page.locator("details.menu")
    expect(menu.get_by_role("link", name="Sources")).to_be_hidden()
    menu.locator("summary").click()
    menu.get_by_role("link", name="Sources").click()
    expect(page.get_by_role("heading", level=1)).to_contain_text("Sources")


def test_phone_menu_bar_never_covers_the_focused_control(new_page: NewPage) -> None:
    page = new_page(width=PHONE)
    page.goto("/settings")
    page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
    fields = page.locator("main input:visible, main button:visible, main select:visible")
    for field in reversed(fields.all()):
        field.focus()
        box, bar = field.bounding_box(), page.locator("details.menu").bounding_box()
        assert box is not None
        assert bar is not None
        assert box["y"] >= bar["y"] + bar["height"], field.evaluate("element => element.outerHTML")


def test_sources_filter_as_you_type(new_page: NewPage) -> None:
    page = new_page()
    page.goto("/sources")
    page.get_by_role("searchbox", name="Search Sources").fill("domain list")
    expect(page.locator("#source-row-dom-one")).to_be_visible()
    expect(page.locator("#source-row-ip-one")).to_be_hidden()


def test_source_toggles_in_place(new_page: NewPage) -> None:
    page = new_page()
    page.goto("/sources")
    page.evaluate("window.samePage = true")
    button = page.locator("#source-toggle-ip-two")
    button.click()
    expect(button).to_have_text("Enable")
    button.click()
    expect(button).to_have_text("Disable")
    assert page.evaluate("window.samePage") is True


def test_trend_charts_are_drawn_for_both_periods(new_page: NewPage) -> None:
    page = new_page()
    page.goto("/")
    drawn = """canvas => canvas.width > 0 &&
      canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height).data.some(Boolean)"""
    for label in ("24 hours", "30 days"):
        page.get_by_text(label, exact=True).click()
        charts = page.locator("canvas[data-chart]:visible")
        expect(charts).to_have_count(2)
        for chart in charts.all():
            page.wait_for_function(drawn, arg=chart.element_handle())


def test_dashboard_shows_a_finished_run_without_a_reload(new_page: NewPage) -> None:
    page = new_page()
    page.clock.install()
    page.goto("/")
    page.evaluate("window.samePage = true")
    page.evaluate("document.getElementById('dashboard-body').dataset.old = 'yes'")
    other = new_page()
    other.goto("/runs")
    other.get_by_role("button", name="Run now").click()
    expect(other.get_by_role("heading", level=1)).to_contain_text("Runs")
    old = page.locator("#dashboard-body[data-old]")
    # The status line polls every 20 seconds. Stay under a minute: the dashboard then
    # refreshes anyway, which would hide a missed finish.
    for _ in range(2):
        page.wait_for_timeout(1_000)
        page.clock.fast_forward(20_000)
    expect(old).to_have_count(0)
    expect(page.locator("#dashboard-body")).to_have_count(1)
    assert page.evaluate("window.samePage") is True


def test_an_open_run_stays_open_when_a_new_run_arrives(new_page: NewPage) -> None:
    page = new_page()
    page.goto("/runs")
    summary = page.locator("summary[id^=run-][id$=-outputs]").first
    summary.click()
    kept = f"details:has(> #{summary.get_attribute('id')})"
    page.evaluate("document.getElementById('runs-history').dataset.old = 'yes'")
    page.evaluate("htmx.trigger(document.body, 'run-finished')")
    expect(page.locator("#runs-history[data-old]")).to_have_count(0)
    expect(page.locator(kept)).to_have_attribute("open", "")
    expect(page.locator("#runs-history details[open]")).to_have_count(1)


def test_a_mistake_in_a_folded_field_opens_the_fold(new_page: NewPage) -> None:
    page = new_page()
    page.goto("/sources?add=1")
    column = page.locator("input[name=csv_column]")
    column.evaluate("field => { field.value = '-1'; }")
    form = page.locator("form", has=column)
    for field in form.locator("input[required]:visible").all():
        field.fill(
            "https://lists.example/a.txt" if "url" in str(field.get_attribute("name")) else "A"
        )
    expect(column).to_be_hidden()
    form.get_by_role("button", name="Add and enable").click()
    expect(column).to_be_visible()
    expect(column).to_be_focused()
