// SPDX-License-Identifier: AGPL-3.0-only
// Page refreshes driven by htmx. The dashboard body swaps itself every minute and
// when a run finishes; a swap would drop keyboard focus to <body>, so it waits
// while focus is inside it (the next tick after focus leaves catches up). The Trend's
// period switch keeps its focus through a swap, so it doesn't hold one back. When a
// run finishes, a flash like "Run started." is out of date, so it goes.

export function initRefresh(): void {
  document.addEventListener("htmx:confirm", (event) => {
    const target = event.target as HTMLElement | null;
    if (target?.id !== "dashboard-body") return;
    const active = document.activeElement;
    if (active?.matches('input[name="trend-period"]')) return;
    if (target.contains(active)) event.preventDefault();
  });
  document.addEventListener("run-finished", () => {
    for (const flash of document.querySelectorAll(".flash")) flash.remove();
  });
}
