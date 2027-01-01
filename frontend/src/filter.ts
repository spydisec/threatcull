// SPDX-License-Identifier: AGPL-3.0-only
// Table search. A toolbar marked data-filter-for="<table id>" stays hidden
// until this runs, so pages without JavaScript show the full table and no
// dead controls. Rows can carry data-state="enabled failed ..." for the
// optional state dropdown, and data-search="..." for the text to match. A
// [data-filter-empty] note shows when no row matches.

const normalise = (text: string): string => text.replace(/\s+/g, " ").trim().toLowerCase();

function apply(toolbar: HTMLElement): void {
  // A table, or a wrapper when the rows are split over more than one table.
  const table = document.getElementById(toolbar.dataset.filterFor ?? "");
  if (!table) return;
  const text = toolbar.querySelector<HTMLInputElement>("[data-filter-text]");
  const state = toolbar.querySelector<HTMLSelectElement>("[data-filter-state]");
  const count = toolbar.querySelector<HTMLElement>("[data-filter-count]");
  const empty = toolbar.querySelector<HTMLElement>("[data-filter-empty]");
  const words = normalise(text?.value ?? "").split(" ").filter(Boolean);
  const wanted = state?.value ?? "";

  const rows = Array.from(table.querySelectorAll<HTMLTableRowElement>("tbody > tr"));
  let shown = 0;
  for (const row of rows) {
    // A row's data-search, when set, names what to match (the Sources rows hold a
    // closed key form whose labels should not match). Otherwise search the row's
    // data, not its button labels ("Remove", "My network").
    const cells = Array.from(row.cells).filter((cell) => !cell.classList.contains("actions"));
    const haystack = normalise(
      row.dataset.search ?? cells.map((cell) => cell.textContent ?? "").join(" "),
    );
    const states = (row.dataset.state ?? "").split(" ");
    const visible =
      words.every((word) => haystack.includes(word)) && (!wanted || states.includes(wanted));
    row.hidden = !visible;
    if (visible) shown += 1;
  }
  // Rows can sit in a fold: open it while it holds matches, then put it back as it was.
  const filtering = words.length > 0 || wanted !== "";
  for (const fold of table.querySelectorAll<HTMLDetailsElement>("details.fold")) {
    const inside = Array.from(fold.querySelectorAll<HTMLTableRowElement>("tbody > tr"));
    const label = fold.querySelector<HTMLElement>("[data-fold-count]");
    // A row enabled here stays in place until the next page load: don't count it.
    const disabled = inside.filter((row) => row.dataset.state?.split(" ").includes("disabled"));
    if (label) {
      label.textContent = `${disabled.length} disabled Source${disabled.length === 1 ? "" : "s"}`;
    }
    if (filtering) {
      fold.dataset.before ??= String(fold.open);
      fold.open = inside.some((row) => !row.hidden);
      fold.hidden = !fold.open;
    } else {
      if (fold.dataset.before !== undefined) fold.open = fold.dataset.before === "true";
      delete fold.dataset.before;
      fold.hidden = false;
    }
  }
  if (empty) empty.hidden = shown > 0 || rows.length === 0;
  if (count) {
    const matched = `${shown} of ${rows.length}`;
    count.textContent = filtering ? matched : `${rows.length} total`;
  }
}

// A link to a row inside a closed fold (/sources#source-row-x) opens the fold first.
function openLinkedFold(): void {
  let id: string;
  try {
    id = decodeURIComponent(window.location.hash.slice(1));
  } catch {
    return; // a damaged link, such as "#%": nothing to open
  }
  const target = document.getElementById(id);
  const fold = target?.closest<HTMLDetailsElement>("details.fold");
  if (!target || !fold || fold.open) return;
  fold.open = true;
  target.scrollIntoView();
}

export function initFilters(): void {
  for (const toolbar of document.querySelectorAll<HTMLElement>("[data-filter-for]")) {
    toolbar.hidden = false;
    toolbar.addEventListener("input", () => apply(toolbar));
    apply(toolbar);
  }
  openLinkedFold();
  window.addEventListener("hashchange", openLinkedFold);
  // htmx swaps a row in place (enable/disable a Source): keep it filtered.
  document.addEventListener("htmx:afterSwap", () => {
    const notice = document.querySelector<HTMLElement>("[data-none-enabled]");
    if (notice) notice.hidden = document.querySelector('tr[data-state~="enabled"]') !== null;
    for (const toolbar of document.querySelectorAll<HTMLElement>("[data-filter-for]")) {
      apply(toolbar);
    }
  });
  // "/" jumps to the page's search field, unless the user is already typing.
  document.addEventListener("keydown", (event) => {
    const target = event.target as HTMLElement | null;
    const typing = target?.closest("input, textarea, select, [contenteditable]");
    if (event.key !== "/" || typing || event.ctrlKey || event.metaKey || event.altKey) return;
    const field = document.querySelector<HTMLInputElement>("[data-filter-text]");
    if (field) {
      event.preventDefault();
      field.focus();
    }
  });
}
