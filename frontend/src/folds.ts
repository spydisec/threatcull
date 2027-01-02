// SPDX-License-Identifier: AGPL-3.0-only
// Folded sections (<details>). One the user opened stays open when htmx swaps a fresh
// copy in, if its summary has an id. One that hides a field the browser refuses opens,
// so the browser can show its message; otherwise the form would seem to do nothing.

interface OobSwap {
  target: Element;
  fragment: DocumentFragment;
}

/** Opens every closed fold around `element`; false if none was closed. */
function openFoldsAround(element: Element): boolean {
  let opened = false;
  let fold = element.closest("details");
  while (fold) {
    opened ||= !fold.open;
    fold.open = true;
    fold = fold.parentElement?.closest("details") ?? null;
  }
  return opened;
}

export function initFolds(): void {
  document.addEventListener("htmx:oobBeforeSwap", (event) => {
    const { target, fragment } = (event as CustomEvent<OobSwap>).detail;
    for (const summary of target.querySelectorAll("details[open] > summary[id]")) {
      fragment.querySelector(`#${CSS.escape(summary.id)}`)?.parentElement?.setAttribute("open", "");
    }
  });
  // "invalid" does not bubble, so listen while it goes down.
  document.addEventListener(
    "invalid",
    (event) => {
      const field = event.target as HTMLInputElement;
      if (!openFoldsAround(field)) return;
      // Safari has already found the field unfocusable, so show the message here, once
      // the field is visible. An earlier field with a mistake goes first.
      event.preventDefault();
      const first = field.form?.querySelector(":is(input, select, textarea):invalid");
      if (field === first) requestAnimationFrame(() => field.reportValidity());
    },
    true,
  );
}
