// SPDX-License-Identifier: AGPL-3.0-only
// A page that shows a Feed Token once is the answer to a POST. Point its history entry
// at a plain GET page, so a reload shows that page instead of sending the form again
// (which would rotate the token again, or fail to create the same Output twice).

export function initReveal(): void {
  const reveal = document.querySelector<HTMLElement>("[data-replace-url]");
  const url = reveal?.dataset.replaceUrl;
  if (url) window.history.replaceState(null, "", url);
}
