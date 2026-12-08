// SPDX-License-Identifier: AGPL-3.0-only
// An upload field marked data-max-bytes="<n>" refuses a larger file before the form is
// sent, so the browser shows the field's own message instead of the server's bare 413.

export function initFileSize(): void {
  document.addEventListener("change", (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !input.dataset.maxBytes) return;
    const limit = Number(input.dataset.maxBytes);
    const file = input.files?.[0];
    input.setCustomValidity(
      file && file.size > limit
        ? `The file is larger than ${Math.floor(limit / 1024)} KiB. Choose a smaller file.`
        : "",
    );
    input.reportValidity();
  });
}
