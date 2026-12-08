// SPDX-License-Identifier: AGPL-3.0-only
// Copy buttons: navigator.clipboard needs HTTPS or localhost, so over a plain
// LAN address fall back to selecting the field and execCommand("copy").
// The outcome shows on the button and is read out through the field's status span.

const FAILED = "Copy failed: press Ctrl+C";

export function initCopy(): void {
  document.addEventListener("click", (event) => {
    const button = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-copy]");
    if (!button) return;
    const field = document.getElementById(button.dataset.copy ?? "");
    if (!(field instanceof HTMLInputElement)) return;
    const status = button.parentElement?.querySelector<HTMLElement>("[data-copy-status]");
    const report = (text: string): void => {
      button.textContent = text === FAILED ? "Copy failed" : text;
      if (status) status.textContent = text;
      window.setTimeout(() => {
        button.textContent = "Copy";
        if (status) status.textContent = "";
      }, 3000);
    };
    const failed = (): void => {
      // Selected, so the keyboard shortcut copies it.
      field.select();
      report(FAILED);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(field.value).then(() => report("Copied"), failed);
    } else {
      field.select();
      let copied = false;
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      }
      if (copied) report("Copied");
      else failed();
    }
  });
}
