/**
 * Clipboard helpers that work both in secure contexts (HTTPS / localhost)
 * and plain HTTP headless WebUI origins where `navigator.clipboard` is absent.
 */

export function canReadClipboard(): boolean {
  return (
    typeof navigator !== "undefined" &&
    typeof navigator.clipboard?.readText === "function"
  );
}

export async function readClipboardText(): Promise<string> {
  if (!canReadClipboard()) {
    throw new Error("Clipboard read is unavailable in this browser context");
  }
  return navigator.clipboard.readText();
}

export async function writeClipboardText(text: string): Promise<void> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through to execCommand("copy") for non-HTTPS origins or restricted webviews.
    }
  }
  if (typeof document === "undefined" || !document.body) {
    throw new Error("Clipboard write is unavailable");
  }
  const previousFocus =
    document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  let copied = false;
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    copied = document.execCommand("copy");
  } finally {
    textarea.remove();
    previousFocus?.focus({ preventScroll: true });
  }
  if (!copied) {
    throw new Error("Clipboard copy command failed");
  }
}
