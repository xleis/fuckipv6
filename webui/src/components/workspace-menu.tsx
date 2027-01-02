import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  ArrowUpRight, ClipboardPaste, Copy, Download, Pencil, RefreshCw, Scissors,
  Search, TextSelect, Trash2, type LucideIcon,
} from "lucide-react";
import { t } from "../i18n";
import { canReadClipboard, readClipboardText, writeClipboardText } from "../clipboard";

type Action = {
  label: string;
  icon: LucideIcon;
  run(): void | Promise<void>;
  disabled?: boolean;
  danger?: boolean;
};
type Menu = { x: number; y: number; host: Element; actions: Action[] };
type Editor = HTMLInputElement | HTMLTextAreaElement;

function locale(): Locale {
  return document.documentElement.lang.startsWith("en") ? "en" : "zh-CN";
}

function editActions(editor: Editor): Action[] {
  const language = locale();
  const start = editor.selectionStart;
  const end = editor.selectionEnd;
  if (editor.disabled || start === null || end === null) return [];
  const original = editor.value;
  const selected = original.slice(start, end);
  const editable = !editor.readOnly;
  const secret = editor.type === "password";
  function replace(text: string) {
    // A clipboard permission prompt may outlive this field or its contents.
    if (!editor.isConnected || editor.value !== original || editor.disabled || editor.readOnly) return;
    if (editor.maxLength >= 0) text = text.slice(0, Math.max(0, editor.maxLength - original.length + end! - start!));
    editor.focus({ preventScroll: true });
    editor.setSelectionRange(start, end);
    if (document.execCommand("insertText", false, text)) return;
    editor.setRangeText(text, start!, end!, "end");
    editor.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: text ? "insertFromPaste" : "deleteByCut" }));
  }
  const actions: Action[] = [];
  if (!secret) {
    if (editable) actions.push({ label: t(language, "menu.cut"), icon: Scissors, disabled: !selected,
      run: async () => { await writeClipboardText(selected); replace(""); } });
    actions.push({ label: t(language, "common.copy"), icon: Copy, disabled: !selected,
      run: () => writeClipboardText(selected) });
  }
  if (editable && canReadClipboard()) actions.push({ label: t(language, "menu.paste"), icon: ClipboardPaste,
    run: async () => { const text = await readClipboardText(); if (text) replace(text); } });
  actions.push({ label: t(language, "menu.select_all"), icon: TextSelect, disabled: !original,
    run: () => { editor.focus({ preventScroll: true }); editor.select(); } });
  return actions;
}

function actionsFor(target: Element): Action[] {
  if (
    target.closest(
      '[role="menu"], [role="listbox"], select, .network-topology-flow, .fp-table-wrap, .mp-page',
    )
  ) {
    return [];
  }
  if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) return editActions(target);
  const language = locale();
  const actions: Action[] = [];
  function copy(value?: string, key = "common.copy") {
    if (value) actions.push({ label: t(language, key), icon: Copy, run: () => writeClipboardText(value) });
  }
  function command(button: HTMLButtonElement | null, key: string, icon: LucideIcon, danger = false) {
    if (!button) return;
    actions.push({ label: t(language, key), icon, danger, disabled: button.disabled,
      run: () => { if (button.isConnected && !button.disabled) button.click(); } });
  }
  const selection = window.getSelection();
  if (selection && !selection.isCollapsed && selection.containsNode(target, true)) {
    copy(selection.toString());
    return actions;
  }
  const file = target.closest<HTMLElement>("[data-file-path]");
  if (file) {
    command(file.querySelector(".file-entry-name:enabled"), "menu.open", ArrowUpRight);
    command(file.querySelector('[data-file-action="download"]'), "file.page.download", Download);
    copy(file.dataset.filePath, "menu.copy_path");
    command(file.querySelector('[data-file-action="rename"]'), "file.page.rename", Pencil);
    command(file.querySelector('[data-file-action="delete"]'), "file.page.delete", Trash2, true);
    return actions;
  }
  const destination = target.closest<HTMLButtonElement>("button[data-page-id], .network-tabs button, button.application-row, button.overview-network-name, button.settings-link");
  if (destination) {
    const name = destination.querySelector("strong") ?? destination;
    if (!destination.matches('[aria-current="page"], [aria-pressed="true"]')) command(destination, "menu.open", ArrowUpRight);
    copy(name.innerText.trim(), "menu.copy_name");
  } else {
    const value = target.closest<HTMLElement>("code, pre, dd, td, .message-bubble p, .log-row");
    if (value) copy(value.innerText.trim());
  }
  if (!target.closest('[role="dialog"], [role="alertdialog"]') && target.closest(".app-shell")) {
    command(document.querySelector("[data-workspace-refresh]"), "common.refresh", RefreshCw);
    const search = document.getElementById("global-search-input");
    if (search) actions.push({ label: t(language, "common.search"), icon: Search, run: () => search.focus() });
  }
  return actions;
}

function Popup({ menu, close, execute }: { menu: Menu; close(): void; execute(action: Action): void }) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const panel = ref.current!;
    const previous = document.activeElement;
    panel.showPopover?.();
    panel.style.left = `${Math.max(6, Math.min(menu.x, window.innerWidth - panel.offsetWidth - 6))}px`;
    panel.style.top = `${Math.max(6, Math.min(menu.y, window.innerHeight - panel.offsetHeight - 6))}px`;
    const items = [...panel.querySelectorAll<HTMLButtonElement>("button:enabled")];
    items[0]?.focus({ preventScroll: true });
    function dismiss(event: Event) {
      if (!panel.contains(event.target as Node)) close();
    }
    function keyboard(event: KeyboardEvent) {
      const index = items.findIndex((item) => item === document.activeElement);
      const keys: Record<string, number> = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: items.length - 1 };
      if (event.key === "Escape" || event.key === "Tab") close();
      else if (Object.hasOwn(keys, event.key)) items[(keys[event.key] + items.length) % items.length]?.focus();
      else return;
      event.preventDefault();
      event.stopPropagation();
    }
    document.addEventListener("keydown", keyboard, true);
    document.addEventListener("pointerdown", dismiss, true);
    document.addEventListener("scroll", dismiss, true);
    window.addEventListener("blur", close);
    window.addEventListener("resize", close);
    return () => {
      document.removeEventListener("keydown", keyboard, true);
      document.removeEventListener("pointerdown", dismiss, true);
      document.removeEventListener("scroll", dismiss, true);
      window.removeEventListener("blur", close);
      window.removeEventListener("resize", close);
      if (previous instanceof HTMLElement && panel.contains(document.activeElement)) previous.focus({ preventScroll: true });
    };
  }, [menu, close]);
  return (
    <div ref={ref} className="workspace-menu context-menu" popover="manual" role="menu" aria-label={t(locale(), "menu.actions")}>
      {menu.actions.map((action) => (
        <button key={action.label} className={`context-item${action.danger ? " danger" : ""}`}
          type="button" role="menuitem" disabled={action.disabled} tabIndex={-1}
          onClick={() => execute(action)}>
          <action.icon size={15} aria-hidden="true" />{action.label}
        </button>
      ))}
    </div>
  );
}

export function WorkspaceMenu() {
  const [menu, setMenu] = useState<Menu | null>(null);
  const [error, setError] = useState("");
  const close = useCallback(() => setMenu(null), []);
  useEffect(() => {
    function open(event: MouseEvent) {
      // Bubble after Radix and the topology canvas: their object menus take priority.
      if (event.defaultPrevented) return;
      event.preventDefault();
      if (!(event.target instanceof Element)) return;
      const target = event.target;
      const actions = actionsFor(target);
      if (!actions.some((action) => !action.disabled)) return close();
      const rect = target.getBoundingClientRect();
      const keyboard = !event.clientX && !event.clientY;
      setMenu({ actions, host: target.closest('[role="dialog"], [role="alertdialog"]') ?? document.body,
        x: keyboard ? rect.left : event.clientX, y: keyboard ? rect.bottom : event.clientY });
    }
    document.addEventListener("contextmenu", open);
    return () => document.removeEventListener("contextmenu", open);
  }, [close]);
  useEffect(() => {
    if (!error) return;
    const timer = window.setTimeout(() => setError(""), 3600);
    return () => window.clearTimeout(timer);
  }, [error]);
  async function execute(action: Action) {
    close();
    try { await action.run(); }
    catch { setError(t(locale(), "menu.clipboard_failed")); }
  }
  return <>
    {menu && createPortal(<Popup menu={menu} close={close} execute={execute} />, menu.host)}
    {error && createPortal(<div className="workspace-menu-error" role="alert">{error}</div>, document.body)}
  </>;
}
