import { useSyncExternalStore } from "react";

export type Appearance = "system" | "light" | "dark";

const storageKey = "fuckipv6.appearance";
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();

function readAppearance(): Appearance {
  try {
    const value = window.localStorage.getItem(storageKey);
    if (value === "light" || value === "dark") return value;
  } catch {
    // Restricted browser contexts can still change the theme for this session.
  }
  return "system";
}

let appearance = readAppearance();
function applyAppearance(): void {
  document.documentElement.dataset.theme = appearance === "system"
    ? systemTheme.matches ? "dark" : "light"
    : appearance;
}

function updateAppearance(next: Appearance): void {
  appearance = next;
  applyAppearance();
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

function getAppearance(): Appearance {
  return appearance;
}

export function initAppearance(): void {
  applyAppearance();
  systemTheme.addEventListener("change", applyAppearance);
  window.addEventListener("storage", (event) => {
    if (event.key === storageKey || event.key === null) updateAppearance(readAppearance());
  });
}

export function setAppearance(next: Appearance): void {
  try {
    window.localStorage.setItem(storageKey, next);
  } catch {
    // Apply the current selection even when persistence is not available.
  }
  updateAppearance(next);
}

export function useAppearance(): Appearance {
  return useSyncExternalStore(subscribe, getAppearance);
}
