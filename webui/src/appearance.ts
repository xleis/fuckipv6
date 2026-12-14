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

export type FontScale = "default" | "s" | "l" | "xl";

const fontScaleKey = "fuckipv6.font-scale";
const fontScaleValues: FontScale[] = ["default", "s", "l", "xl"];
const fontScaleListeners = new Set<() => void>();

function readFontScale(): FontScale {
  try {
    const value = window.localStorage.getItem(fontScaleKey);
    if (value && fontScaleValues.includes(value as FontScale)) return value as FontScale;
  } catch {
    // Restricted browser contexts can still change the scale for this session.
  }
  return "default";
}

let fontScale = readFontScale();
function applyFontScale(): void {
  if (fontScale === "default") delete document.documentElement.dataset.fontScale;
  else document.documentElement.dataset.fontScale = fontScale;
}

function updateFontScale(next: FontScale): void {
  fontScale = next;
  applyFontScale();
  for (const listener of fontScaleListeners) listener();
}

export function initFontScale(): void {
  applyFontScale();
  window.addEventListener("storage", (event) => {
    if (event.key === fontScaleKey || event.key === null) updateFontScale(readFontScale());
  });
}

export function setFontScale(next: FontScale): void {
  try {
    window.localStorage.setItem(fontScaleKey, next);
  } catch {
    // Apply the current selection even when persistence is not available.
  }
  updateFontScale(next);
}

export function useFontScale(): FontScale {
  return useSyncExternalStore(
    (listener) => {
      fontScaleListeners.add(listener);
      return () => { fontScaleListeners.delete(listener); };
    },
    () => fontScale,
  );
}
