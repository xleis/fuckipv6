import { useSyncExternalStore } from "react";

export type BackgroundFit = "cover" | "contain" | "stretch";

export type BackgroundSettings = {
  fit: BackgroundFit;
  scale: number;
  positionX: number;
  positionY: number;
  imageOpacity: number;
  dim: number;
  blur: number;
  mask: number;
  imageName: string;
};

type BackgroundState = {
  settings: BackgroundSettings;
  imageUrl: string | null;
  ready: boolean;
};

const settingsKey = "fuckipv6.background.settings";
const dbName = "fuckipv6-background";
const storeName = "images";
const imageKey = "current";

const defaultSettings: BackgroundSettings = {
  fit: "cover",
  scale: 1,
  positionX: 50,
  positionY: 50,
  imageOpacity: 1,
  dim: 0.25,
  blur: 0,
  mask: 0.82,
  imageName: "",
};

const listeners = new Set<() => void>();

function clamp(value: unknown, min: number, max: number, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value)
    ? Math.min(max, Math.max(min, value))
    : fallback;
}

function readSettings(): BackgroundSettings {
  try {
    const raw = window.localStorage.getItem(settingsKey);
    if (!raw) return { ...defaultSettings };
    const parsed = JSON.parse(raw) as Partial<BackgroundSettings>;
    const fit: BackgroundFit =
      parsed.fit === "contain" || parsed.fit === "stretch" ? parsed.fit : "cover";
    return {
      fit,
      scale: clamp(parsed.scale, 0.5, 2.5, defaultSettings.scale),
      positionX: clamp(parsed.positionX, 0, 100, defaultSettings.positionX),
      positionY: clamp(parsed.positionY, 0, 100, defaultSettings.positionY),
      imageOpacity: clamp(parsed.imageOpacity, 0, 1, defaultSettings.imageOpacity),
      dim: clamp(parsed.dim, 0, 1, defaultSettings.dim),
      blur: clamp(parsed.blur, 0, 32, defaultSettings.blur),
      mask: clamp(parsed.mask, 0, 1, defaultSettings.mask),
      imageName: typeof parsed.imageName === "string" ? parsed.imageName : "",
    };
  } catch {
    return { ...defaultSettings };
  }
}

function persistSettings(settings: BackgroundSettings): void {
  try {
    window.localStorage.setItem(settingsKey, JSON.stringify(settings));
  } catch {
    // The current session still keeps the chosen appearance.
  }
}

function applyDocumentState(): void {
  const root = document.documentElement;
  if (state.imageUrl) root.dataset.hasBackground = "true";
  else delete root.dataset.hasBackground;
  root.style.setProperty("--ui-component-mask", String(state.settings.mask));
}

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("persist_failed"));
      return;
    }
    const request = indexedDB.open(dbName, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(storeName)) {
        request.result.createObjectStore(storeName);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error("persist_failed"));
    request.onblocked = () => reject(new Error("persist_failed"));
  });
}

async function writeImage(blob: Blob): Promise<void> {
  const database = await openDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = database.transaction(storeName, "readwrite");
      transaction.objectStore(storeName).put(blob, imageKey);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(new Error("persist_failed"));
      transaction.onabort = () => reject(new Error("persist_failed"));
    });
  } finally {
    database.close();
  }
}

async function readImage(): Promise<Blob | null> {
  const database = await openDatabase();
  try {
    return await new Promise<Blob | null>((resolve, reject) => {
      const transaction = database.transaction(storeName, "readonly");
      const request = transaction.objectStore(storeName).get(imageKey);
      request.onsuccess = () => {
        resolve(request.result instanceof Blob ? request.result : null);
      };
      request.onerror = () => reject(new Error("persist_failed"));
    });
  } finally {
    database.close();
  }
}

async function deleteImage(): Promise<void> {
  const database = await openDatabase();
  try {
    await new Promise<void>((resolve) => {
      const transaction = database.transaction(storeName, "readwrite");
      transaction.objectStore(storeName).delete(imageKey);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => resolve();
      transaction.onabort = () => resolve();
    });
  } finally {
    database.close();
  }
}

let state: BackgroundState = {
  settings: readSettings(),
  imageUrl: null,
  ready: false,
};

function update(next: BackgroundState): void {
  state = next;
  applyDocumentState();
  for (const listener of listeners) listener();
}

export async function initBackground(): Promise<void> {
  applyDocumentState();
  try {
    const blob = await readImage();
    if (blob) {
      const imageUrl = URL.createObjectURL(blob);
      update({
        settings: state.settings,
        imageUrl,
        ready: true,
      });
      return;
    }
  } catch {
    // Missing IndexedDB or a cleared store simply leaves the plain theme.
  }
  update({ ...state, ready: true });
}

export async function setBackgroundImage(file: File): Promise<void> {
  if (!file.type.startsWith("image/")) throw new Error("invalid");
  if (file.size > 25 * 1024 * 1024) throw new Error("too_large");
  await writeImage(file);
  const previous = state.imageUrl;
  const imageUrl = URL.createObjectURL(file);
  const settings = { ...state.settings, imageName: file.name };
  persistSettings(settings);
  update({ settings, imageUrl, ready: true });
  if (previous) URL.revokeObjectURL(previous);
}

export async function clearBackground(): Promise<void> {
  const previous = state.imageUrl;
  const settings = { ...state.settings, imageName: "" };
  persistSettings(settings);
  update({ settings, imageUrl: null, ready: state.ready });
  if (previous) URL.revokeObjectURL(previous);
  try {
    await deleteImage();
  } catch {
    // Clearing the visible background is already enough for this session.
  }
}

export function updateBackgroundSettings(patch: Partial<BackgroundSettings>): void {
  const next = { ...state.settings, ...patch };
  const settings: BackgroundSettings = {
    ...next,
    fit: next.fit === "contain" || next.fit === "stretch" ? next.fit : "cover",
    scale: clamp(next.scale, 0.5, 2.5, defaultSettings.scale),
    positionX: clamp(next.positionX, 0, 100, defaultSettings.positionX),
    positionY: clamp(next.positionY, 0, 100, defaultSettings.positionY),
    imageOpacity: clamp(next.imageOpacity, 0, 1, defaultSettings.imageOpacity),
    dim: clamp(next.dim, 0, 1, defaultSettings.dim),
    blur: clamp(next.blur, 0, 32, defaultSettings.blur),
    mask: clamp(next.mask, 0, 1, defaultSettings.mask),
  };
  persistSettings(settings);
  update({ ...state, settings });
}

export function useBackground(): BackgroundState {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    () => state,
  );
}
