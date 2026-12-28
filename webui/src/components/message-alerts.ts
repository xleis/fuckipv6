/**
 * Cross-platform notifications (Web Notification API + Tauri native desktop
 * notification bridge) and Web Audio API phone-like ringtone / message chime.
 */

import { isDesktopShell } from "./message-media";

let audioCtx: AudioContext | null = null;
let ringTimer: number | null = null;
let ringMode: "idle" | "incoming" | "outgoing" = "idle";
let ringAudioEl: HTMLAudioElement | null = null;
let ringWavUrl: string | null = null;
let audioUnlocked = false;
let permissionRequested = false;

/** Synthesize a 3.2s classic dual-tone phone double-ring WAV data URL for reliable HTMLAudio playback. */
function getRingWavUrl(): string | null {
  if (ringWavUrl) return ringWavUrl;
  if (typeof btoa !== "function") return null;
  try {
    const sampleRate = 8000;
    const totalSec = 3.2;
    const numSamples = Math.floor(sampleRate * totalSec);
    const buffer = new ArrayBuffer(44 + numSamples * 2);
    const view = new DataView(buffer);
    const writeStr = (off: number, s: string) => {
      for (let i = 0; i < s.length; i++) view.setUint8(off + i, s.charCodeAt(i));
    };
    writeStr(0, "RIFF");
    view.setUint32(4, 36 + numSamples * 2, true);
    writeStr(8, "WAVE");
    writeStr(12, "fmt ");
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true); // PCM
    view.setUint16(22, 1, true); // mono
    view.setUint32(24, sampleRate, true);
    view.setUint32(28, sampleRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeStr(36, "data");
    view.setUint32(40, numSamples * 2, true);
    for (let i = 0; i < numSamples; i++) {
      const t = i / sampleRate;
      // Double ring: [0.0, 0.45] and [0.65, 1.10], silence until 3.2s
      const inFirst = t >= 0 && t <= 0.45;
      const inSecond = t >= 0.65 && t <= 1.1;
      let sample = 0;
      if (inFirst || inSecond) {
        const localT = inFirst ? t : t - 0.65;
        const env = Math.min(1, localT / 0.02, (0.45 - localT) / 0.02);
        const tremolo = 0.6 + 0.4 * Math.sin(2 * Math.PI * 20 * t);
        const carrier = 0.5 * (Math.sin(2 * Math.PI * 440 * t) + Math.sin(2 * Math.PI * 480 * t));
        sample = carrier * tremolo * env * 0.45;
      }
      view.setInt16(44 + i * 2, Math.max(-32767, Math.min(32767, Math.round(sample * 32767))), true);
    }
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunk = 8192;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    ringWavUrl = `data:audio/wav;base64,${btoa(binary)}`;
    return ringWavUrl;
  } catch {
    return null;
  }
}

function getAudioContext(): AudioContext | null {
  if (typeof window === "undefined") return null;
  const Ctx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext })
      .webkitAudioContext;
  if (!Ctx) return null;
  if (!audioCtx) {
    try {
      audioCtx = new Ctx();
    } catch {
      return null;
    }
  }
  if (audioCtx.state === "suspended") {
    void audioCtx.resume().catch(() => {});
  }
  return audioCtx;
}

/**
 * Call once during app mount so the first user gesture unlocks Web Audio and
 * requests browser notification permission non-intrusively.
 */
export function initMessageAlerts(): () => void {
  if (typeof window === "undefined") return () => {};
  const onGesture = () => {
    if (!audioUnlocked) {
      audioUnlocked = true;
      getAudioContext();
    }
    if (
      !permissionRequested &&
      !isDesktopShell() &&
      typeof Notification !== "undefined" &&
      Notification.permission === "default"
    ) {
      permissionRequested = true;
      void Notification.requestPermission().catch(() => {});
    }
  };
  window.addEventListener("pointerdown", onGesture, { passive: true });
  window.addEventListener("keydown", onGesture, { passive: true });
  return () => {
    window.removeEventListener("pointerdown", onGesture);
    window.removeEventListener("keydown", onGesture);
  };
}

/** Crisp two-note chime for incoming chat messages. */
export function playMessageChime(): void {
  const ctx = getAudioContext();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const playNote = (freq: number, start: number, dur: number, peak: number) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(freq, start);
      gain.gain.setValueAtTime(0.0001, start);
      gain.gain.exponentialRampToValueAtTime(peak, start + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, start + dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(start);
      osc.stop(start + dur + 0.02);
    };
    playNote(880, now, 0.11, 0.14);
    playNote(1174.66, now + 0.09, 0.16, 0.13);
  } catch {
    // Ignore audio errors on restricted devices.
  }
}

/** Play one classic phone ring burst (dual-tone 440Hz + 480Hz with 20Hz tremolo). */
function playPhoneRingBurst(durationSec: number, volume: number): void {
  const ctx = getAudioContext();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const osc1 = ctx.createOscillator();
    const osc2 = ctx.createOscillator();
    const lfo = ctx.createOscillator();
    const lfoGain = ctx.createGain();
    const master = ctx.createGain();

    osc1.type = "sine";
    osc1.frequency.setValueAtTime(440, now);
    osc2.type = "sine";
    osc2.frequency.setValueAtTime(480, now);

    lfo.type = "sine";
    lfo.frequency.setValueAtTime(20, now);
    lfoGain.gain.setValueAtTime(volume * 0.45, now);

    master.gain.setValueAtTime(0.0001, now);
    master.gain.linearRampToValueAtTime(volume, now + 0.03);
    master.gain.setValueAtTime(volume, now + Math.max(0.04, durationSec - 0.04));
    master.gain.linearRampToValueAtTime(0.0001, now + durationSec);

    lfo.connect(lfoGain);
    lfoGain.connect(master.gain);
    osc1.connect(master);
    osc2.connect(master);
    master.connect(ctx.destination);

    osc1.start(now);
    osc2.start(now);
    lfo.start(now);
    const stopAt = now + durationSec + 0.05;
    osc1.stop(stopAt);
    osc2.stop(stopAt);
    lfo.stop(stopAt);
  } catch {
    // Ignore audio errors.
  }
}

/** Play one gentle outgoing ringback tone (440Hz + 480Hz steady). */
function playRingbackBurst(durationSec: number, volume: number): void {
  const ctx = getAudioContext();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const osc1 = ctx.createOscillator();
    const osc2 = ctx.createOscillator();
    const master = ctx.createGain();
    osc1.type = "sine";
    osc1.frequency.setValueAtTime(440, now);
    osc2.type = "sine";
    osc2.frequency.setValueAtTime(480, now);
    master.gain.setValueAtTime(0.0001, now);
    master.gain.linearRampToValueAtTime(volume, now + 0.03);
    master.gain.setValueAtTime(volume, now + Math.max(0.04, durationSec - 0.04));
    master.gain.linearRampToValueAtTime(0.0001, now + durationSec);
    osc1.connect(master);
    osc2.connect(master);
    master.connect(ctx.destination);
    osc1.start(now);
    osc2.start(now);
    osc1.stop(now + durationSec + 0.05);
    osc2.stop(now + durationSec + 0.05);
  } catch {
    // Ignore audio errors.
  }
}

/** Continuous phone-like double-ring cadence for incoming voice/video calls. */
export function startIncomingRing(): void {
  if (ringMode === "incoming") return;
  stopRing();
  ringMode = "incoming";
  // Prefer HTMLAudioElement with synthesized WAV for reliable looping in WebKitGTK/browsers,
  // and fall back to Web Audio API bursts if HTMLAudio is blocked.
  const wavUrl = getRingWavUrl();
  let htmlAudioPlaying = false;
  if (wavUrl && typeof Audio !== "undefined") {
    try {
      if (!ringAudioEl) {
        ringAudioEl = new Audio(wavUrl);
        ringAudioEl.loop = true;
        ringAudioEl.volume = 0.85;
      }
      ringAudioEl.currentTime = 0;
      const playPromise = ringAudioEl.play();
      if (playPromise && typeof playPromise.catch === "function") {
        htmlAudioPlaying = true;
        playPromise.catch(() => {
          // If HTMLAudio autoplay fails, kick off Web Audio cycle
          if (ringMode === "incoming" && ringTimer === null) {
            startWebAudioRingCycle();
          }
        });
      }
    } catch {
      htmlAudioPlaying = false;
    }
  }
  if (!htmlAudioPlaying) {
    startWebAudioRingCycle();
  } else {
    // Also trigger mobile vibration on each cadence tick
    ringTimer = window.setInterval(() => {
      if (ringMode !== "incoming") return;
      if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
        try {
          navigator.vibrate([450, 200, 450]);
        } catch {
          // Ignore
        }
      }
    }, 3200);
  }
}

function startWebAudioRingCycle(): void {
  const cycle = () => {
    if (ringMode !== "incoming") return;
    // Double ring: 0.45s ring, 0.2s gap, 0.45s ring, then pause until 3.2s
    playPhoneRingBurst(0.45, 0.26);
    window.setTimeout(() => {
      if (ringMode === "incoming") playPhoneRingBurst(0.45, 0.26);
    }, 650);
    if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
      try {
        navigator.vibrate([450, 200, 450]);
      } catch {
        // Ignore
      }
    }
  };
  cycle();
  ringTimer = window.setInterval(cycle, 3200);
}

/** Gentle ringback cadence while waiting for remote peer to pick up. */
export function startOutgoingRingback(): void {
  if (ringMode === "outgoing") return;
  stopRing();
  ringMode = "outgoing";
  const cycle = () => {
    if (ringMode !== "outgoing") return;
    playRingbackBurst(0.9, 0.08);
  };
  cycle();
  ringTimer = window.setInterval(cycle, 3600);
}

export function stopRing(): void {
  ringMode = "idle";
  if (ringAudioEl) {
    try {
      ringAudioEl.pause();
      ringAudioEl.currentTime = 0;
    } catch {
      // Ignore
    }
  }
  if (ringTimer !== null) {
    window.clearInterval(ringTimer);
    ringTimer = null;
  }
  if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
    try {
      navigator.vibrate(0);
    } catch {
      // Ignore
    }
  }
}

export type SystemNotificationOptions = {
  title: string;
  body: string;
  tag?: string;
  urgent?: boolean;
  onClick?: () => void;
};

/**
 * Dispatch an OS-level notification across Tauri desktop (Linux/Windows/macOS)
 * and Web browsers (Chrome/Edge/Firefox/Safari/Android).
 */
export function sendSystemNotification(opts: SystemNotificationOptions): void {
  if (typeof window === "undefined") return;

  if (isDesktopShell()) {
    void fetch("/api/v1/desktop/notify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: opts.title,
        body: opts.body,
        urgent: Boolean(opts.urgent),
      }),
    }).catch(() => {});
  }

  if (typeof Notification !== "undefined" && Notification.permission === "granted") {
    try {
      const notif = new Notification(opts.title, {
        body: opts.body,
        tag: opts.tag,
        requireInteraction: Boolean(opts.urgent),
      });
      notif.onclick = () => {
        window.focus();
        opts.onClick?.();
        notif.close();
      };
    } catch {
      // Some mobile browsers require ServiceWorkerRegistration; silently ignore.
    }
  }
}

export function updateDocumentTitle(unreadCount: number, incomingCaller?: string): void {
  if (typeof document === "undefined") return;
  if (incomingCaller) {
    document.title = `📞 ${incomingCaller} · fuckipv6`;
  } else if (unreadCount > 0) {
    document.title = `(${unreadCount}) fuckipv6`;
  } else {
    document.title = "fuckipv6";
  }
}
