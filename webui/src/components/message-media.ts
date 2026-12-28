/**
 * Browser media engines for the message page.
 *
 * - Voice: mono PCM16 @ 16 kHz over the node link. Capture and mixing run in
 *   an AudioWorklet (per-peer jitter buffers, single output node) with a
 *   ScriptProcessor fallback, so many participants do not churn the main
 *   thread with one AudioBufferSourceNode per 20 ms chunk.
 * - Video: camera JPEG frames with a resolution/fps budget that shrinks as the
 *   P2P mesh grows.
 * - Screen: JPEG frames from getDisplayMedia or the Tauri desktop shell, with
 *   the same adaptive budget.
 * - FrameSink: latest-frame-only canvas decoder used for every remote stream,
 *   so React never re-renders on media frames and object URLs are not created
 *   per frame.
 */

export const KIND_AUDIO = 4;
export const KIND_SCREEN_START = 5;
export const KIND_SCREEN_FRAME = 6;
export const KIND_SCREEN_STOP = 7;
export const KIND_VIDEO_START = 16;
export const KIND_VIDEO_FRAME = 17;
export const KIND_VIDEO_STOP = 18;

const DESKTOP_UA = "fuckipv6-desktop-shell";

/** True inside the Tauri desktop shell, which captures the screen natively. */
export function isDesktopShell(): boolean {
  return typeof navigator !== "undefined" && navigator.userAgent.includes(DESKTOP_UA);
}

const SAMPLE_RATE = 16000;
const CHUNK = 320;
const MAX_SCREEN_BYTES = 180 * 1024;
const MAX_VIDEO_BYTES = 56 * 1024;
const SCREEN_FPS = 8;
const SCREEN_MAX_WIDTH = 1600;
const SCREEN_MAX_HEIGHT = 900;
const PLAYBACK_LEAD = 0.06;
const PLAYBACK_MAX_LAG = 0.45;

export type MediaSend = (kind: number, payload: Uint8Array) => void;

/**
 * AudioWorklet module: capture buffers 2048 input samples and posts them to
 * the main thread; playback keeps one jitter-buffered queue per peer and mixes
 * them into a single output, resampling 16 kHz -> context rate.
 */
const WORKLET_SOURCE = `
class FvCapture extends AudioWorkletProcessor {
  constructor() {
    super();
    this.buffer = new Float32Array(2048);
    this.length = 0;
  }
  process(inputs) {
    const input = inputs[0];
    if (!input || input.length === 0) return true;
    const channel = input[0];
    if (!channel) return true;
    for (let i = 0; i < channel.length; i++) {
      this.buffer[this.length++] = channel[i];
      if (this.length === this.buffer.length) {
        this.port.postMessage(this.buffer.slice(0));
        this.length = 0;
      }
    }
    return true;
  }
}
registerProcessor("fv-capture", FvCapture);

class FvPlayback extends AudioWorkletProcessor {
  constructor() {
    super();
    this.queues = new Map();
    this.step = 16000 / sampleRate;
    this.jitter = 640;
    this.port.onmessage = (event) => {
      const data = event.data;
      if (!data || !data.peer || !data.samples) return;
      let q = this.queues.get(data.peer);
      if (!q) {
        q = { data: new Float32Array(0), read: 0, waiting: true };
        this.queues.set(data.peer, q);
      }
      const remaining = q.data.length - q.read;
      const merged = new Float32Array(remaining + data.samples.length);
      if (remaining > 0) merged.set(q.data.subarray(q.read), 0);
      merged.set(data.samples, remaining);
      q.data = merged;
      q.read = 0;
      const cap = 16000 * 1.2;
      if (q.data.length > cap) q.data = q.data.slice(q.data.length - cap);
    };
  }
  process(inputs, outputs) {
    const output = outputs[0] && outputs[0][0];
    if (!output) return true;
    for (const q of this.queues.values()) {
      if (q.waiting) {
        if (q.data.length - q.read >= this.jitter) q.waiting = false;
        else continue;
      }
      let read = q.read;
      for (let i = 0; i < output.length; i++) {
        const index = Math.floor(read);
        if (index + 1 >= q.data.length) {
          q.waiting = true;
          read = q.data.length;
          break;
        }
        const frac = read - index;
        const a = q.data[index];
        const b = q.data[index + 1];
        output[i] += a + (b - a) * frac;
        read += this.step;
      }
      q.read = read;
    }
    for (let i = 0; i < output.length; i++) {
      const v = output[i];
      output[i] = v > 1 ? 1 : v < -1 ? -1 : v;
    }
    return true;
  }
}
registerProcessor("fv-playback", FvPlayback);
`;

/** Microphone capture + remote playback, 16 kHz mono PCM16. */
export class VoiceEngine {
  private ctx: AudioContext | null = null;
  private stream: MediaStream | null = null;
  private source: MediaStreamAudioSourceNode | null = null;
  private processor: ScriptProcessorNode | null = null;
  private sink: GainNode | null = null;
  private captureNode: AudioWorkletNode | null = null;
  private playbackNode: AudioWorkletNode | null = null;
  private inputRate = SAMPLE_RATE;
  private pending: Int16Array = new Int16Array(CHUNK);
  private pendingLength = 0;
  private resamplePos = 0;
  private resamplePrev = 0;
  private playbackAt = new Map<string, number>();
  private muted = false;

  constructor(private readonly send: MediaSend) {}

  get active(): boolean {
    return this.ctx !== null;
  }

  get isMuted(): boolean {
    return this.muted;
  }

  async start(): Promise<void> {
    if (this.ctx) return;
    // Create and resume the context synchronously inside the user gesture, so
    // the browser keeps it running; the rate is the device's native rate and
    // is resampled to 16 kHz before sending.
    const ctx = new AudioContext();
    void ctx.resume().catch(() => {});
    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
        video: false,
      });
    } catch (error) {
      void ctx.close();
      throw error;
    }
    this.inputRate = ctx.sampleRate;
    this.resamplePos = 0;
    this.resamplePrev = 0;
    this.pendingLength = 0;
    const source = ctx.createMediaStreamSource(stream);
    const sink = ctx.createGain();
    sink.gain.value = 0;
    this.ctx = ctx;
    this.stream = stream;
    this.source = source;
    this.sink = sink;
    this.playbackAt.clear();
    if (!(await this.setupWorklet(ctx, source, sink))) this.setupScriptProcessor(ctx, source, sink);
  }

  /** AudioWorklet path: capture and mixing both run off the main thread. */
  private async setupWorklet(
    ctx: AudioContext,
    source: MediaStreamAudioSourceNode,
    sink: GainNode,
  ): Promise<boolean> {
    try {
      if (!ctx.audioWorklet) return false;
      const url = URL.createObjectURL(new Blob([WORKLET_SOURCE], { type: "application/javascript" }));
      try {
        await ctx.audioWorklet.addModule(url);
      } finally {
        URL.revokeObjectURL(url);
      }
      const capture = new AudioWorkletNode(ctx, "fv-capture", {
        numberOfInputs: 1,
        numberOfOutputs: 1,
        outputChannelCount: [1],
      });
      const playback = new AudioWorkletNode(ctx, "fv-playback", {
        numberOfInputs: 0,
        numberOfOutputs: 1,
        outputChannelCount: [1],
      });
      capture.port.onmessage = (event: MessageEvent<Float32Array>) => {
        if (this.muted) return;
        const chunk = event.data;
        if (chunk instanceof Float32Array) this.resample(chunk);
      };
      source.connect(capture);
      capture.connect(sink);
      sink.connect(ctx.destination);
      playback.connect(ctx.destination);
      this.captureNode = capture;
      this.playbackNode = playback;
      return true;
    } catch {
      return false;
    }
  }

  private setupScriptProcessor(
    ctx: AudioContext,
    source: MediaStreamAudioSourceNode,
    sink: GainNode,
  ): void {
    const processor = ctx.createScriptProcessor(1024, 1, 1);
    processor.onaudioprocess = (event) => {
      if (this.muted) return;
      this.resample(event.inputBuffer.getChannelData(0));
    };
    source.connect(processor);
    processor.connect(sink);
    sink.connect(ctx.destination);
    this.processor = processor;
  }

  private resample(input: Float32Array): void {
    if (input.length < 2) return;
    const ratio = this.inputRate / SAMPLE_RATE;
    let pos = this.resamplePos;
    const limit = input.length - 1;
    while (pos < limit) {
      const index = Math.floor(pos);
      const frac = pos - index;
      const a = index < 0 ? this.resamplePrev : input[index];
      const b = input[index + 1];
      const sample = a + (b - a) * frac;
      const clamped = Math.max(-1, Math.min(1, sample));
      this.pending[this.pendingLength] = clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff;
      this.pendingLength += 1;
      if (this.pendingLength === CHUNK) {
        this.send(KIND_AUDIO, new Uint8Array(this.pending.buffer.slice(0)));
        this.pendingLength = 0;
      }
      pos += ratio;
    }
    this.resamplePos = pos - input.length;
    this.resamplePrev = input[input.length - 1];
  }

  setMuted(muted: boolean): void {
    this.muted = muted;
    if (muted) this.pendingLength = 0;
  }

  /** Play a PCM16 mono 16 kHz frame from a peer. */
  play(bytes: Uint8Array, from = ""): void {
    const ctx = this.ctx;
    if (!ctx || ctx.state === "closed") return;
    if (ctx.state === "suspended") void ctx.resume().catch(() => {});
    if (bytes.byteLength < 2 || bytes.byteLength % 2 !== 0) return;
    const samples = bytes.byteLength / 2;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const float = new Float32Array(samples);
    for (let i = 0; i < samples; i++) {
      float[i] = view.getInt16(i * 2, true) / 0x8000;
    }
    if (this.playbackNode) {
      this.playbackNode.port.postMessage({ peer: from, samples: float });
      return;
    }
    const buffer = ctx.createBuffer(1, samples, SAMPLE_RATE);
    buffer.getChannelData(0).set(float);
    const source = ctx.createBufferSource();
    source.buffer = buffer;
    source.connect(ctx.destination);
    const now = ctx.currentTime;
    const previous = this.playbackAt.get(from) ?? 0;
    // Far behind (network hiccup): drop this frame to keep latency low.
    if (previous > now + PLAYBACK_MAX_LAG) return;
    const at = Math.max(now + PLAYBACK_LEAD, previous);
    source.start(at);
    this.playbackAt.set(from, at + buffer.duration);
  }

  stop(): void {
    this.captureNode?.disconnect();
    this.playbackNode?.disconnect();
    this.processor?.disconnect();
    this.source?.disconnect();
    this.sink?.disconnect();
    this.stream?.getTracks().forEach((track) => track.stop());
    const ctx = this.ctx;
    this.ctx = null;
    this.stream = null;
    this.source = null;
    this.processor = null;
    this.sink = null;
    this.captureNode = null;
    this.playbackNode = null;
    this.pendingLength = 0;
    this.resamplePos = 0;
    this.resamplePrev = 0;
    this.playbackAt.clear();
    this.muted = false;
    if (ctx && ctx.state !== "closed") void ctx.close();
  }
}

/** Camera capture: emit adaptive JPEG frames while the camera is on. */
export class CameraEngine {
  private stream: MediaStream | null = null;
  private video: HTMLVideoElement | null = null;
  private canvas: HTMLCanvasElement | null = null;
  private timer: number | undefined;
  private generation = 0;
  private width = 480;
  private fps = 15;
  private quality = 0.62;

  constructor(
    private readonly send: MediaSend,
    private readonly onEnded: () => void,
    private readonly onPreview?: (bytes: Uint8Array) => void,
  ) {}

  get media(): MediaStream | null {
    return this.stream;
  }

  get active(): boolean {
    return this.stream !== null;
  }

  /** Shrink the encode budget as the P2P mesh grows so everyone stays smooth. */
  setParticipants(count: number): void {
    const n = Math.max(1, count);
    if (n <= 2) {
      this.width = 480;
      this.fps = 15;
      this.quality = 0.62;
    } else if (n <= 4) {
      this.width = 360;
      this.fps = 12;
      this.quality = 0.56;
    } else if (n <= 8) {
      this.width = 256;
      this.fps = 8;
      this.quality = 0.5;
    } else {
      this.width = 192;
      this.fps = 5;
      this.quality = 0.42;
    }
  }

  async start(): Promise<void> {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: {
        width: { ideal: 640 },
        height: { ideal: 360 },
        frameRate: { ideal: 15, max: 20 },
      },
      audio: false,
    });
    const track = stream.getVideoTracks()[0];
    if (!track) {
      stream.getTracks().forEach((t) => t.stop());
      throw new Error("no video track");
    }
    const generation = ++this.generation;
    this.stream = stream;
    const video = document.createElement("video");
    video.autoplay = true;
    video.muted = true;
    video.playsInline = true;
    video.srcObject = stream;
    this.video = video;
    this.canvas = document.createElement("canvas");
    track.onended = () => {
      if (this.generation !== generation) return;
      this.stop();
      this.onEnded();
    };
    this.send(KIND_VIDEO_START, new Uint8Array(0));
    try {
      await video.play();
    } catch {
      // Autoplay refusal is harmless: the frame loop simply skips until the video runs.
    }
    void this.tick(generation);
  }

  private async tick(generation: number): Promise<void> {
    if (this.generation !== generation || !this.stream) return;
    const video = this.video;
    const canvas = this.canvas;
    if (video && canvas && video.videoWidth > 0 && video.videoHeight > 0) {
      const ctx = canvas.getContext("2d", { alpha: false });
      if (ctx) {
        const bytes = await this.grab(video, canvas, ctx);
        if (bytes && this.generation === generation && this.stream) {
          this.send(KIND_VIDEO_FRAME, bytes);
          this.onPreview?.(bytes);
        }
      }
    }
    if (this.generation === generation) {
      this.timer = window.setTimeout(() => void this.tick(generation), Math.round(1000 / this.fps));
    }
  }

  private async grab(
    video: HTMLVideoElement,
    canvas: HTMLCanvasElement,
    ctx: CanvasRenderingContext2D,
  ): Promise<Uint8Array | null> {
    const ratio = video.videoWidth / video.videoHeight;
    const width = Math.max(64, Math.round(this.width));
    const height = Math.max(36, Math.round(width / ratio));
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }
    ctx.drawImage(video, 0, 0, width, height);
    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/jpeg", this.quality));
    if (!blob) return null;
    if (blob.size > MAX_VIDEO_BYTES) {
      this.quality = Math.max(0.3, this.quality - 0.08);
      this.width = Math.max(160, Math.round(this.width * 0.85));
      return null;
    }
    return new Uint8Array(await blob.arrayBuffer());
  }

  stop(): void {
    const hadStream = this.stream !== null;
    this.generation += 1;
    window.clearTimeout(this.timer);
    this.timer = undefined;
    this.stream?.getTracks().forEach((track) => track.stop());
    if (this.video) this.video.srcObject = null;
    this.stream = null;
    this.video = null;
    this.canvas = null;
    if (hadStream) this.send(KIND_VIDEO_STOP, new Uint8Array(0));
  }
}

/** Screen capture: grab a display stream and emit JPEG frames. */
export class ScreenShare {
  private stream: MediaStream | null = null;
  private timer: number | undefined;
  private video: HTMLVideoElement | null = null;
  private canvas: HTMLCanvasElement | null = null;
  private generation = 0;
  private desktop = false;
  private abort: AbortController | null = null;
  private scale = 0.5;
  private failures = 0;
  private fps = SCREEN_FPS;
  private quality = 60;

  constructor(
    private readonly send: MediaSend,
    private readonly onEnded: () => void,
    private readonly onPreview?: (bytes: Uint8Array) => void,
  ) {}

  get media(): MediaStream | null {
    return this.stream;
  }

  get active(): boolean {
    return this.stream !== null;
  }

  /** Lower screen fps/quality when the P2P mesh is large. */
  setParticipants(count: number): void {
    const n = Math.max(1, count);
    if (n <= 2) {
      this.fps = SCREEN_FPS;
      this.quality = 62;
    } else if (n <= 4) {
      this.fps = 6;
      this.quality = 55;
    } else {
      this.fps = 4;
      this.quality = 46;
    }
  }

  async start(): Promise<void> {
    if (isDesktopShell() && (await this.startDesktop())) return;
    const stream = await navigator.mediaDevices.getDisplayMedia({
      video: {
        frameRate: { ideal: SCREEN_FPS, max: SCREEN_FPS + 2 },
        width: { max: SCREEN_MAX_WIDTH },
        height: { max: SCREEN_MAX_HEIGHT },
      },
      audio: false,
    });
    const track = stream.getVideoTracks()[0];
    if (!track) {
      stream.getTracks().forEach((t) => t.stop());
      throw new Error("no video track");
    }
    const generation = ++this.generation;
    this.stream = stream;
    const video = document.createElement("video");
    video.autoplay = true;
    video.muted = true;
    video.playsInline = true;
    video.srcObject = stream;
    const canvas = document.createElement("canvas");
    this.video = video;
    this.canvas = canvas;
    track.onended = () => {
      if (this.generation !== generation) return;
      this.stop();
      this.onEnded();
    };
    this.send(KIND_SCREEN_START, new Uint8Array(0));
    try {
      await video.play();
    } catch {
      // Autoplay refusal is harmless: the frame loop simply skips until the video runs.
    }
    void this.tick(generation);
  }

  /** Ask the desktop shell for a captured JPEG frame; falls back to getDisplayMedia. */
  private async startDesktop(): Promise<boolean> {
    let bytes: Uint8Array;
    try {
      const response = await fetch(
        `/api/v1/desktop/screencast/frame?scale=${this.scale}&quality=${this.quality}`,
        { cache: "no-store" },
      );
      if (!response.ok) return false;
      bytes = new Uint8Array(await response.arrayBuffer());
    } catch {
      return false;
    }
    if (bytes.length < 2 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return false;
    this.desktop = true;
    const generation = ++this.generation;
    this.send(KIND_SCREEN_START, new Uint8Array(0));
    this.emit(bytes, generation);
    this.timer = window.setTimeout(() => void this.tickDesktop(generation), Math.round(1000 / this.fps));
    return true;
  }

  private emit(bytes: Uint8Array, generation: number): void {
    if (this.generation !== generation || !this.desktop) return;
    if (bytes.length > MAX_SCREEN_BYTES) {
      this.scale = Math.max(0.2, this.scale * 0.75);
      return;
    }
    this.send(KIND_SCREEN_FRAME, bytes);
    this.onPreview?.(bytes);
  }

  private async tickDesktop(generation: number): Promise<void> {
    if (this.generation !== generation || !this.desktop) return;
    const abort = new AbortController();
    this.abort = abort;
    const timeout = window.setTimeout(() => abort.abort(), 3000);
    try {
      const response = await fetch(
        `/api/v1/desktop/screencast/frame?scale=${this.scale.toFixed(2)}&quality=${this.quality}`,
        { cache: "no-store", signal: abort.signal },
      );
      window.clearTimeout(timeout);
      if (response.ok) {
        const bytes = new Uint8Array(await response.arrayBuffer());
        this.failures = 0;
        if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) this.emit(bytes, generation);
      } else {
        this.failures += 1;
      }
    } catch {
      window.clearTimeout(timeout);
      this.failures += 1;
    }
    if (this.abort === abort) this.abort = null;
    if (this.generation !== generation) return;
    if (this.failures >= 8) {
      this.stop();
      this.onEnded();
      return;
    }
    this.timer = window.setTimeout(() => void this.tickDesktop(generation), Math.round(1000 / this.fps));
  }

  private async tick(generation: number): Promise<void> {
    if (this.generation !== generation || !this.stream) return;
    const video = this.video;
    const canvas = this.canvas;
    if (video && canvas && video.videoWidth > 0 && video.videoHeight > 0) {
      const ctx = canvas.getContext("2d", { alpha: false });
      if (ctx) {
        const blob = await this.grab(video, canvas, ctx);
        if (blob && this.generation === generation && this.stream) {
          const bytes = new Uint8Array(await blob.arrayBuffer());
          if (this.generation === generation && this.stream) {
            this.send(KIND_SCREEN_FRAME, bytes);
            this.onPreview?.(bytes);
          }
        }
      }
    }
    if (this.generation === generation) {
      this.timer = window.setTimeout(() => void this.tick(generation), Math.round(1000 / this.fps));
    }
  }

  /** Draw the current video frame and encode it, lowering quality to stay inside the frame budget. */
  private async grab(
    video: HTMLVideoElement,
    canvas: HTMLCanvasElement,
    ctx: CanvasRenderingContext2D,
  ): Promise<Blob | null> {
    const encode = (quality: number) =>
      new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
    let scale = Math.min(1, SCREEN_MAX_WIDTH / video.videoWidth, SCREEN_MAX_HEIGHT / video.videoHeight);
    let blob: Blob | null = null;
    for (let attempt = 0; attempt < 5; attempt++) {
      const width = Math.max(2, Math.round(video.videoWidth * scale));
      const height = Math.max(2, Math.round(video.videoHeight * scale));
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      ctx.drawImage(video, 0, 0, width, height);
      const quality = Math.max(0.32, 0.74 - attempt * 0.14);
      blob = await encode(quality);
      if (blob && blob.size > 0 && blob.size <= MAX_SCREEN_BYTES) return blob;
      scale *= 0.75;
    }
    return blob && blob.size <= MAX_SCREEN_BYTES ? blob : null;
  }

  stop(): void {
    this.generation += 1;
    this.abort?.abort();
    this.abort = null;
    this.desktop = false;
    this.failures = 0;
    window.clearTimeout(this.timer);
    this.timer = undefined;
    this.stream?.getTracks().forEach((track) => track.stop());
    if (this.video) this.video.srcObject = null;
    this.stream = null;
    this.video = null;
    this.canvas = null;
  }
}

/**
 * Latest-frame-only JPEG decoder writing into a canvas. While a bitmap is
 * being decoded only the newest pending frame is kept, so a slow decoder drops
 * stale frames instead of building a backlog.
 */
export class FrameSink {
  private canvas: HTMLCanvasElement | null = null;
  private ctx: CanvasRenderingContext2D | null = null;
  private busy = false;
  private pending: Uint8Array | null = null;
  private last: Uint8Array | null = null;
  private closed = false;

  constructor(private readonly mode: "contain" | "cover" = "contain") {}

  attach(canvas: HTMLCanvasElement | null): void {
    if (this.closed) return;
    this.canvas = canvas;
    this.ctx = canvas ? canvas.getContext("2d", { alpha: false }) : null;
    if (canvas && this.last && !this.busy) {
      this.pending = this.last;
      void this.pump();
    }
  }

  push(bytes: Uint8Array): void {
    if (this.closed) return;
    this.last = bytes;
    this.pending = bytes;
    if (!this.busy) void this.pump();
  }

  private async pump(): Promise<void> {
    this.busy = true;
    while (this.pending && !this.closed) {
      const bytes = this.pending;
      this.pending = null;
      let bitmap: ImageBitmap | null = null;
      try {
        bitmap = await createImageBitmap(new Blob([new Uint8Array(bytes)], { type: "image/jpeg" }));
      } catch {
        continue;
      }
      if (this.closed) {
        bitmap.close();
        break;
      }
      const canvas = this.canvas;
      const ctx = this.ctx;
      if (canvas && ctx) {
        if (canvas.width !== bitmap.width || canvas.height !== bitmap.height) {
          canvas.width = bitmap.width;
          canvas.height = bitmap.height;
        }
        ctx.drawImage(bitmap, 0, 0);
      }
      bitmap.close();
    }
    this.busy = false;
  }

  close(): void {
    this.closed = true;
    this.pending = null;
    this.last = null;
    this.canvas = null;
    this.ctx = null;
  }
}
