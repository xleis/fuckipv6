/**
 * Browser media engines for the message page: voice (PCM16 @ 16 kHz mono) and
 * screen sharing (JPEG frames over the node link).
 *
 * Frames are handed to the supplied `send(kind, payload)` callback; the caller
 * wraps them into wire frames and decides whether a link is available.
 */

export const KIND_AUDIO = 4;
export const KIND_SCREEN_START = 5;
export const KIND_SCREEN_FRAME = 6;

const SAMPLE_RATE = 16000;
const CHUNK = 320;
const MAX_JPEG_BYTES = 180 * 1024;
const SCREEN_FPS = 8;
const SCREEN_MAX_WIDTH = 1600;
const SCREEN_MAX_HEIGHT = 900;
const PLAYBACK_LEAD = 0.06;
const PLAYBACK_MAX_LAG = 0.45;

export type MediaSend = (kind: number, payload: Uint8Array) => void;

/** Microphone capture + remote playback, 16 kHz mono PCM16. */
export class VoiceEngine {
  private ctx: AudioContext | null = null;
  private stream: MediaStream | null = null;
  private source: MediaStreamAudioSourceNode | null = null;
  private processor: ScriptProcessorNode | null = null;
  private sink: GainNode | null = null;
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
    const processor = ctx.createScriptProcessor(1024, 1, 1);
    const sink = ctx.createGain();
    sink.gain.value = 0;
    processor.onaudioprocess = (event) => {
      if (this.muted) return;
      this.resample(event.inputBuffer.getChannelData(0));
    };
    source.connect(processor);
    processor.connect(sink);
    sink.connect(ctx.destination);
    this.ctx = ctx;
    this.stream = stream;
    this.source = source;
    this.processor = processor;
    this.sink = sink;
    this.playbackAt.clear();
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
    const buffer = ctx.createBuffer(1, samples, SAMPLE_RATE);
    const channel = buffer.getChannelData(0);
    for (let i = 0; i < samples; i++) {
      channel[i] = view.getInt16(i * 2, true) / 0x8000;
    }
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
    this.pendingLength = 0;
    this.resamplePos = 0;
    this.resamplePrev = 0;
    this.playbackAt.clear();
    this.muted = false;
    if (ctx && ctx.state !== "closed") void ctx.close();
  }
}

/** Screen capture: grab a display stream and emit JPEG frames. */
export class ScreenShare {
  private stream: MediaStream | null = null;
  private timer: number | undefined;
  private video: HTMLVideoElement | null = null;
  private canvas: HTMLCanvasElement | null = null;
  private generation = 0;

  constructor(
    private readonly send: MediaSend,
    private readonly onEnded: () => void,
  ) {}

  get media(): MediaStream | null {
    return this.stream;
  }

  get active(): boolean {
    return this.stream !== null;
  }

  async start(): Promise<void> {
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
          if (this.generation === generation && this.stream) this.send(KIND_SCREEN_FRAME, bytes);
        }
      }
    }
    if (this.generation === generation) {
      this.timer = window.setTimeout(() => void this.tick(generation), Math.round(1000 / SCREEN_FPS));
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
      if (blob && blob.size > 0 && blob.size <= MAX_JPEG_BYTES) return blob;
      scale *= 0.75;
    }
    return blob && blob.size <= MAX_JPEG_BYTES ? blob : null;
  }

  stop(): void {
    this.generation += 1;
    window.clearTimeout(this.timer);
    this.timer = undefined;
    this.stream?.getTracks().forEach((track) => track.stop());
    if (this.video) this.video.srcObject = null;
    this.stream = null;
    this.video = null;
    this.canvas = null;
  }
}
