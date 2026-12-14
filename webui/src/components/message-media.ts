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
const CHUNK = 1024;
const MAX_JPEG_BYTES = 256 * 1024;
const SCREEN_FPS = 8;
const SCREEN_MAX_WIDTH = 1600;
const SCREEN_MAX_HEIGHT = 900;

export type MediaSend = (kind: number, payload: Uint8Array) => void;

/** Microphone capture + remote playback, 16 kHz mono PCM16. */
export class VoiceEngine {
  private ctx: AudioContext | null = null;
  private stream: MediaStream | null = null;
  private source: MediaStreamAudioSourceNode | null = null;
  private processor: ScriptProcessorNode | null = null;
  private sink: GainNode | null = null;
  private playbackAt = 0;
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
    const ctx = new AudioContext({ sampleRate: SAMPLE_RATE });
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
    await ctx.resume();
    const source = ctx.createMediaStreamSource(stream);
    const processor = ctx.createScriptProcessor(CHUNK, 1, 1);
    const sink = ctx.createGain();
    sink.gain.value = 0;
    processor.onaudioprocess = (event) => {
      if (this.muted) return;
      const input = event.inputBuffer.getChannelData(0);
      const pcm = new Int16Array(input.length);
      for (let i = 0; i < input.length; i++) {
        const sample = Math.max(-1, Math.min(1, input[i]));
        pcm[i] = sample < 0 ? sample * 0x8000 : sample * 0x7fff;
      }
      this.send(KIND_AUDIO, new Uint8Array(pcm.buffer));
    };
    source.connect(processor);
    processor.connect(sink);
    sink.connect(ctx.destination);
    this.ctx = ctx;
    this.stream = stream;
    this.source = source;
    this.processor = processor;
    this.sink = sink;
    this.playbackAt = 0;
  }

  setMuted(muted: boolean): void {
    this.muted = muted;
  }

  /** Play a PCM16 mono 16 kHz frame from a peer. */
  play(bytes: Uint8Array): void {
    const ctx = this.ctx;
    if (!ctx || ctx.state === "closed") return;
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
    const at = Math.max(now + 0.02, this.playbackAt);
    // Far behind: drop this frame to keep latency low.
    if (at - now > 0.4) return;
    source.start(at);
    this.playbackAt = at + buffer.duration;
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
    this.playbackAt = 0;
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
      video: { frameRate: { ideal: SCREEN_FPS, max: SCREEN_FPS + 2 } },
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
      const scale = Math.min(1, SCREEN_MAX_WIDTH / video.videoWidth, SCREEN_MAX_HEIGHT / video.videoHeight);
      const width = Math.max(2, Math.round(video.videoWidth * scale));
      const height = Math.max(2, Math.round(video.videoHeight * scale));
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      const ctx = canvas.getContext("2d", { alpha: false });
      if (ctx) {
        ctx.drawImage(video, 0, 0, width, height);
        const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.72));
        if (blob && blob.size > 0 && blob.size <= MAX_JPEG_BYTES && this.generation === generation && this.stream) {
          const bytes = new Uint8Array(await blob.arrayBuffer());
          if (this.generation === generation && this.stream) this.send(KIND_SCREEN_FRAME, bytes);
        }
      }
    }
    if (this.generation === generation) {
      this.timer = window.setTimeout(() => void this.tick(generation), Math.round(1000 / SCREEN_FPS));
    }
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
