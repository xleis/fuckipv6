// All media travels on the same ordered mesh conversation as chat. Frames
// carry mono 16 kHz signed PCM or a bounded JPEG screen preview.
export class MessageMedia {
    private context?: AudioContext;
    private streams = new Set<MediaStream>();
    private mic?: ScriptProcessorNode;
    private screen?: MediaStream;
    private timer?: number;
    private playback = 0;
    private stopped = false;
    private muted = false;
    constructor(private readonly send: (kind: number, bytes: Uint8Array) => void) { }
    /** Local transmit mute: the microphone stops sending, playback keeps running. */
    setMuted(next: boolean) { this.muted = next; }
    get isMuted() { return this.muted; }
    async microphone() {
        const context = new AudioContext({ sampleRate: 16000 });
        this.context = context;
        await context.resume();
        const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true }, video: false });
        if (this.stopped) {
            stream.getTracks().forEach(t => t.stop());
            return;
        }
        this.streams.add(stream);
        const source = context.createMediaStreamSource(stream);
        const processor = context.createScriptProcessor(1024, 1, 1);
        this.mic = processor;
        processor.onaudioprocess = e => {
            if (this.muted)
                return;
            const input = e.inputBuffer.getChannelData(0);
            const samples = Int16Array.from(input, x => Math.round(Math.max(-1, Math.min(1, x)) * 32767));
            this.send(6, new Uint8Array(samples.buffer));
        };
        source.connect(processor);
        processor.connect(context.destination);
    }
    play(bytes: Uint8Array) {
        const ctx = this.context;
        if (!ctx || ctx.state !== 'running' || bytes.length % 2 || this.playback > ctx.currentTime + .35)
            return;
        const buffer = ctx.createBuffer(1, bytes.length / 2, 16000);
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        const samples = buffer.getChannelData(0);
        for (let i = 0; i < samples.length; i++)
            samples[i] = view.getInt16(i * 2, true) / 32768;
        const source = ctx.createBufferSource();
        source.buffer = buffer;
        source.connect(ctx.destination);
        const start = Math.max(this.playback, ctx.currentTime + .015);
        source.start(start);
        this.playback = start + buffer.duration;
    }
    async share(onEnd: () => void) {
        const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
        if (this.stopped) {
            stream.getTracks().forEach(t => t.stop());
            return;
        }
        this.screen = stream;
        this.streams.add(stream);
        const video = document.createElement('video');
        video.muted = true;
        video.srcObject = stream;
        video.playsInline = true;
        stream.getVideoTracks()[0].onended = () => { this.stopShare(); onEnd(); };
        await video.play();
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        if (!ctx)
            throw new Error('Canvas unavailable');
        const capture = async () => {
            if (this.screen !== stream)
                return;
            if (video.videoWidth && video.videoHeight) {
                const ratio = Math.min(1, 1280 / video.videoWidth, 720 / video.videoHeight);
                canvas.width = Math.max(1, Math.round(video.videoWidth * ratio));
                canvas.height = Math.max(1, Math.round(video.videoHeight * ratio));
                ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
                const blob = await new Promise<Blob | null>(resolve => canvas.toBlob(resolve, 'image/jpeg', .65));
                if (blob && blob.size < 256 * 1024 && this.screen === stream) {
                    const bytes = new Uint8Array(await blob.arrayBuffer());
                    if (this.screen === stream)
                        this.send(7, bytes);
                }
            }
            if (this.screen === stream)
                this.timer = window.setTimeout(() => void capture(), 200);
        };
        void capture();
    }
    stopShare() { window.clearTimeout(this.timer); this.screen?.getTracks().forEach(t => t.stop()); if (this.screen)
        this.streams.delete(this.screen); this.screen = undefined; }
    stop() { this.stopped = true; this.stopShare(); this.streams.forEach(s => s.getTracks().forEach(t => t.stop())); this.streams.clear(); if (this.mic) {
        this.mic.onaudioprocess = null;
        this.mic.disconnect();
    } if (this.context)
        void this.context.close(); }
}
