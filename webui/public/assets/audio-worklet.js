/* global AudioWorkletProcessor, registerProcessor, sampleRate */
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
