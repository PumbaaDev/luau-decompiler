// Main-thread worker controller: one request in flight, a timer per request,
// terminate() and respawn when it expires.

export interface Protocol<P> {
  encode(id: number, payload: P): unknown;
  decode(message: unknown): { id: number; value?: unknown; error?: string } | null;
}

export class Superseded extends Error {
  constructor() {
    super('superseded by a newer request');
  }
}

interface Pending<P> {
  id: number;
  key: string | undefined;
  payload: P;
  resolve(value: unknown): void;
  reject(error: Error): void;
}

export class WatchdogWorker<P> {
  private worker: Worker | null = null;
  private active: Pending<P> | null = null;
  private queue: Pending<P>[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private nextId = 1;
  private readonly spawn: () => Worker;
  private readonly protocol: Protocol<P>;
  private readonly timeoutMs: number;
  private readonly onSpawn: (worker: Worker) => void;

  constructor(spawn: () => Worker, protocol: Protocol<P>, timeoutMs: number, onSpawn: (worker: Worker) => void) {
    this.spawn = spawn;
    this.protocol = protocol;
    this.timeoutMs = timeoutMs;
    this.onSpawn = onSpawn;
  }

  /** A queued request with the same key is dropped in favour of this one. */
  request(payload: P, key?: string): Promise<unknown> {
    return new Promise((resolve, reject) => {
      if (key) {
        for (const old of this.queue.filter((p) => p.key === key)) old.reject(new Superseded());
        this.queue = this.queue.filter((p) => p.key !== key);
      }
      this.queue.push({ id: this.nextId++, key, payload, resolve, reject });
      this.pump();
    });
  }

  private ensure(): Worker {
    if (this.worker) return this.worker;
    const worker = this.spawn();
    worker.onmessage = (event: MessageEvent) => {
      if (this.worker !== worker) return;
      const reply = this.protocol.decode(event.data);
      if (!reply || !this.active || reply.id !== this.active.id) return;
      const done = this.settle();
      if (reply.error !== undefined) done.reject(new Error(reply.error));
      else done.resolve(reply.value);
    };
    // Script failed to load or threw, or a reply could not be deserialised:
    // drop the worker and respawn on the next request.
    const fail = (reason: string) => {
      if (this.worker !== worker) return;
      this.discard();
      if (this.active) this.settle().reject(new Error(`worker error: ${reason}`));
      this.pump();
    };
    worker.onerror = (event) => fail(event.message || 'failed to load');
    worker.onmessageerror = () => fail('unreadable reply');
    this.worker = worker;
    this.onSpawn(worker);
    return worker;
  }

  private discard(): void {
    const worker = this.worker;
    if (!worker) return;
    // Events already queued for a terminated worker must not reach us.
    worker.onmessage = null;
    worker.onerror = null;
    worker.onmessageerror = null;
    worker.terminate();
    this.worker = null;
  }

  private settle(): Pending<P> {
    clearTimeout(this.timer);
    const done = this.active!;
    this.active = null;
    queueMicrotask(() => this.pump());
    return done;
  }

  private expire(): void {
    this.discard();
    this.settle().reject(new Error(`watchdog: no reply in ${this.timeoutMs / 1000} s; worker was restarted`));
    this.ensure();
  }

  private pump(): void {
    if (this.active) return;
    const next = this.queue.shift();
    if (!next) return;
    this.active = next;
    try {
      const worker = this.ensure();
      this.timer = setTimeout(() => this.expire(), this.timeoutMs);
      worker.postMessage(this.protocol.encode(next.id, next.payload));
    } catch (error) {
      this.settle().reject(error instanceof Error ? error : new Error(String(error)));
    }
  }
}
