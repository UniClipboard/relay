// SPDX-License-Identifier: AGPL-3.0-only

export interface WsEventEnvelope<T = Record<string, unknown>> {
  id?: string;
  event: string;
  data: T;
}

export class WsTestClient {
  private readonly queue: string[] = [];
  private readonly waiters: Array<{
    resolve: (msg: string) => void;
    reject: (err: Error) => void;
  }> = [];
  private closed: { code: number; reason: string } | null = null;
  private readonly closeWaiters: Array<(ev: { code: number; reason: string }) => void> = [];

  constructor(public readonly ws: WebSocket) {
    ws.accept();
    ws.addEventListener("message", (event) => {
      const text = typeof event.data === "string"
        ? event.data
        : new TextDecoder().decode(event.data as ArrayBuffer);
      const waiter = this.waiters.shift();
      if (waiter) {
        waiter.resolve(text);
      } else {
        this.queue.push(text);
      }
    });
    ws.addEventListener("close", (event) => {
      this.closed = { code: event.code, reason: event.reason };
      while (this.waiters.length > 0) {
        this.waiters.shift()!.reject(new Error(`WebSocket closed (${event.code}: ${event.reason})`));
      }
      while (this.closeWaiters.length > 0) {
        this.closeWaiters.shift()!(this.closed);
      }
    });
  }

  send(data: string): void {
    this.ws.send(data);
  }

  nextRaw(timeoutMs = 5_000): Promise<string> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift()!);
    }
    if (this.closed) {
      return Promise.reject(new Error(`WebSocket already closed (${this.closed.code}: ${this.closed.reason})`));
    }
    return new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(entry);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for WebSocket message after ${timeoutMs}ms`));
      }, timeoutMs);
      const entry = {
        resolve: (msg: string) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      this.waiters.push(entry);
    });
  }

  async nextEvent<T = Record<string, unknown>>(timeoutMs = 5_000): Promise<WsEventEnvelope<T>> {
    const raw = await this.nextRaw(timeoutMs);
    return JSON.parse(raw) as WsEventEnvelope<T>;
  }

  async expectNoMessage(waitMs = 300): Promise<void> {
    if (this.queue.length > 0) {
      throw new Error(`Expected no WebSocket message, but already queued: ${this.queue[0]}`);
    }
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(entry);
        if (idx >= 0) this.waiters.splice(idx, 1);
        resolve();
      }, waitMs);
      const entry = {
        resolve: (msg: string) => {
          clearTimeout(timer);
          reject(new Error(`Expected no WebSocket message, but received: ${msg}`));
        },
        reject: () => {
          clearTimeout(timer);
          resolve();
        },
      };
      this.waiters.push(entry);
    });
  }

  waitClosed(timeoutMs = 5_000): Promise<{ code: number; reason: string }> {
    if (this.closed) return Promise.resolve(this.closed);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.closeWaiters.indexOf(onClose);
        if (idx >= 0) this.closeWaiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for WebSocket close after ${timeoutMs}ms`));
      }, timeoutMs);
      const onClose = (ev: { code: number; reason: string }) => {
        clearTimeout(timer);
        resolve(ev);
      };
      this.closeWaiters.push(onClose);
    });
  }

  async close(code = 1000, reason = "client_close"): Promise<void> {
    try {
      this.ws.close(code, reason);
    } catch {
      // Already closed.
    }
    // Give the Durable Object webSocketClose handler a tick to run.
    await new Promise((r) => setTimeout(r, 20));
  }
}

export function acceptTestWebSocket(response: Response): WsTestClient {
  if (response.status !== 101 || !response.webSocket) {
    throw new Error(`Expected 101 WebSocket upgrade, got status ${response.status}`);
  }
  return new WsTestClient(response.webSocket);
}
