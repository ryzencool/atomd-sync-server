// A plain HTTP and WebSocket client for the contract tests: whatever the
// server, only what goes over the wire.
import { spawnSync } from "node:child_process";
import { inject } from "vitest";
import WebSocket from "ws";

export const target = inject("target");

export interface Reply {
  status: number;
  headers: Headers;
  bytes: Uint8Array;
  text: string;
  json: any;
}

export interface Options {
  token?: string;
  /** A JSON value (sent as application/json) or raw bytes. */
  body?: unknown;
  headers?: Record<string, string>;
}

export async function call(method: string, path: string, opts: Options = {}): Promise<Reply> {
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.token !== undefined) headers.authorization = `Bearer ${opts.token}`;
  let body: BodyInit | undefined;
  if (opts.body instanceof Uint8Array || typeof opts.body === "string") {
    body = opts.body as BodyInit;
  } else if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers["content-type"] ??= "application/json";
  }
  const res = await fetch(target.base + path, { method, headers, body });
  const bytes = new Uint8Array(await res.arrayBuffer());
  const text = new TextDecoder().decode(bytes);
  let json: any;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  return { status: res.status, headers: res.headers, bytes, text, json };
}

export const get = (path: string, token?: string, headers?: Record<string, string>) =>
  call("GET", path, { token, headers });

/** A code that makes a new account (the Rust server's `invite`). */
export async function invite(): Promise<string> {
  const how = target.invite;
  if ("url" in how) {
    const res = await fetch(how.url, { method: "POST" });
    if (res.status !== 200) throw new Error(`invite: ${res.status}`);
    return res.text();
  }
  const out = spawnSync(how.bin, ["invite", "--days", "1"], {
    env: { PATH: process.env.PATH ?? "", ...how.env },
    encoding: "utf8",
  });
  if (out.status !== 0) throw new Error(`invite: ${out.stderr}`);
  return out.stdout.trim();
}

export interface Session {
  access: string;
  refresh: string;
  account: string;
  device: string;
}

/** Signs in with a code as shown; `device`: the installation to keep. */
export async function signIn(code: string, device?: string): Promise<Session> {
  const res = await call("POST", "/v1/session/exchange", {
    token: code.replaceAll("-", ""),
    body: device ? { device } : {},
  });
  if (res.status !== 200) throw new Error(`sign-in: ${res.status}`);
  const access = res.json.accessToken;
  const me = await get("/v1/session", access);
  return { access, refresh: res.json.refreshToken, account: me.json.accountId, device: me.json.deviceId };
}

export const b64 = (data: string | Uint8Array) =>
  Buffer.from(typeof data === "string" ? new TextEncoder().encode(data) : data).toString("base64");
export const b64url = (data: string) => Buffer.from(data).toString("base64url");

/** What arrives on an event socket. */
type Arrival = { kind: "message"; data: any } | { kind: "close"; code: number };

export class Events {
  private queue: Arrival[] = [];
  private waiting: ((a: Arrival) => void) | null = null;
  pings = 0;
  constructor(readonly ws: WebSocket) {
    ws.on("message", (data) => this.push({ kind: "message", data: JSON.parse(String(data)) }));
    ws.on("close", (code) => this.push({ kind: "close", code }));
    ws.on("ping", () => this.pings++);
  }
  /** Pings as the app does: whether the pong comes back within `ms`. */
  pong(ms = 3000): Promise<boolean> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(false), ms);
      this.ws.once("pong", () => {
        clearTimeout(timer);
        resolve(true);
      });
      this.ws.ping();
    });
  }
  private push(a: Arrival) {
    if (this.waiting) {
      const w = this.waiting;
      this.waiting = null;
      w(a);
    } else this.queue.push(a);
  }
  /** The next message or close, within `ms`. */
  next(ms = 3000): Promise<Arrival> {
    const a = this.queue.shift();
    if (a) return Promise.resolve(a);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting = null;
        reject(new Error("nothing arrived"));
      }, ms);
      this.waiting = (a) => {
        clearTimeout(timer);
        resolve(a);
      };
    });
  }
  async event(ms = 3000): Promise<any> {
    const a = await this.next(ms);
    if (a.kind !== "message") throw new Error(`closed (${a.code}) instead of an event`);
    return a.data;
  }
  async closed(ms = 3000): Promise<number> {
    const a = await this.next(ms);
    if (a.kind !== "close") throw new Error(`event ${JSON.stringify(a.data)} instead of a close`);
    return a.code;
  }
  /** Nothing arrives within `ms`. */
  async quiet(ms = 300): Promise<boolean> {
    try {
      await this.next(ms);
      return false;
    } catch {
      return true;
    }
  }
  close() {
    this.ws.terminate();
  }
}

/** Opens /v1/events: the socket, or the status the upgrade was refused with. */
export function subscribe(token: string, query = ""): Promise<Events | number> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${target.base.replace(/^http/, "ws")}/v1/events${query}`, {
      headers: { authorization: `Bearer ${token}` },
      // The server's close frame is what counts (the Rust client stops on
      // it); don't wait long for the connection under it to end too.
      closeTimeout: 500,
    } as WebSocket.ClientOptions);
    // Listening from the start: the Rust server pings at once.
    const events = new Events(ws);
    ws.once("open", () => resolve(events));
    ws.once("unexpected-response", (_req, res) => {
      resolve(res.statusCode ?? 0);
      ws.terminate();
    });
    ws.once("error", (e) => reject(e));
  });
}

export async function events(token: string): Promise<Events> {
  const s = await subscribe(token);
  if (typeof s === "number") throw new Error(`events: ${s}`);
  return s;
}
