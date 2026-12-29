// HTTP plumbing shared by the Worker and the Durable Object: statuses,
// bodies and the parsing rules of the Rust server (axum and serde), so
// that both answer a request alike, malformed ones included.

/** A request ends with this status (and an empty body, as the Rust server's). */
export class HttpError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
  }
}

export const fail = (status: number): never => {
  throw new HttpError(status);
};

/** Everything under /v1 is answered with `cache-control: no-store`. */
export function finish(res: Response): Response {
  if (res.status === 101) return res;
  const out = new Response(res.body, res);
  out.headers.set("cache-control", "no-store");
  return out;
}

export const empty = (status: number, headers?: HeadersInit): Response =>
  new Response(null, { status, headers });

/** JSON with its keys sorted, as serde_json writes a `json!` value. */
export function json(value: unknown, status = 200, headers?: Record<string, string>): Response {
  return new Response(stringify(value), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

export function stringify(value: unknown): string {
  return JSON.stringify(value, (_key, v) => {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const sorted: Record<string, unknown> = {};
      for (const k of Object.keys(v).sort()) sorted[k] = v[k];
      return sorted;
    }
    return v;
  });
}

export const octets = (data: ArrayBuffer | Uint8Array): Response =>
  new Response(data, { headers: { "content-type": "application/octet-stream" } });

/** A response to HEAD: GET's status and headers, its length, no body. */
export async function headOf(res: Response): Promise<Response> {
  if (res.status === 101) return res;
  const headers = new Headers(res.headers);
  if (res.body) {
    const length = headers.get("content-length") ?? String((await res.arrayBuffer()).byteLength);
    headers.set("content-length", length);
  }
  return new Response(null, { status: res.status, headers });
}

/** Whether the request line carried a query at all (`?` alone counts). */
export const hasQuery = (req: Request): boolean => req.url.includes("?");

/**
 * The rest of a body too large, read and dropped up to 1 MiB: answered
 * before the client has sent it all, the connection would be cut under
 * the client and it might not see the 413.
 */
async function drain(reader: ReadableStreamDefaultReader<Uint8Array>, size: number) {
  while (size <= 1 << 20) {
    const { done, value } = await reader.read();
    if (done) return;
    size += value.byteLength;
  }
  await reader.cancel().catch(() => {});
}

/** The body, at most `limit` bytes; more is 413 (axum's body limit). */
export async function readBody(req: Request, limit: number): Promise<Uint8Array> {
  if (!req.body) return new Uint8Array();
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await drain(reader, size);
      fail(413);
    }
    chunks.push(value);
  }
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export const text = (bytes: Uint8Array): string | null => {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
};

/** JSON read the way `serde_json::from_slice` reads it: any failure is null. */
export function parseJson(bytes: Uint8Array): unknown {
  const s = text(bytes);
  if (s === null) return undefined;
  try {
    return JSON.parse(s);
  } catch {
    return undefined;
  }
}

export type Field = "string" | "uuid" | "i32" | "uuid?";

/**
 * A struct as serde derives it with `deny_unknown_fields`: the fields
 * named in `shape`, each required unless it ends in `?` (then null or
 * missing is null). Returns null on any mismatch.
 */
export function struct(value: unknown, shape: Record<string, Field>): Record<string, any> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const input = value as Record<string, unknown>;
  for (const key of Object.keys(input)) if (!(key in shape)) return null;
  const out: Record<string, any> = {};
  for (const [key, kind] of Object.entries(shape)) {
    const v = input[key];
    if (kind === "uuid?") {
      if (v === undefined || v === null) out[key] = null;
      else if (typeof v === "string" && uuid(v)) out[key] = uuid(v);
      else return null;
    } else if (v === undefined) {
      return null;
    } else if (kind === "string") {
      if (typeof v !== "string") return null;
      out[key] = v;
    } else if (kind === "uuid") {
      if (typeof v !== "string" || !uuid(v)) return null;
      out[key] = uuid(v);
    } else {
      if (typeof v !== "number" || !Number.isInteger(v) || v < -(2 ** 31) || v >= 2 ** 31) return null;
      out[key] = v;
    }
  }
  return out;
}

/**
 * axum's `Json<T>` extractor: 415 without a JSON content type, 413 past
 * the limit, 400 for bytes that are not JSON, 422 for JSON of the wrong
 * shape.
 */
export async function jsonBody(req: Request, shape: Record<string, Field>): Promise<Record<string, any>> {
  return struct(await jsonValue(req, BODY_LIMIT), shape) ?? fail(422);
}

/** A JSON body as axum's `Json<T>` reads it, before its shape: 415, 413, 400. */
async function jsonValue(req: Request, limit: number): Promise<unknown> {
  const type = (req.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  const [main, sub = ""] = type.split("/");
  if (main !== "application" || !(sub === "json" || sub.endsWith("+json"))) fail(415);
  const bytes = await readBody(req, limit);
  const value = parseJson(bytes);
  if (value === undefined) fail(400);
  return value;
}

/**
 * A batch's body, `{ <name>: [item, …] }` (serde's `deny_unknown_fields`),
 * each item as `item` reads it: 415, 413 past {@link BATCH_BODY}, 400 for
 * bytes that are not JSON, 422 for JSON of another shape.
 */
export async function batchBody<T>(req: Request, name: string, item: (v: unknown) => T | null): Promise<T[]> {
  const value = await jsonValue(req, BATCH_BODY);
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(422);
  const fields = Object.keys(value as object);
  if (fields.length !== 1 || fields[0] !== name) fail(422);
  const list = (value as Record<string, unknown>)[name];
  if (!Array.isArray(list)) fail(422);
  return (list as unknown[]).map((v) => item(v) ?? fail(422));
}

/** Every body but an object's or a batch's. */
export const BODY_LIMIT = 32768;
/** Objects in one prepare, complete or download. */
export const BATCH = 512;
/** The JSON of a full batch fits. */
export const BATCH_BODY = 128 << 10;
/** An object's largest size. */
export const OBJECT_LIMIT = 8 << 20;

/** 1 to {@link BATCH} distinct valid object keys, else 400. */
export function checkBatch(keys: string[]) {
  if (keys.length < 1 || keys.length > BATCH) fail(400);
  const seen = new Set<string>();
  for (const key of keys) {
    if (!validObjectKey(key) || seen.has(key)) fail(400);
    seen.add(key);
  }
}

/** An object's size as a decimal string: 400 when not one (or 0), 413 past 8 MiB. */
export function objectSize(text: string): number {
  if (text === "" || text.length > 20 || !/^[0-9]+$/.test(text)) fail(400);
  const n = BigInt(text);
  if (n === 0n || n > 18446744073709551615n) fail(400);
  if (n > BigInt(OBJECT_LIMIT)) fail(413);
  return Number(n);
}

/** What a `/v1/blobs/{token}` URL lets its holder do, until when. */
export interface BlobToken {
  /** The upload (its R2 key). */
  id: string;
  /** PUT, else GET and HEAD. */
  write: boolean;
  size: number;
  /** Unix milliseconds. */
  until: number;
}

const TOKEN_VERSION = 1;
/** Version, upload, method, size, deadline: then the HMAC. */
const SIGNED = 1 + 16 + 1 + 8 + 8;

export const signingKey = (raw: ArrayBuffer): Promise<CryptoKey> =>
  crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

/** The token for `t`, as the Rust server writes it (unpadded base64url). */
export async function signToken(key: CryptoKey, t: BlobToken): Promise<string> {
  const data = new Uint8Array(SIGNED + 32);
  const view = new DataView(data.buffer);
  data[0] = TOKEN_VERSION;
  const id = t.id.replaceAll("-", "");
  for (let i = 0; i < 16; i++) data[1 + i] = parseInt(id.slice(2 * i, 2 * i + 2), 16);
  data[17] = t.write ? 1 : 0;
  view.setBigUint64(18, BigInt(t.size));
  view.setBigInt64(26, BigInt(t.until));
  data.set(new Uint8Array(await crypto.subtle.sign("HMAC", key, data.subarray(0, SIGNED))), SIGNED);
  return toBase64url(data);
}

/** The token `text` if `key` signed it; whether it is still valid is the caller's to check. */
export async function readToken(key: CryptoKey, text: string): Promise<BlobToken | null> {
  const data = base64url(text);
  if (!data || data.length !== SIGNED + 32 || data[0] !== TOKEN_VERSION || data[17] > 1) return null;
  if (!(await crypto.subtle.verify("HMAC", key, data.subarray(SIGNED), data.subarray(0, SIGNED)))) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const h = hex(data.subarray(1, 17));
  return {
    id: `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`,
    write: data[17] === 1,
    size: Number(view.getBigUint64(18)),
    until: Number(view.getBigInt64(26)),
  };
}

const UUID = /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/;

/** A UUID in any form `Uuid::parse_str` takes, as it prints it; else null. */
export function uuid(s: string): string | null {
  let v = s.toLowerCase();
  if (v.startsWith("urn:uuid:")) v = v.slice(9);
  else if (v.startsWith("{") && v.endsWith("}")) v = v.slice(1, -1);
  if (v.length !== 32 && v.length !== 36) return null;
  if (v.length === 36 && [8, 13, 18, 23].some((i) => v[i] !== "-")) return null;
  if (!UUID.test(v)) return null;
  const h = v.replaceAll("-", "");
  if (h.length !== 32) return null;
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export const NIL = "00000000-0000-0000-0000-000000000000";

/** A path segment, percent-decoded (axum's `Path`); 400 if it cannot be. */
export function segment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return fail(400);
  }
}

export const isHex = (s: string, n: number): boolean => s.length === n && /^[0-9a-f]*$/.test(s);

export function hex(bytes: Uint8Array | ArrayBuffer): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (const x of b) out += x.toString(16).padStart(2, "0");
  return out;
}

export async function sha256(value: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

export const randomHex = (n: number): string => hex(crypto.getRandomValues(new Uint8Array(n)));

const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function bitsClean(s: string): boolean {
  const body = s.replace(/=+$/, "");
  const last = body.length % 4;
  if (last === 0) return true;
  if (last === 1) return false;
  const v = ALPHABET.indexOf(body[body.length - 1]);
  return last === 2 ? (v & 0x0f) === 0 : (v & 0x03) === 0;
}

function binary(s: string): Uint8Array {
  const raw = atob(s);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

/** Standard base64 with canonical padding (the `base64` crate's STANDARD). */
export function base64(s: string): Uint8Array | null {
  if (!B64.test(s) || !bitsClean(s)) return null;
  return binary(s);
}

/** URL-safe base64 without padding (the crate's URL_SAFE_NO_PAD). */
export function base64url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  const std = s.replaceAll("-", "+").replaceAll("_", "/");
  if (!bitsClean(std)) return null;
  return binary(std + "=".repeat((4 - (std.length % 4)) % 4));
}

export function toBase64(bytes: Uint8Array | ArrayBuffer): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export const toBase64url = (bytes: Uint8Array): string =>
  toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

/**
 * The token of the one `Authorization: Bearer …` header: 1 to 64 ASCII
 * letters and digits, else 401. Two headers arrive joined by a comma,
 * which no token holds.
 */
export function bearerToken(req: Request): string {
  const value = req.headers.get("authorization");
  if (value === null || !value.startsWith("Bearer ")) fail(401);
  const token = value!.slice(7);
  if (token.length === 0 || token.length > 64 || !/^[A-Za-z0-9]+$/.test(token)) fail(401);
  return token;
}

/**
 * The read key the request carries; null when it carries something
 * else, 401 when what it carries only looks like one. `bearerToken`
 * never takes one: its tokens hold no `_`.
 */
export function readKey(req: Request): string | null {
  const value = req.headers.get("authorization");
  if (value === null || !value.startsWith("Bearer atr_")) return null;
  const key = value.slice(7);
  return /^atr_[0-9a-f]{64}$/.test(key) ? key : fail(401);
}

const SPACE = /^\p{White_Space}$/u;

/**
 * A read key's name: 1 to 64 characters, the space around them aside
 * (Unicode's, as Rust's `trim`); else 400. No NUL (PostgreSQL's text
 * holds none) and no half of a surrogate pair (serde reads none).
 */
export function keyName(raw: string): string {
  const chars = [...raw];
  while (chars.length > 0 && SPACE.test(chars[chars.length - 1])) chars.pop();
  const from = chars.findIndex((c) => !SPACE.test(c));
  if (from < 0 || chars.length - from > 64 || /[\0\p{Cs}]/u.test(raw)) fail(400);
  return chars.slice(from).join("");
}

/** `objects/<2 hex>/<62 hex>`, `packs/<32 hex>` or `packs/<32 hex>.idx`. */
export function validObjectKey(key: string): boolean {
  if (key.startsWith("objects/")) {
    const rest = key.slice(8);
    const at = rest.indexOf("/");
    return at >= 0 && isHex(rest.slice(0, at), 2) && isHex(rest.slice(at + 1), 62);
  }
  if (key.startsWith("packs/")) {
    const pack = key.slice(6);
    return isHex(pack.endsWith(".idx") ? pack.slice(0, -4) : pack, 32);
  }
  return false;
}

export const equalBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.byteLength === b.byteLength && a.every((x, i) => x === b[i]);
