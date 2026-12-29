// The whole server's state: one Durable Object with SQLite storage. It
// serves every /v1 route but `/v1/blobs` (the Worker streams objects'
// bytes between the devices and R2 there, with the key `blobKey` gives
// it) and holds the event WebSockets (hibernating).
//
// A port of sync-server/src/*.rs on SQLite. The object runs one event at
// a time and its SQL calls are synchronous, so the Rust server's row locks
// have no counterpart here: each handler awaits what it must (the body,
// SHA-256 digests) first, then reads and writes in one synchronous run;
// where the Rust code spans a transaction, `transactionSync` does.
import { DurableObject } from "cloudflare:workers";
import { version as VERSION } from "../package.json";
import {
  BODY_LIMIT,
  type BlobToken,
  HttpError,
  OBJECT_LIMIT,
  batchBody,
  checkBatch,
  objectSize,
  signToken,
  signingKey,
  NIL,
  base64,
  base64url,
  bearerToken,
  empty,
  equalBytes,
  fail,
  finish,
  hasQuery,
  headOf,
  isHex,
  json,
  jsonBody,
  keyName,
  octets,
  parseJson,
  randomHex,
  readBody,
  readKey,
  segment,
  sha256,
  stringify,
  struct,
  text,
  toBase64,
  toBase64url,
  uuid,
  validObjectKey,
} from "./http";
import { MIGRATIONS, TABLES } from "./schema";

export interface Env {
  SERVER: DurableObjectNamespace<SyncServer>;
  FILES: R2Bucket;
  /** Bytes each new account may store; empty: no limit. */
  ATOMD_QUOTA?: string;
  /** How long a device's URL to upload or download a file works, in seconds; empty: 900. */
  ATOMD_GRANT_SECONDS?: string;
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** A pairing lives ten minutes. */
const PAIRING = 10 * MINUTE;
/** Hellos at once per vault. */
const MAX_LIVE = 5;
/** Read keys at once per vault. */
const MAX_KEYS = 10;

type Row = Record<string, SqlStorageValue>;
type Params = string[];
type Handler = (req: Request, params: Params, url: URL) => Promise<Response>;

/** Who reads a vault: a device signed in, or a read key (its digest). */
type Reader = { device: string } | { key: string };

/** An event socket's identity, kept with it through hibernation. */
interface Socket {
  device: string;
  account: string;
  /** The access token's digest: the socket lives as long as that session. */
  access: string;
  /** When that access token runs out (ms). */
  until: number;
}

const blob = (v: SqlStorageValue): Uint8Array | null =>
  v === null ? null : new Uint8Array(v as ArrayBuffer);
const buf = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

// One-time sign-in codes: 80 random bits as 16 Crockford base32
// characters, shown in groups of four. Only their digest is kept.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function makeCode(): string {
  let bits = 0n;
  for (const b of crypto.getRandomValues(new Uint8Array(10))) bits = (bits << 8n) | BigInt(b);
  let code = "";
  for (let i = 15; i >= 0; i--) code += CROCKFORD[Number((bits >> BigInt(i * 5)) & 31n)];
  return code;
}

const dashed = (code: string): string => code.match(/.{4}/g)!.join("-");

/** A code as typed: case, dashes and spaces aside, I/L read as 1 and O as 0. */
function normalizeCode(typed: string): string | null {
  const code = [...typed]
    .filter((c) => c !== "-" && c !== " ")
    .map((c) => {
      const u = c.toUpperCase();
      return u === "I" || u === "L" ? "1" : u === "O" ? "0" : u;
    })
    .join("");
  return code.length === 16 && [...code].every((c) => CROCKFORD.includes(c)) ? code : null;
}

/** `ATOMD_GRANT_SECONDS`: 1 to 3600, empty for 900; in milliseconds. */
function grantFrom(raw: string | undefined): number {
  const v = (raw ?? "").trim();
  if (v === "") return 15 * MINUTE;
  if (!/^[0-9]+$/.test(v) || Number(v) < 1 || Number(v) > 3600) {
    throw new Error("ATOMD_GRANT_SECONDS: 1 to 3600");
  }
  return Number(v) * 1000;
}

/** `ATOMD_QUOTA`: a number of bytes, or empty for no limit. */
function quotaFrom(raw: string | undefined): number | null {
  const v = (raw ?? "").trim();
  if (v === "") return null;
  if (!/^\+?\d+$/.test(v) || !Number.isSafeInteger(Number(v))) {
    throw new Error("ATOMD_QUOTA: a number of bytes");
  }
  return Number(v);
}

/**
 * A key file as clients write it: version 2 holds the recovery key's wrap
 * alone; version 1 (vaults made before) a passphrase's too. Wrapped keys
 * only, never a secret that opens them.
 */
function keyFile(bytes: Uint8Array, syncVaultId: string): boolean {
  const file = parseJson(bytes);
  if (!file || typeof file !== "object" || Array.isArray(file)) return false;
  const f = file as Record<string, unknown>;
  const wrapped = (field: string, len: number) => {
    const s = f[field];
    return (
      typeof s === "string" &&
      (field === "salt" || s.startsWith("01")) &&
      s.length === len &&
      /^[0-9a-fA-F]*$/.test(s)
    );
  };
  if (f.vault !== syncVaultId || !wrapped("recovery", 146)) return false;
  const u32 = (v: unknown) => typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 4294967295;
  if (f.version === 1) {
    const kdf = f.kdf as Record<string, unknown> | undefined;
    return (
      !!kdf &&
      typeof kdf === "object" &&
      ["m_kib", "t", "p"].every((k) => u32(kdf[k])) &&
      wrapped("salt", 32) &&
      wrapped("passphrase", 146)
    );
  }
  if (f.version === 2) return Object.keys(f).length === 3;
  return false;
}

/** Standard base64 of 1 to `max` bytes, else 400 (`vaults::decode`). */
function decode(value: string, max: number): Uint8Array {
  const bytes = base64(value);
  if (!bytes || bytes.length === 0 || bytes.length > max) fail(400);
  return bytes!;
}

/** A vault's ID in a path, as `Uuid` reads it; else 400. */
const pathUuid = (raw: string): string => uuid(segment(raw)) ?? fail(400);

/** A sync device ID: 32 lowercase hex, the simple form of a UUID. */
const syncId = (raw: string): string => (isHex(raw, 32) ? raw : fail(400));

function closeSocket(ws: WebSocket) {
  try {
    ws.close();
  } catch {
    // Closed already.
  }
}

export class SyncServer extends DurableObject<Env> {
  private sql: SqlStorage;
  private quota: number | null = null;
  /** How long the URLs for objects' bytes stay valid (ms). */
  private grant = 15 * MINUTE;
  /** Why this server cannot serve (its configuration), if it cannot. */
  private broken: string | null = null;
  /** While no account exists: when the first code printed runs out. */
  private firstUntil: number | null = null;
  private routes: [string[], Record<string, Handler>][];

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.routes = this.table();
    ctx.blockConcurrencyWhile(async () => {
      try {
        this.quota = quotaFrom(env.ATOMD_QUOTA);
        this.grant = grantFrom(env.ATOMD_GRANT_SECONDS);
      } catch (e) {
        this.broken = (e as Error).message;
        console.error(this.broken);
        return;
      }
      this.migrate();
      await this.firstCode(true);
    });
  }

  // ---- storage ----

  private all(query: string, ...args: unknown[]): Row[] {
    return this.sql.exec(query, ...(args as SqlStorageValue[])).toArray();
  }
  private one(query: string, ...args: unknown[]): Row | null {
    return this.all(query, ...args)[0] ?? null;
  }
  private tx<T>(f: () => T): T {
    return this.ctx.storage.transactionSync(f);
  }

  /** Brings the schema up to date; a database newer than this code is refused. */
  private migrate() {
    this.tx(() => {
      this.sql.exec(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY NOT NULL, applied_at INTEGER NOT NULL) STRICT",
      );
      const applied = new Set(this.all("SELECT version FROM schema_migrations").map((r) => r.version as number));
      for (const v of applied) {
        if (!MIGRATIONS.some(([m]) => m === v)) throw new Error("the database is newer than this server");
      }
      for (const [v, sql] of MIGRATIONS) {
        if (applied.has(v)) continue;
        for (const statement of sql.split(/;\s*\n/)) if (statement.trim()) this.sql.exec(statement);
        this.sql.exec("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)", v, Date.now());
      }
    });
  }

  // ---- sign-in codes ----

  /** Makes a code for `account` (null: a new account), valid `minutes`. */
  private async newCode(account: string | null, vault: string | null, minutes: number) {
    const code = makeCode();
    const hash = await sha256(code);
    const now = Date.now();
    this.tx(() => {
      // Spent and expired codes go after a day: nothing reads them.
      this.sql.exec("DELETE FROM login_codes WHERE expires_at < ?", now - DAY);
      this.sql.exec(
        "INSERT INTO login_codes(code_hash,account_id,vault_id,created_at,expires_at) VALUES (?,?,?,?,?)",
        hash,
        account,
        vault,
        now,
        now + minutes * MINUTE,
      );
    });
    return { code: dashed(code), hash, until: now + minutes * MINUTE };
  }

  /**
   * First start of a server of one's own: nobody can sign in yet, so a
   * code that makes the first account goes to the log (Workers Logs). The
   * same code at each start until it is used or runs out (then another):
   * the log is the only place it shows.
   */
  private async firstCode(starting: boolean) {
    if (this.one("SELECT 1 AS x FROM accounts LIMIT 1")) {
      this.sql.exec("DELETE FROM first_code");
      this.firstUntil = null;
      return;
    }
    const now = Date.now();
    const kept = this.one(
      `SELECT f.code, f.expires_at FROM first_code f JOIN login_codes c ON c.code_hash=f.code_hash
       WHERE c.used_at IS NULL AND c.expires_at>?`,
      now,
    );
    let code: string;
    if (kept && starting) {
      code = kept.code as string;
      this.firstUntil = kept.expires_at as number;
    } else if (kept) {
      this.firstUntil = kept.expires_at as number;
      return;
    } else {
      const made = await this.newCode(null, null, 7 * 24 * 60);
      if (this.one("SELECT 1 AS x FROM accounts LIMIT 1")) {
        // Someone signed in meanwhile (an invitation): no first code.
        this.sql.exec("DELETE FROM login_codes WHERE code_hash=?", made.hash);
        this.firstUntil = null;
        return;
      }
      this.tx(() => {
        this.sql.exec("DELETE FROM first_code");
        this.sql.exec(
          "INSERT INTO first_code(one,code,code_hash,expires_at) VALUES (1,?,?,?)",
          made.code,
          made.hash,
          made.until,
        );
      });
      code = made.code;
      this.firstUntil = made.until;
    }
    console.log(
      `No account yet. In atomd, Settings › Sync › Your own server, sign in with\n\n    ${code}\n\n` +
        "It makes the first account and works once, for 7 days.",
    );
  }

  /**
   * A code that makes a new account, valid `days` (the Rust server's
   * `invite`). Not reachable over HTTP: only code bound to this object
   * (the tests' Worker) calls it.
   */
  async invite(days = 7): Promise<string> {
    return (await this.newCode(null, null, days * 24 * 60)).code;
  }

  // ---- identity ----

  /** The installation an access token belongs to, while it is valid. */
  private leaseOf(access: string, spend = true): string | null {
    const row = this.one(
      "SELECT device_id, prior_refresh_hash FROM login_sessions WHERE access_hash=? AND access_until>?",
      access,
      Date.now(),
    );
    // The client has what the last refresh gave it: the token it refreshed
    // with is spent now.
    if (spend && row?.prior_refresh_hash) {
      this.sql.exec("UPDATE login_sessions SET prior_refresh_hash=NULL WHERE access_hash=?", access);
    }
    return row ? (row.device_id as string) : null;
  }
  /** Whether the session `access` of `device` still is (logout, rotation, expiry). */
  private sessionLive(access: string, device: string): boolean {
    return !!this.one(
      "SELECT 1 AS x FROM login_sessions WHERE access_hash=? AND device_id=? AND access_until>?",
      access,
      device,
      Date.now(),
    );
  }
  /** The caller's access-token digest and installation, else 401. */
  private async lease(req: Request): Promise<{ access: string; device: string }> {
    const access = await sha256(bearerToken(req));
    return { access, device: this.leaseOf(access) ?? fail(401) };
  }
  /**
   * The installation signed in. A read key is refused here: only the
   * handlers that take one ask `reader`.
   */
  private async device(req: Request): Promise<string> {
    return (await this.lease(req)).device;
  }
  /** The device's account, both live; else 401. */
  private accountOf(device: string): string | null {
    const row = this.one(
      `SELECT a.id FROM accounts a JOIN devices d ON d.account_id=a.id
       WHERE d.id=? AND a.disabled_at IS NULL AND d.revoked_at IS NULL`,
      device,
    );
    return row ? (row.id as string) : null;
  }
  private account(device: string): string {
    return this.accountOf(device) ?? fail(401);
  }

  /** The live read key of this digest, else 401 (read_keys.rs). */
  private keyOf(hash: string) {
    return (
      this.one(
        `SELECT k.vault_id, k.account_id, k.last_used_at FROM vault_read_keys k
         JOIN accounts a ON a.id=k.account_id
         JOIN devices d ON d.id=k.device_id
         JOIN vault_members m ON m.vault_id=k.vault_id AND m.account_id=k.account_id
         JOIN vaults v ON v.id=k.vault_id
         WHERE k.key_hash=? AND a.disabled_at IS NULL AND d.revoked_at IS NULL AND m.revoked_at IS NULL AND v.deleted_at IS NULL`,
        hash,
      ) ?? fail(401)
    );
  }
  /** The caller of a handler that only reads a vault: a device's session, or a read key. */
  private async reader(req: Request): Promise<Reader> {
    const presented = readKey(req);
    if (presented === null) return { device: await this.device(req) };
    const key = await sha256(presented);
    const used = this.keyOf(key).last_used_at as number | null;
    const now = Date.now();
    // Once an hour at most.
    if (used === null || used <= now - HOUR) {
      this.sql.exec("UPDATE vault_read_keys SET last_used_at=? WHERE key_hash=?", now, key);
    }
    return { key };
  }
  /**
   * The account `reader` reads `vault` as; whether it is a member is the
   * caller's to check. A key good for another vault finds none here.
   */
  private readerAccount(reader: Reader, vault: string): string {
    if ("device" in reader) return this.account(reader.device);
    const key = this.keyOf(reader.key);
    if (key.vault_id !== vault) fail(404);
    return key.account_id as string;
  }
  private member(vault: string, account: string): boolean {
    return !!this.one(
      `SELECT 1 AS x FROM vault_members m JOIN vaults v ON v.id=m.vault_id
       WHERE m.vault_id=? AND m.account_id=? AND m.revoked_at IS NULL AND v.deleted_at IS NULL`,
      vault,
      account,
    );
  }

  /** The calling device, its account a member of `vault`; else 401/404. */
  private async memberOf(req: Request, vault: string): Promise<string> {
    const device = await this.device(req);
    if (!this.member(vault, this.account(device))) fail(404);
    return device;
  }

  // ---- events ----

  /** A vault changed: its members' sockets hear it, after the commit. */
  private notify(user: string, vault: string, revision: number) {
    for (const ws of this.ctx.getWebSockets(`a:${user}`)) {
      const s = ws.deserializeAttachment() as Socket | null;
      if (!s) continue;
      // A queued notification is not a grant: a device or account gone
      // ends the socket; a membership gone only skips this vault.
      if (this.accountOf(s.device) !== user) {
        closeSocket(ws);
        continue;
      }
      if (!this.member(vault, user)) continue;
      if (!this.sessionLive(s.access, s.device)) {
        closeSocket(ws);
        continue;
      }
      try {
        ws.send(stringify({ type: "vault.changed", vaultId: vault, revision: String(revision) }));
      } catch {
        closeSocket(ws);
      }
    }
  }

  /** A session of `device` ended or changed: its sockets whose session did end close. */
  private ended(device: string) {
    for (const ws of this.ctx.getWebSockets(`d:${device}`)) {
      const s = ws.deserializeAttachment() as Socket | null;
      if (s && !this.sessionLive(s.access, s.device)) closeSocket(ws);
    }
  }

  /**
   * Access tokens run out: their sockets close then (the Rust server
   * rechecks every 30 s). Reservations run out: given back, and what
   * their uploads left removed (the Rust server sweeps every minute).
   */
  async alarm() {
    if (this.broken) return;
    await this.sweep();
    const soonest = this.one(
      "SELECT min(reservation_expires_at) AS at FROM storage_objects WHERE status='pending'",
    )?.at as number | null;
    // One the sweep could not give back: tried again in a minute.
    let next = soonest === null ? Infinity : Math.max(soonest, Date.now() + (soonest <= Date.now() ? MINUTE : 0));
    for (const ws of this.ctx.getWebSockets()) {
      const s = ws.deserializeAttachment() as Socket | null;
      if (!s) continue;
      if (!this.sessionLive(s.access, s.device) || this.accountOf(s.device) !== s.account) {
        closeSocket(ws);
        continue;
      }
      next = Math.min(next, s.until);
    }
    if (next < Infinity) await this.ctx.storage.setAlarm(next);
  }

  /** The socket takes no messages: any ends it, as in the Rust server. */
  async webSocketMessage(ws: WebSocket) {
    closeSocket(ws);
  }
  /** The client closed: answer its close (where the runtime does not already). */
  async webSocketClose(ws: WebSocket) {
    closeSocket(ws);
  }

  private async events(req: Request): Promise<Response> {
    if ((req.headers.get("upgrade") ?? "").toLowerCase() !== "websocket") fail(400);
    if (hasQuery(req)) fail(400);
    const { access, device } = await this.lease(req);
    const account = this.account(device);
    const session = this.one("SELECT access_until FROM login_sessions WHERE access_hash=?", access);
    const until = session!.access_until as number;
    // Subscribed before the 101: a refresh after it cannot miss a commit.
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [`a:${account}`, `d:${device}`]);
    server.serializeAttachment({ device, account, access, until } satisfies Socket);
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null || alarm > until) await this.ctx.storage.setAlarm(until);
    return new Response(null, { status: 101, webSocket: client, headers: { "cache-control": "no-store" } });
  }

  // ---- routing ----

  private table(): [string[], Record<string, Handler>][] {
    const r: [string, Record<string, Handler>][] = [
      ["/readyz", { GET: () => this.ready() }],
      ["/v1/info", { GET: () => this.info() }],
      ["/v1/session", { GET: (q) => this.session(q), DELETE: (q) => this.logout(q) }],
      ["/v1/session/exchange", { POST: (q) => this.exchange(q) }],
      ["/v1/session/codes", { POST: (q) => this.loginCode(q) }],
      ["/v1/session/codes/:id", { GET: (q, p) => this.codeState(q, p), DELETE: (q, p) => this.dropCode(q, p) }],
      ["/v1/session/refresh", { POST: (q) => this.refresh(q) }],
      ["/v1/devices", { GET: (q) => this.devices(q) }],
      ["/v1/devices/:id", { DELETE: (q, p) => this.revoke(q, p) }],
      ["/v1/push", { PUT: (q) => this.pushRegister(q), DELETE: (q) => this.pushUnregister(q) }],
      ["/v1/storage", { GET: (q) => this.storage(q) }],
      ["/v1/events", { GET: (q) => this.events(q) }],
      ["/v1/vaults", { GET: (q) => this.vaults(q), POST: (q) => this.createVault(q) }],
      ["/v1/vaults/:id/records/:key", { GET: (q, p) => this.record(q, p), PUT: (q, p) => this.putRecord(q, p) }],
      ["/v1/vaults/:id/pairings", { GET: (q, p) => this.waiting(q, p) }],
      ["/v1/vaults/:id/pairings/:p", { PUT: (q, p) => this.openPairing(q, p), DELETE: (q, p) => this.closePairing(q, p) }],
      ["/v1/vaults/:id/pairings/:p/answer", { GET: (q, p) => this.answerOf(q, p), PUT: (q, p) => this.answer(q, p) }],
      ["/v1/vaults/:id/pairings/:p/done", { GET: (q, p) => this.finishOf(q, p), PUT: (q, p) => this.finishPairing(q, p) }],
      ["/v1/vaults/:id/state", { GET: (q, p) => this.state(q, p) }],
      ["/v1/vaults/:id/moved", { PUT: (q, p) => this.putMoved(q, p), DELETE: (q, p) => this.dropMoved(q, p) }],
      ["/v1/vaults/:id/devices/:device", { PUT: (q, p) => this.register(q, p) }],
      ["/v1/vaults/:id/devices/:device/removed", { PUT: (q, p) => this.removeDevice(q, p) }],
      ["/v1/vaults/:id/heads/:device", { PUT: (q, p) => this.publish(q, p) }],
      ["/v1/vaults/:id/entries", { GET: (q, p, u) => this.entries(q, p, u) }],
      ["/v1/vaults/:id/read-keys", { GET: (q, p) => this.readKeys(q, p), POST: (q, p) => this.createReadKey(q, p) }],
      ["/v1/vaults/:id/read-keys/:key", { DELETE: (q, p) => this.deleteReadKey(q, p) }],
      ["/v1/vaults/:id/objects/prepare", { POST: (q, p) => this.prepare(q, p) }],
      ["/v1/vaults/:id/objects/complete", { POST: (q, p) => this.complete(q, p) }],
      ["/v1/vaults/:id/objects/download", { POST: (q, p) => this.download(q, p) }],
    ];
    return r.map(([path, methods]) => [path.split("/").slice(1), methods]);
  }

  async fetch(req: Request): Promise<Response> {
    let res: Response;
    try {
      if (this.broken) fail(503);
      if (this.firstUntil !== null && Date.now() >= this.firstUntil) await this.firstCode(false);
      res = await this.route(req);
    } catch (e) {
      if (e instanceof HttpError) res = empty(e.status);
      else {
        console.error("request failed:", (e as Error)?.message ?? e);
        res = empty(503);
      }
    }
    return finish(res);
  }

  private async route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const parts = url.pathname.split("/").slice(1);
    for (const [pattern, methods] of this.routes) {
      if (pattern.length !== parts.length) continue;
      const params: string[] = [];
      if (!pattern.every((p, i) => (p.startsWith(":") ? parts[i] !== "" && params.push(parts[i]) > 0 : p === parts[i]))) {
        continue;
      }
      const head = req.method === "HEAD" && !!methods.GET;
      const handler = methods[head ? "GET" : req.method];
      if (!handler) {
        const allow = Object.keys(methods).flatMap((m) => (m === "GET" ? ["GET", "HEAD"] : [m]));
        return empty(405, { allow: allow.join(",") });
      }
      const res = await handler(req, params, url);
      return head ? headOf(res) : res;
    }
    return empty(404);
  }

  // ---- service ----

  private async ready(): Promise<Response> {
    try {
      this.sql.exec("SELECT key_epoch FROM vault_heads LIMIT 0");
      for (const t of TABLES) this.sql.exec(`SELECT 1 FROM ${t} LIMIT 0`);
    } catch {
      return empty(503);
    }
    return empty(204);
  }

  /** What a client asks before signing in. No push key here: no pushes. */
  private async info(): Promise<Response> {
    return json({ service: "atomd-sync", version: VERSION, signIn: "code", push: [], readKeys: true });
  }

  // ---- sessions (auth.rs) ----

  private async session(req: Request): Promise<Response> {
    if (hasQuery(req)) fail(400);
    // Asked by an app older than 1.19 before it saves the tokens a refresh
    // gave it: that spends nothing.
    const device = this.leaseOf(await sha256(bearerToken(req)), false) ?? fail(401);
    return json({ accountId: this.account(device), deviceId: device });
  }

  private async tokens() {
    const access = randomHex(32);
    const refresh = randomHex(32);
    return { access, refresh, accessHash: await sha256(access), refreshHash: await sha256(refresh) };
  }

  private openSession(device: string, t: { accessHash: string; refreshHash: string }) {
    const now = Date.now();
    this.sql.exec(
      "INSERT INTO login_sessions(access_hash,refresh_hash,device_id,access_until,refresh_until) VALUES (?,?,?,?,?)",
      t.accessHash,
      t.refreshHash,
      device,
      now + HOUR,
      now + 720 * HOUR,
    );
  }

  private issued(t: { access: string; refresh: string }, remaining: number): Response {
    return json(
      { accessToken: t.access, expiresIn: Math.min(remaining, 3600), refreshToken: t.refresh, refreshExpiresIn: remaining },
      200,
      { "cache-control": "no-store" },
    );
  }

  /** The installation `previous` when it is still this account's, else a new one. */
  private deviceOf(account: string, previous: string | null): string {
    if (previous) {
      const kept = this.one(
        "SELECT id FROM devices WHERE id=? AND account_id=? AND revoked_at IS NULL",
        previous,
        account,
      );
      if (kept) return kept.id as string;
    }
    const id = crypto.randomUUID();
    this.sql.exec("INSERT INTO devices(id,account_id,created_at) VALUES (?,?,?)", id, account, Date.now());
    return id;
  }

  private async exchange(req: Request): Promise<Response> {
    const body = await readBody(req, BODY_LIMIT);
    if (hasQuery(req)) fail(400);
    const input = struct(parseJson(body), { device: "uuid?" }) ?? fail(400);
    const code = normalizeCode(bearerToken(req)) ?? fail(401);
    const hash = await sha256(code);
    const t = await this.tokens();
    const now = Date.now();
    // Spent in its own commit: a code never signs in twice, whatever follows.
    const spent = this.one(
      "UPDATE login_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL AND expires_at>? RETURNING account_id",
      now,
      hash,
      now,
    );
    if (!spent) fail(401);
    this.tx(() => {
      let account: string;
      if (spent!.account_id !== null) {
        const row = this.one("SELECT id FROM accounts WHERE id=? AND disabled_at IS NULL", spent!.account_id);
        account = (row?.id as string) ?? fail(403);
      } else {
        account = crypto.randomUUID();
        this.sql.exec(
          "INSERT INTO accounts(id,issuer,subject,created_at) VALUES (?,'atomd',?,?)",
          account,
          randomHex(16),
          now,
        );
        this.sql.exec("INSERT INTO storage_accounts(account_id,quota_bytes) VALUES (?,?)", account, this.quota);
        this.sql.exec("DELETE FROM first_code");
      }
      this.openSession(this.deviceOf(account, input.device), t);
    });
    if (spent!.account_id === null) this.firstUntil = null;
    return this.issued(t, 30 * 86400);
  }

  private async refresh(req: Request): Promise<Response> {
    if (hasQuery(req)) fail(400);
    const key = await sha256(bearerToken(req));
    const t = await this.tokens();
    const now = Date.now();
    const { device, remaining } = this.tx(() => {
      const row = this.one(
        "SELECT device_id FROM login_sessions WHERE (refresh_hash=? OR prior_refresh_hash=?) AND refresh_until>?",
        key,
        key,
        now,
      );
      const device = (row?.device_id as string) ?? fail(401);
      this.account(device);
      const renewed = this.one(
        `UPDATE login_sessions SET access_hash=?, refresh_hash=?, prior_refresh_hash=?, access_until=min(refresh_until, ?)
         WHERE device_id=? AND (refresh_hash=? OR prior_refresh_hash=?) AND refresh_until>? RETURNING (refresh_until-?)/1000 AS remaining`,
        t.accessHash,
        t.refreshHash,
        key,
        now + HOUR,
        device,
        key,
        key,
        now,
        now,
      );
      const remaining = renewed?.remaining as number | undefined;
      if (remaining === undefined || remaining <= 0) fail(401);
      return { device, remaining: remaining! };
    });
    // The old access token's event stream ends; the new one's goes on.
    this.ended(device);
    return this.issued(t, remaining);
  }

  private async logout(req: Request): Promise<Response> {
    if (hasQuery(req)) fail(400);
    const key = await sha256(bearerToken(req));
    const row = this.one(
      "DELETE FROM login_sessions WHERE access_hash=? AND access_until>? RETURNING device_id",
      key,
      Date.now(),
    );
    const device = (row?.device_id as string) ?? fail(401);
    this.ended(device);
    return empty(204);
  }

  /** A device signed in makes a code for another device of its account: ten minutes. */
  private async loginCode(req: Request): Promise<Response> {
    const body = await readBody(req, BODY_LIMIT);
    if (hasQuery(req)) fail(400);
    const input = body.length === 0 ? { vault: null } : (struct(parseJson(body), { vault: "uuid?" }) ?? fail(400));
    const device = await this.device(req);
    const account = this.account(device);
    if (input.vault !== null) {
      const member = this.one(
        "SELECT 1 AS x FROM vault_members WHERE vault_id=? AND account_id=?",
        input.vault,
        account,
      );
      if (!member) fail(404);
    }
    const live = this.one(
      "SELECT count(*) AS n FROM login_codes WHERE account_id=? AND used_at IS NULL AND expires_at>?",
      account,
      Date.now(),
    )!.n as number;
    if (live >= 5) fail(429);
    const made = await this.newCode(account, input.vault, 10);
    // Its id is its hash: never the code itself in a path a proxy logs.
    return json({ id: made.hash, code: made.code, expiresIn: 600 }, 200, { "cache-control": "no-store" });
  }

  /** A code's hash from its id, as `loginCode` gave it; else 404. */
  private codeId(raw: string): string {
    const id = segment(raw);
    return isHex(id, 64) ? id : fail(404);
  }

  private async codeState(req: Request, [raw]: Params): Promise<Response> {
    segment(raw);
    if (hasQuery(req)) fail(400);
    const hash = this.codeId(raw);
    const account = this.account(await this.device(req));
    const row =
      this.one(
        `SELECT used_at IS NOT NULL AS used, (expires_at-?)/1000 AS left, vault_id
         FROM login_codes WHERE code_hash=? AND account_id=?`,
        Date.now(),
        hash,
        account,
      ) ?? fail(404);
    const left = row.left as number;
    const state = row.used ? "used" : left > 0 ? "live" : "expired";
    return json({ state, expiresIn: Math.max(left, 0), vault: row.vault_id });
  }

  private async dropCode(req: Request, [raw]: Params): Promise<Response> {
    segment(raw);
    if (hasQuery(req)) fail(400);
    const hash = this.codeId(raw);
    const account = this.account(await this.device(req));
    this.sql.exec(
      "DELETE FROM login_codes WHERE code_hash=? AND account_id=? AND used_at IS NULL",
      hash,
      account,
    );
    return empty(204);
  }

  // ---- installations (devices.rs) ----

  private async devices(req: Request): Promise<Response> {
    if (hasQuery(req)) fail(400);
    const current = await this.device(req);
    const rows = this.all(
      `SELECT a.id AS account, d.id, d.created_at FROM devices caller JOIN accounts a ON a.id=caller.account_id
       JOIN devices d ON d.account_id=a.id
       WHERE caller.id=? AND caller.revoked_at IS NULL AND a.disabled_at IS NULL AND d.revoked_at IS NULL
       ORDER BY (d.id=?) DESC, d.created_at DESC, d.id`,
      current,
      current,
    );
    if (rows.length === 0) fail(401);
    const account = rows[0].account as string;
    // Which vault devices each installation runs: their sealed records name them.
    const runs = this.all(
      `SELECT h.device_id, h.sync_device_id FROM vault_heads h JOIN devices d ON d.id=h.device_id
       WHERE d.account_id=? AND d.revoked_at IS NULL ORDER BY h.vault_id, h.sync_device_id`,
      account,
    );
    const devices = rows.map((r) => ({
      deviceId: r.id,
      createdAtMs: String(r.created_at),
      current: r.id === current,
      syncDevices: runs.filter((h) => h.device_id === r.id).map((h) => h.sync_device_id),
    }));
    return json({ accountId: account, devices });
  }

  /** Revokes an installation and the read keys it made, never its encrypted heads, files or membership. */
  private async revoke(req: Request, [raw]: Params): Promise<Response> {
    const target = pathUuid(raw);
    if (hasQuery(req)) fail(400);
    const { access, device: caller } = await this.lease(req);
    this.tx(() => {
      const ids = this.all(
        `SELECT d.id FROM devices d JOIN accounts a ON a.id=d.account_id
         WHERE a.id=(SELECT account_id FROM devices WHERE id=?) AND a.disabled_at IS NULL
           AND d.id IN (?,?) AND (d.id<>? OR d.revoked_at IS NULL) ORDER BY d.id`,
        caller,
        caller,
        target,
        caller,
      ).map((r) => r.id as string);
      if (!this.sessionLive(access, caller)) fail(401);
      if (!ids.includes(caller)) fail(401);
      if (caller === target) fail(409);
      if (!ids.includes(target)) fail(404);
      this.sql.exec(
        `UPDATE devices SET revoked_at=? WHERE id=? AND revoked_at IS NULL
         AND account_id=(SELECT account_id FROM devices WHERE id=?)`,
        Date.now(),
        target,
        caller,
      );
      this.sql.exec("DELETE FROM login_sessions WHERE device_id=?", target);
      this.sql.exec("DELETE FROM vault_read_keys WHERE device_id=?", target);
    });
    // Also on an idempotent retry, if the first response was lost.
    this.ended(target);
    return empty(204);
  }

  // ---- push (push.rs, without a push key) ----

  /** 404: this server sends no pushes (after the body is read, as axum's `Json`). */
  private async pushRegister(req: Request): Promise<Response> {
    await jsonBody(req, { service: "string", token: "string", environment: "string" });
    return empty(404);
  }

  private async pushUnregister(req: Request): Promise<Response> {
    await this.device(req);
    return empty(204);
  }

  // ---- storage (usage.rs) ----

  private async storage(req: Request): Promise<Response> {
    if (hasQuery(req)) fail(400);
    const device = await this.device(req);
    const now = Date.now();
    const row =
      this.one(
        `SELECT a.id, s.account_id IS NOT NULL AS has_storage, s.quota_bytes, s.used_bytes, s.reserved_bytes,
         s.writable_until, s.writable_until IS NOT NULL AND s.writable_until<=? AS expired
         FROM devices d JOIN accounts a ON a.id=d.account_id LEFT JOIN storage_accounts s ON s.account_id=a.id
         WHERE d.id=? AND d.revoked_at IS NULL AND a.disabled_at IS NULL`,
        now,
        device,
      ) ?? fail(401);
    const string = (v: SqlStorageValue) => (v === null ? null : String(v));
    const storage = row.has_storage
      ? {
          quotaBytes: string(row.quota_bytes),
          usedBytes: String(row.used_bytes ?? 0),
          reservedBytes: String(row.reserved_bytes ?? 0),
          writableUntilMs: string(row.writable_until),
          expired: !!row.expired,
        }
      : null;
    return json({ accountId: row.id, storage });
  }

  // ---- vaults (vaults.rs) ----

  private async createVault(req: Request): Promise<Response> {
    const input = await jsonBody(req, { syncVaultId: "string", encryptedName: "string", wrappedKeyFile: "string" });
    const device = await this.device(req);
    const syncVaultId = input.syncVaultId as string;
    if (!isHex(syncVaultId, 32)) fail(400);
    const name = decode(input.encryptedName, 2048);
    const key = decode(input.wrappedKeyFile, 16384);
    if (!keyFile(key, syncVaultId)) fail(400);
    const now = Date.now();
    const { id, user } = this.tx(() => {
      const user = this.account(device);
      const limits =
        this.one(
          `SELECT max_vaults, quota_bytes IS NULL OR quota_bytes-used_bytes>reserved_bytes AS available,
           (writable_until IS NULL OR writable_until>?) AS writable FROM storage_accounts WHERE account_id=?`,
          now,
          user,
        ) ?? fail(403);
      if (!limits.writable) fail(403);
      if (!limits.available) fail(507);
      const count = this.one(
        `SELECT count(*) AS n, coalesce(max(sync_vault_id=?),0) AS duplicate
         FROM vaults WHERE billing_account_id=? AND deleted_at IS NULL`,
        syncVaultId,
        user,
      )!;
      if (count.duplicate) fail(409);
      if (limits.max_vaults !== null && (count.n as number) >= (limits.max_vaults as number)) fail(507);
      const id = crypto.randomUUID();
      this.sql.exec(
        `INSERT INTO vaults(id,billing_account_id,sync_vault_id,encrypted_name,region,revision,created_at)
         VALUES (?,?,?,?,'local',1,?)`,
        id,
        user,
        syncVaultId,
        buf(name),
        now,
      );
      this.sql.exec(
        "INSERT INTO vault_members(vault_id,account_id,role,joined_at) VALUES (?,?,'owner',?)",
        id,
        user,
        now,
      );
      const format = new TextEncoder().encode(stringify({ "atomd-sync": 2, vault: syncVaultId }));
      this.sql.exec(
        `INSERT INTO vault_records(vault_id,record_key,data,updated_at)
         VALUES (?,'format',?,?), (?,'keys/vault.key',?,?)`,
        id,
        buf(format),
        now,
        id,
        buf(key),
        now,
      );
      return { id, user };
    });
    this.notify(user, id, 1);
    return json({ id, revision: "1" }, 201);
  }

  private async vaults(req: Request): Promise<Response> {
    const user = this.account(await this.device(req));
    const rows = this.all(
      `SELECT v.id, v.sync_vault_id, v.encrypted_name, v.region, v.revision, m.role
       FROM vaults v JOIN vault_members m ON m.vault_id=v.id
       WHERE m.account_id=? AND m.revoked_at IS NULL AND v.deleted_at IS NULL ORDER BY v.id`,
      user,
    );
    const vaults = rows.map((r) => {
      const name = blob(r.encrypted_name);
      return {
        id: r.id,
        syncVaultId: r.sync_vault_id,
        encryptedName: name ? toBase64(name) : null,
        region: r.region,
        role: r.role,
        revision: String(r.revision),
      };
    });
    return json({ vaults });
  }

  private async record(req: Request, [rawId, rawKey]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const encoded = segment(rawKey);
    const reader = await this.reader(req);
    const keyBytes = base64url(encoded) ?? fail(400);
    const key = text(keyBytes!);
    if (key !== "format" && key !== "keys/vault.key" && key !== "gc/epoch") fail(404);
    const user = this.readerAccount(reader, vault);
    const row =
      this.one(
        `SELECT r.data FROM vault_records r JOIN vaults v ON v.id=r.vault_id
         JOIN vault_members m ON m.vault_id=v.id WHERE v.id=? AND m.account_id=? AND r.record_key=?
         AND v.deleted_at IS NULL AND m.revoked_at IS NULL`,
        vault,
        user,
        key,
      ) ?? fail(404);
    return octets(blob(row.data)!);
  }

  /** Replaces the vault's key file (a new recovery key), by a member who may write. */
  private async putRecord(req: Request, [rawId, rawKey]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const encoded = segment(rawKey);
    const body = await readBody(req, BODY_LIMIT);
    const device = await this.device(req);
    const keyBytes = base64url(encoded) ?? fail(400);
    if (text(keyBytes!) !== "keys/vault.key" || body.length > 16384) fail(400);
    this.tx(() => {
      const user = this.account(device);
      const row =
        this.one(
          `SELECT v.sync_vault_id FROM vaults v JOIN vault_members m ON m.vault_id=v.id
           WHERE v.id=? AND m.account_id=? AND m.role IN ('owner','editor')
           AND v.deleted_at IS NULL AND m.revoked_at IS NULL`,
          vault,
          user,
        ) ?? fail(404);
      if (!keyFile(body, row.sync_vault_id as string)) fail(400);
      this.sql.exec(
        "UPDATE vault_records SET data=? WHERE vault_id=? AND record_key='keys/vault.key'",
        buf(body),
        vault,
      );
    });
    return empty(204);
  }

  // ---- read keys (read_keys.rs) ----

  /**
   * Whether the installation was taken off the vault: every vault device
   * it registered there bears a mark. One that joined again has a new one.
   */
  private takenOff(vault: string, device: string): boolean {
    const n = this.one(
      `SELECT count(r.vault_id) AS marked, count(*)-count(r.vault_id) AS live FROM vault_heads h
       LEFT JOIN vault_removed_devices r ON r.vault_id=h.vault_id AND r.sync_device_id=h.sync_device_id
       WHERE h.vault_id=? AND h.device_id=?`,
      vault,
      device,
    )!;
    return (n.marked as number) > 0 && n.live === 0;
  }

  /** A key for the vault, made by a member's device: the one answer that holds it. */
  private async createReadKey(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const input = await jsonBody(req, { name: "string" });
    const device = await this.device(req);
    const name = keyName(input.name);
    const key = `atr_${randomHex(32)}`;
    const hash = await sha256(key);
    const id = crypto.randomUUID();
    const now = Date.now();
    this.tx(() => {
      const user = this.account(device);
      if (!this.member(vault, user)) fail(404);
      if (this.takenOff(vault, device)) fail(403);
      const count = this.one("SELECT count(*) AS n FROM vault_read_keys WHERE vault_id=?", vault)!.n as number;
      if (count >= MAX_KEYS) fail(409);
      this.sql.exec(
        "INSERT INTO vault_read_keys(id,vault_id,account_id,device_id,key_hash,name,created_at) VALUES (?,?,?,?,?,?,?)",
        id,
        vault,
        user,
        device,
        hash,
        name,
        now,
      );
    });
    return json({ id, key, name, createdAt: String(now) }, 201);
  }

  private async readKeys(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const current = await this.memberOf(req, vault);
    const rows = this.all(
      "SELECT id, device_id, name, created_at, last_used_at FROM vault_read_keys WHERE vault_id=? ORDER BY created_at, id",
      vault,
    );
    // No installation has a name here: the vault devices it registered do,
    // in their sealed records.
    const runs = this.all(
      `SELECT device_id, sync_device_id FROM vault_heads
       WHERE vault_id=? AND device_id IS NOT NULL ORDER BY sync_device_id`,
      vault,
    );
    return json({
      keys: rows.map((r) => ({
        id: r.id,
        name: r.name,
        createdAt: String(r.created_at),
        lastUsedAt: r.last_used_at === null ? null : String(r.last_used_at),
        device: {
          id: r.device_id,
          current: r.device_id === current,
          syncDevices: runs.filter((h) => h.device_id === r.device_id).map((h) => h.sync_device_id),
        },
      })),
    });
  }

  /** The key ends here; one that is not there is gone already. */
  private async deleteReadKey(req: Request, [rawId, rawKey]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = pathUuid(rawKey);
    await this.memberOf(req, vault);
    this.sql.exec("DELETE FROM vault_read_keys WHERE id=? AND vault_id=?", id, vault);
    return empty(204);
  }

  // ---- heads (heads.rs) ----

  /**
   * A write to the vault's visible state (within a transaction): the
   * writer may write, its account may still store.
   */
  private writeBegin(device: string, vault: string) {
    const user = this.account(device);
    const row =
      this.one(
        `SELECT v.revision, v.key_epoch, m.role, v.billing_account_id FROM vaults v JOIN vault_members m ON m.vault_id=v.id
         WHERE v.id=? AND m.account_id=? AND v.deleted_at IS NULL AND m.revoked_at IS NULL`,
        vault,
        user,
      ) ?? fail(404);
    if (row.role !== "owner" && row.role !== "editor") fail(403);
    // A full account can still publish the objects it just paid for.
    const active =
      this.one(
        "SELECT writable_until IS NULL OR writable_until>? AS ok FROM storage_accounts WHERE account_id=?",
        Date.now(),
        row.billing_account_id,
      ) ?? fail(503);
    if (!active.ok) fail(403);
    return { user, revision: row.revision as number, epoch: row.key_epoch as number };
  }

  /** The write done: the revision moves on when it changed something. */
  private writeFinish(vault: string, revision: number, changed: boolean) {
    if (!changed) return { revision, members: [] as string[] };
    const next = this.one("UPDATE vaults SET revision=revision+1 WHERE id=? RETURNING revision", vault)!
      .revision as number;
    const members = this.all(
      "SELECT account_id FROM vault_members WHERE vault_id=? AND revoked_at IS NULL",
      vault,
    ).map((r) => r.account_id as string);
    return { revision: next, members };
  }

  /** Runs a write; tells the members after it commits. */
  private written(vault: string, f: () => { revision: number; members: string[]; version: number }): Response {
    const out = this.tx(f);
    for (const user of out.members) this.notify(user, vault, out.revision);
    return json({ revision: String(out.revision), version: String(out.version) });
  }

  private async register(req: Request, [rawId, rawDevice]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const raw = segment(rawDevice);
    const input = await jsonBody(req, { record: "string" });
    const device = await this.device(req);
    const id = syncId(raw);
    const record = decode(input.record, 16384);
    return this.written(vault, () => {
      const w = this.writeBegin(device, vault);
      const row = this.one(
        "SELECT device_id, encrypted_device_record, version FROM vault_heads WHERE vault_id=? AND sync_device_id=?",
        vault,
        id,
      );
      if (row) {
        if (row.device_id !== device) fail(409);
        const old = blob(row.encrypted_device_record);
        if (old && equalBytes(old, record)) return { ...this.writeFinish(vault, w.revision, false), version: row.version as number };
        this.sql.exec(
          "UPDATE vault_heads SET encrypted_device_record=?, updated_at=? WHERE vault_id=? AND sync_device_id=?",
          buf(record),
          Date.now(),
          vault,
          id,
        );
        return { ...this.writeFinish(vault, w.revision, true), version: row.version as number };
      }
      this.sql.exec(
        `INSERT INTO vault_heads(vault_id,sync_device_id,account_id,device_id,encrypted_device_record,key_epoch,updated_at)
         VALUES (?,?,?,?,?,?,?)`,
        vault,
        id,
        w.user,
        device,
        buf(record),
        w.epoch,
        Date.now(),
      );
      return { ...this.writeFinish(vault, w.revision, true), version: 0 };
    });
  }

  private async publish(req: Request, [rawId, rawDevice]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const raw = segment(rawDevice);
    const input = await jsonBody(req, {
      expectedVersion: "string",
      operationId: "uuid",
      keyEpoch: "i32",
      head: "string",
    });
    const device = await this.device(req);
    const id = syncId(raw);
    const head = decode(input.head, 16384);
    const text = input.expectedVersion as string;
    // As i64::from_str and back: no sign, no leading zero, in range.
    if (!/^(0|[1-9][0-9]*)$/.test(text) || BigInt(text) >= 2n ** 63n - 1n || input.operationId === NIL) fail(400);
    const expected = Number(text);
    const next = expected + 1;
    return this.written(vault, () => {
      const w = this.writeBegin(device, vault);
      if (input.keyEpoch !== w.epoch) fail(409);
      const row =
        this.one(
          `SELECT version, key_epoch, last_operation_id, encrypted_head FROM vault_heads
           WHERE vault_id=? AND sync_device_id=? AND device_id=?`,
          vault,
          id,
          device,
        ) ?? fail(409);
      const old = blob(row.encrypted_head);
      if (row.last_operation_id === input.operationId) {
        if (row.version === next && row.key_epoch === w.epoch && old && equalBytes(old, head)) {
          return { ...this.writeFinish(vault, w.revision, false), version: row.version as number };
        }
        fail(409);
      }
      if (row.version !== expected) fail(409);
      this.sql.exec(
        `UPDATE vault_heads SET encrypted_head=?, version=?, last_operation_id=?, key_epoch=?, updated_at=?
         WHERE vault_id=? AND sync_device_id=?`,
        buf(head),
        next,
        input.operationId,
        w.epoch,
        Date.now(),
        vault,
        id,
      );
      return { ...this.writeFinish(vault, w.revision, true), version: next };
    });
  }

  private async state(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const user = this.readerAccount(await this.reader(req), vault);
    const v =
      this.one(
        `SELECT v.revision, v.key_epoch FROM vaults v JOIN vault_members m ON m.vault_id=v.id
         WHERE v.id=? AND m.account_id=? AND v.deleted_at IS NULL AND m.revoked_at IS NULL`,
        vault,
        user,
      ) ?? fail(404);
    const tag = `"${vault}:${v.revision}"`;
    const matches = (req.headers.get("if-none-match") ?? "")
      .split(",")
      .map((s) => s.trim())
      .some((s) => s === "*" || (s.startsWith("W/") ? s.slice(2) : s) === tag);
    if (matches) return empty(304, { etag: tag });
    const rows = this.all(
      `SELECT sync_device_id, encrypted_device_record, encrypted_head, version, key_epoch
       FROM vault_heads WHERE vault_id=? ORDER BY sync_device_id`,
      vault,
    );
    const moved = this.one("SELECT data FROM vault_records WHERE vault_id=? AND record_key='heads/moved'", vault);
    const heads = [];
    const devices = [];
    for (const r of rows) {
      const record = blob(r.encrypted_device_record);
      const head = blob(r.encrypted_head);
      if (record) devices.push({ syncDeviceId: r.sync_device_id, record: toBase64(record) });
      if (head) {
        heads.push({
          syncDeviceId: r.sync_device_id,
          head: toBase64(head),
          version: String(r.version),
          keyEpoch: r.key_epoch,
        });
      }
    }
    return json(
      {
        revision: String(v.revision),
        keyEpoch: v.key_epoch,
        heads,
        devices,
        removed: this.all(
          "SELECT sync_device_id, record FROM vault_removed_devices WHERE vault_id=? ORDER BY sync_device_id",
          vault,
        ).map((r) => ({ syncDeviceId: r.sync_device_id, record: toBase64(blob(r.record)!) })),
        moved: moved ? toBase64(blob(moved.data)!) : null,
      },
      200,
      { etag: tag },
    );
  }

  /** The sealed mark that a device was removed from the vault: the first one stands. */
  private async removeDevice(req: Request, [rawId, rawDevice]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = syncId(segment(rawDevice));
    const body = await readBody(req, BODY_LIMIT);
    if (body.length === 0 || body.length > 16384) fail(400);
    const device = await this.device(req);
    return this.written(vault, () => {
      const w = this.writeBegin(device, vault);
      const added = this.all(
        `INSERT INTO vault_removed_devices(vault_id,sync_device_id,record,created_at) VALUES (?,?,?,?)
         ON CONFLICT (vault_id,sync_device_id) DO NOTHING RETURNING 1 AS x`,
        vault,
        id,
        buf(body),
        Date.now(),
      ).length;
      // The keys to this vault made by the installation that registered it
      // end, unless it marks itself. Also when the mark was there: its first
      // may be the device's own.
      this.sql.exec(
        `DELETE FROM vault_read_keys WHERE vault_id=? AND device_id<>? AND device_id IN
         (SELECT device_id FROM vault_heads WHERE vault_id=? AND sync_device_id=?)`,
        vault,
        device,
        vault,
        id,
      );
      return { ...this.writeFinish(vault, w.revision, added > 0), version: 0 };
    });
  }

  /** The sealed note that the vault went elsewhere, read with the heads. */
  private async putMoved(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const body = await readBody(req, BODY_LIMIT);
    if (body.length === 0 || body.length > 16384) fail(400);
    const device = await this.device(req);
    return this.written(vault, () => {
      const w = this.writeBegin(device, vault);
      this.sql.exec(
        `INSERT INTO vault_records(vault_id,record_key,data,updated_at) VALUES (?,'heads/moved',?,?)
         ON CONFLICT (vault_id,record_key) DO UPDATE SET data=excluded.data, version=vault_records.version+1`,
        vault,
        buf(body),
        Date.now(),
      );
      return { ...this.writeFinish(vault, w.revision, true), version: 0 };
    });
  }

  private async dropMoved(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const device = await this.device(req);
    return this.written(vault, () => {
      const w = this.writeBegin(device, vault);
      const gone = this.all(
        "DELETE FROM vault_records WHERE vault_id=? AND record_key='heads/moved' RETURNING 1 AS x",
        vault,
      ).length;
      return { ...this.writeFinish(vault, w.revision, gone > 0), version: 0 };
    });
  }

  // ---- pairings (pairings.rs) ----

  private sized(body: Uint8Array, max: number) {
    if (body.length === 0 || body.length > max) fail(400);
  }

  private async openPairing(req: Request, [rawId, rawPairing]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = segment(rawPairing);
    const body = await readBody(req, BODY_LIMIT);
    if (!isHex(id, 32)) fail(400);
    this.sized(body, 1024);
    const device = await this.memberOf(req, vault);
    const now = Date.now();
    const made = this.tx(() => {
      // Gone ones, and this device's earlier ones (it shows one code at a time).
      this.sql.exec(
        "DELETE FROM vault_pairings WHERE vault_id=? AND (NOT (created_at > ?) OR device_id=?)",
        vault,
        now - PAIRING,
        device,
      );
      const live = this.one(
        "SELECT count(*) AS n FROM vault_pairings WHERE vault_id=? AND created_at > ?",
        vault,
        now - PAIRING,
      )!.n as number;
      if (live >= MAX_LIVE) fail(429);
      return this.all(
        `INSERT INTO vault_pairings(vault_id,id,device_id,hello,created_at) VALUES (?,?,?,?,?)
         ON CONFLICT DO NOTHING RETURNING 1 AS x`,
        vault,
        id,
        device,
        buf(body),
        now,
      ).length;
    });
    return empty(made === 1 ? 201 : 409);
  }

  private async waiting(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const device = await this.memberOf(req, vault);
    const rows = this.all(
      `SELECT id, hello FROM vault_pairings WHERE vault_id=? AND device_id<>? AND answer IS NULL
       AND created_at > ? ORDER BY created_at DESC LIMIT ?`,
      vault,
      device,
      Date.now() - PAIRING,
      MAX_LIVE,
    );
    return json({ pairings: rows.map((r) => ({ id: r.id, hello: toBase64(blob(r.hello)!) })) });
  }

  private async answer(req: Request, [rawId, rawPairing]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = segment(rawPairing);
    const body = await readBody(req, BODY_LIMIT);
    this.sized(body, 4096);
    const device = await this.memberOf(req, vault);
    // Once, by another device than the one being added, while it waits.
    const n = this.all(
      `UPDATE vault_pairings SET answer=?, answered_by=?
       WHERE vault_id=? AND id=? AND answer IS NULL AND device_id<>? AND created_at > ? RETURNING 1 AS x`,
      buf(body),
      device,
      vault,
      id,
      device,
      Date.now() - PAIRING,
    ).length;
    return empty(n === 1 ? 204 : 409);
  }

  private async answerOf(req: Request, [rawId, rawPairing]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = segment(rawPairing);
    const device = await this.memberOf(req, vault);
    const row = this.one(
      "SELECT answer FROM vault_pairings WHERE vault_id=? AND id=? AND device_id=?",
      vault,
      id,
      device,
    );
    if (!row) fail(410);
    const answer = blob(row!.answer);
    return answer ? octets(answer) : empty(404);
  }

  private async finishPairing(req: Request, [rawId, rawPairing]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = segment(rawPairing);
    const body = await readBody(req, BODY_LIMIT);
    this.sized(body, 1024);
    const device = await this.memberOf(req, vault);
    const n = this.all(
      `UPDATE vault_pairings SET done=?
       WHERE vault_id=? AND id=? AND device_id=? AND answer IS NOT NULL AND done IS NULL RETURNING 1 AS x`,
      buf(body),
      vault,
      id,
      device,
    ).length;
    return empty(n === 1 ? 204 : 409);
  }

  private async finishOf(req: Request, [rawId, rawPairing]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = segment(rawPairing);
    const device = await this.memberOf(req, vault);
    const row = this.one(
      "SELECT done FROM vault_pairings WHERE vault_id=? AND id=? AND answered_by=?",
      vault,
      id,
      device,
    );
    if (!row) fail(410);
    const done = blob(row!.done);
    return done ? octets(done) : empty(404);
  }

  private async closePairing(req: Request, [rawId, rawPairing]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const id = segment(rawPairing);
    const device = await this.memberOf(req, vault);
    this.sql.exec(
      "DELETE FROM vault_pairings WHERE vault_id=? AND id=? AND (device_id=? OR answered_by=?)",
      vault,
      id,
      device,
      device,
    );
    return empty(204);
  }

  // ---- objects (objects.rs): admitted here; their bytes go between the devices and R2 (index.ts) ----

  /** The vault's payer; the device's account may write to it. */
  private writing(device: string, vault: string): string {
    const user = this.account(device);
    const row =
      this.one(
        `SELECT v.billing_account_id, m.role FROM vaults v JOIN vault_members m ON m.vault_id=v.id
         WHERE v.id=? AND m.account_id=? AND v.deleted_at IS NULL AND m.revoked_at IS NULL`,
        vault,
        user,
      ) ?? fail(404);
    if (row.role !== "owner" && row.role !== "editor") fail(403);
    return row.billing_account_id as string;
  }

  /** `reader` may read the vault; else 401/404. */
  private reading(reader: Reader, vault: string) {
    if (!this.member(vault, this.readerAccount(reader, vault))) fail(404);
  }

  /** The billing row exists (the Rust server locks it here). */
  private budget(payer: string) {
    if (!this.one("SELECT account_id FROM storage_accounts WHERE account_id=?", payer)) fail(503);
  }

  /**
   * Gives back the reservations of `payer`'s uploads that ran out: their
   * upload IDs, whose bytes (if any landed) go once this commits.
   */
  private release(payer: string): string[] {
    const rows = this.all(
      `DELETE FROM storage_objects WHERE status='pending'
       AND vault_id IN (SELECT id FROM vaults WHERE billing_account_id=?)
       AND reservation_expires_at<=? RETURNING upload_id, size_bytes`,
      payer,
      Date.now(),
    );
    if (rows.length > 0) {
      const total = rows.reduce((n, r) => n + (r.size_bytes as number), 0);
      this.sql.exec(
        "UPDATE storage_accounts SET reserved_bytes=reserved_bytes-? WHERE account_id=?",
        total,
        payer,
      );
    }
    return rows.map((r) => r.upload_id as string);
  }

  /** Removes what uploads never made ready left in R2: a failure leaves an orphan, never a visible file. */
  private async forget(ids: string[]) {
    for (let i = 0; i < ids.length; i += 1000) {
      try {
        await this.env.FILES.delete(ids.slice(i, i + 1000));
      } catch (e) {
        console.error("could not remove orphaned uploads:", (e as Error)?.message ?? e);
      }
    }
  }

  /** The alarm comes by `at` at the latest (a reservation runs out then). */
  private async wake(at: number) {
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null || alarm > at) await this.ctx.storage.setAlarm(at);
  }

  /** Gives back every reservation that ran out, and removes what its upload left. */
  private async sweep() {
    const now = Date.now();
    const payers = this.all(
      `SELECT DISTINCT v.billing_account_id AS payer FROM storage_objects o JOIN vaults v ON v.id=o.vault_id
       WHERE o.status='pending' AND o.reservation_expires_at<=?`,
      now,
    );
    const gone: string[] = [];
    for (const { payer } of payers) {
      try {
        gone.push(
          ...this.tx(() => {
            this.budget(payer as string);
            return this.release(payer as string);
          }),
        );
      } catch (e) {
        console.error("sweeping uploads failed:", (e as Error)?.message ?? e);
      }
    }
    await this.forget(gone);
  }

  /** The key `/v1/blobs` tokens are signed with, made at the first call. */
  private rawKey(): ArrayBuffer {
    const row = this.one("SELECT key FROM blob_key WHERE one=1");
    if (row) return row.key as ArrayBuffer;
    const key = buf(crypto.getRandomValues(new Uint8Array(32)));
    this.sql.exec("INSERT INTO blob_key(one, key) VALUES (1, ?)", key);
    return key;
  }
  private signing: Promise<CryptoKey> | null = null;
  private key(): Promise<CryptoKey> {
    this.signing ??= signingKey(this.rawKey());
    return this.signing;
  }

  /** For the Worker, which checks the tokens of `/v1/blobs` itself. */
  async blobKey(): Promise<ArrayBuffer> {
    if (this.broken) throw new Error(this.broken);
    return this.rawKey();
  }

  private async blobUrl(t: BlobToken): Promise<string> {
    return `/v1/blobs/${await signToken(await this.key(), t)}`;
  }

  private async prepare(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const items = await batchBody(req, "objects", (v) => struct(v, { key: "string", size: "string" }));
    const device = await this.device(req);
    checkBatch(items.map((i) => i.key));
    const wanted = items.map((i) => ({ key: i.key as string, size: objectSize(i.size) }));
    const now = Date.now();
    const life = 2 * this.grant;
    type Admitted = { key: string; size: number } & ({ existing: true } | { upload: string } | { refused: number });
    let released: string[] = [];
    const admitted = this.tx((): Admitted[] | null => {
      const payer = this.writing(device, vault);
      this.budget(payer);
      released = this.release(payer);
      const active = this.one(
        "SELECT writable_until IS NULL OR writable_until>? AS active FROM storage_accounts WHERE account_id=?",
        now,
        payer,
      )!.active;
      if (!active) return null;
      return wanted.map(({ key, size }): Admitted => {
        const existing = this.one(
          "SELECT status, size_bytes, upload_id FROM storage_objects WHERE vault_id=? AND object_key=?",
          vault,
          key,
        );
        if (existing) {
          if (existing.size_bytes !== size) return { key, size, refused: 409 };
          if (existing.status === "ready") return { key, size, existing: true };
          // Under way: the same upload again, its reservation extended.
          // Whichever copy lands first stays; R2 refuses the rest.
          const id = existing.upload_id as string;
          this.sql.exec("UPDATE storage_objects SET reservation_expires_at=? WHERE upload_id=?", now + life, id);
          return { key, size, upload: id };
        }
        const fits = this.all(
          `UPDATE storage_accounts SET reserved_bytes=reserved_bytes+? WHERE account_id=?
           AND (quota_bytes IS NULL OR quota_bytes-used_bytes-reserved_bytes >= ?) RETURNING 1 AS x`,
          size,
          payer,
          size,
        ).length;
        if (fits !== 1) return { key, size, refused: 507 };
        const id = crypto.randomUUID();
        this.sql.exec(
          `INSERT INTO storage_objects(vault_id,object_key,size_bytes,upload_id,reservation_expires_at,created_at)
           VALUES (?,?,?,?,?,?)`,
          vault,
          key,
          size,
          id,
          now + life,
          now,
        );
        return { key, size, upload: id };
      });
    });
    await this.forget(released);
    if (admitted === null) fail(403);
    if (admitted!.some((a) => "upload" in a)) await this.wake(now + life);
    const until = now + this.grant;
    const objects = [];
    for (const a of admitted!) {
      if ("existing" in a) objects.push({ key: a.key, result: "existing" });
      else if ("refused" in a) objects.push({ key: a.key, result: "refused", error: a.refused });
      else {
        objects.push({
          key: a.key,
          result: "upload",
          uploadId: a.upload,
          url: await this.blobUrl({ id: a.upload, write: true, size: a.size, until }),
          method: "PUT",
          headers: { "content-length": String(a.size) },
          expiresAt: String(until),
        });
      }
    }
    return json({ objects });
  }

  private async complete(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const uploads = await batchBody(req, "uploads", (v) => struct(v, { key: "string", uploadId: "uuid" }));
    const device = await this.device(req);
    checkBatch(uploads.map((u) => u.key));
    // What each upload is.
    this.writing(device, vault);
    type Outcome = { ready: true } | { measure: number } | { landed: number } | { failed: number };
    let now = Date.now();
    const outcomes: Outcome[] = uploads.map((u) => {
      const row = this.one(
        "SELECT status, size_bytes, reservation_expires_at FROM storage_objects WHERE vault_id=? AND object_key=? AND upload_id=?",
        vault,
        u.key,
        u.uploadId,
      );
      if (row?.status === "ready") return { ready: true };
      if (row?.status === "pending" && (row.reservation_expires_at as number) > now) {
        return { measure: row.size_bytes as number };
      }
      return { failed: 404 };
    });
    // What landed in R2, a few at once.
    const wrong: string[] = [];
    const pending = outcomes.flatMap((o, i) => ("measure" in o ? [i] : []));
    for (let at = 0; at < pending.length; at += 16) {
      await Promise.all(
        pending.slice(at, at + 16).map(async (i) => {
          const size = (outcomes[i] as { measure: number }).measure;
          const head = await this.env.FILES.head(uploads[i].uploadId);
          if (head === null) outcomes[i] = { failed: 409 };
          else if (head.size === size) outcomes[i] = { landed: size };
          else {
            // Never ready: removed, so the next copy may land.
            wrong.push(uploads[i].uploadId);
            outcomes[i] = { failed: 409 };
          }
        }),
      );
    }
    await this.forget(wrong);
    if (outcomes.some((o) => "landed" in o)) {
      now = Date.now();
      this.tx(() => {
        const payer = this.writing(device, vault);
        this.budget(payer);
        uploads.forEach((u, i) => {
          const o = outcomes[i];
          if (!("landed" in o)) return;
          const row = this.one(
            "SELECT status, reservation_expires_at FROM storage_objects WHERE vault_id=? AND upload_id=?",
            vault,
            u.uploadId,
          );
          if (row?.status === "ready") {
            outcomes[i] = { ready: true };
            return;
          }
          if (row?.status !== "pending" || (row.reservation_expires_at as number) <= now) {
            outcomes[i] = { failed: 404 };
            return;
          }
          const charged = this.all(
            `UPDATE storage_accounts SET reserved_bytes=reserved_bytes-?, used_bytes=used_bytes+?
             WHERE account_id=? AND (writable_until IS NULL OR writable_until>?)
             AND (quota_bytes IS NULL OR quota_bytes-used_bytes >= ?) RETURNING 1 AS x`,
            o.landed,
            o.landed,
            payer,
            now,
            o.landed,
          ).length;
          if (charged === 1) {
            this.sql.exec(
              `UPDATE storage_objects SET status='ready', completed_at=?, reservation_expires_at=NULL
               WHERE vault_id=? AND upload_id=? AND status='pending'`,
              now,
              vault,
              u.uploadId,
            );
            outcomes[i] = { ready: true };
            return;
          }
          const writable = this.one(
            "SELECT writable_until IS NULL OR writable_until>? AS writable FROM storage_accounts WHERE account_id=?",
            now,
            payer,
          )!.writable;
          // Nothing of this request is committed.
          if (!writable) fail(403);
          outcomes[i] = { failed: 507 };
        });
      });
    }
    return json({
      uploads: uploads.map((u, i) => {
        const o = outcomes[i];
        return "ready" in o
          ? { key: u.key, result: "ready" }
          : { key: u.key, result: "failed", error: (o as { failed: number }).failed };
      }),
    });
  }

  private async download(req: Request, [rawId]: Params): Promise<Response> {
    const vault = pathUuid(rawId);
    const keys = await batchBody(req, "keys", (v) => (typeof v === "string" ? v : null));
    const reader = await this.reader(req);
    checkBatch(keys);
    this.reading(reader, vault);
    const rows = keys.map((key) =>
      this.one(
        "SELECT upload_id, size_bytes FROM storage_objects WHERE vault_id=? AND object_key=? AND status='ready'",
        vault,
        key,
      ),
    );
    for (const row of rows) {
      const size = row?.size_bytes as number;
      if (row && !(size >= 1 && size <= OBJECT_LIMIT)) fail(503);
    }
    const until = Date.now() + this.grant;
    const objects = [];
    for (const [i, key] of keys.entries()) {
      const row = rows[i];
      if (!row) {
        objects.push({ key, result: "missing" });
        continue;
      }
      const size = row.size_bytes as number;
      objects.push({
        key,
        result: "found",
        url: await this.blobUrl({ id: row.upload_id as string, write: false, size, until }),
        size: String(size),
        expiresAt: String(until),
      });
    }
    return json({ objects });
  }

  private async entries(req: Request, [rawId]: Params, url: URL): Promise<Response> {
    const vault = pathUuid(rawId);
    // serde_urlencoded into { prefix, cursor? } with deny_unknown_fields.
    let prefix: string | null = null;
    let cursor: string | null = null;
    const seen = new Set<string>();
    for (const [k, v] of new URLSearchParams(url.search)) {
      if ((k !== "prefix" && k !== "cursor") || seen.has(k)) fail(400);
      seen.add(k);
      if (k === "prefix") prefix = v;
      else cursor = v;
    }
    if (prefix === null) fail(400);
    const reader = await this.reader(req);
    const p = prefix!;
    if (
      p !== "objects/" &&
      p !== "packs/" &&
      !(p.startsWith("objects/") && p.endsWith("/") && isHex(p.slice(8, -1), 2))
    ) {
      fail(400);
    }
    const scope = `${vault}:${p}:`;
    let after = "";
    if (cursor !== null) {
      const data = base64url(cursor) ?? fail(400);
      const s = text(data!);
      const key = s !== null && s.startsWith(scope) ? s.slice(scope.length) : null;
      if (key === null || !key.startsWith(p) || !validObjectKey(key)) fail(400);
      after = key!;
    }
    this.reading(reader, vault);
    const rows = this.all(
      `SELECT object_key, size_bytes, completed_at FROM storage_objects
       WHERE vault_id=? AND status='ready' AND substr(object_key,1,length(?))=? AND object_key>?
       ORDER BY object_key LIMIT 101`,
      vault,
      p,
      p,
      after,
    );
    const next =
      rows.length > 100 ? toBase64url(new TextEncoder().encode(`${scope}${rows[99].object_key}`)) : null;
    const entries = rows.slice(0, 100).map((r) => ({
      key: r.object_key,
      size: String(r.size_bytes),
      modified: String(r.completed_at),
    }));
    return json({ entries, nextCursor: next });
  }
}
