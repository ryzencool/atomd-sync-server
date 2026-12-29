// The sync server's HTTP contract, black box: every route a client uses,
// its status codes and JSON shapes, run alike against the Rust server and
// the Worker. One server, the tests in order, each building on the last
// (as a client would): sign-in, devices, vaults, heads, objects, pairings,
// sessions ending.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { type Events, type Session, b64, b64url, call, events, get, invite, signIn, subscribe, target } from "./client";
import { GRANT_SECONDS, QUOTA } from "./setup";

const NIL = "00000000-0000-0000-0000-000000000000";
const syncDevice = (n: number) => n.toString(16).padStart(32, "0");
const wrapped = `01${"ab".repeat(72)}`;

function payload(id: string) {
  const key = { version: 1, vault: id, salt: "ab".repeat(16), passphrase: wrapped, recovery: wrapped, kdf: { m_kib: 65536, t: 3, p: 1 } };
  return { syncVaultId: id, encryptedName: b64("sealed name"), wrappedKeyFile: b64(JSON.stringify(key)) };
}

const opId = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
const publication = (op: number, expected: number, head = b64(`head ${op}`)) => ({
  expectedVersion: String(expected),
  keyEpoch: 1,
  operationId: opId(op),
  head,
});

// What the tests share, as they go.
let laptop: Session;
let laptop2: Session;
let phone: Session;
let guest: Session;
let vault: string;
const sockets: Events[] = [];
let laptopEvents: Events;
let laptop2Events: Events;
let phoneEvents: Events;
let guestEvents: Events;

afterAll(() => {
  for (const s of sockets) s.close();
});

async function watch(token: string) {
  const e = await events(token);
  sockets.push(e);
  return e;
}

describe(`the ${target.name} server`, () => {
  it("says what it is", async () => {
    const health = await get("/healthz");
    expect(health.status).toBe(200);
    expect(health.text).toBe("ok\n");
    expect((await get("/readyz")).status).toBe(204);
    const info = await get("/v1/info");
    expect(info.status).toBe(200);
    expect(info.headers.get("cache-control")).toBe("no-store");
    expect(info.json).toEqual({ service: "atomd-sync", version: expect.any(String), signIn: "code", push: [], readKeys: true });
    expect(info.text).toBe(JSON.stringify(info.json, Object.keys(info.json).sort()));
  });

  it("answers unknown routes 404 and wrong methods 405", async () => {
    expect((await get("/v1/nothing")).status).toBe(404);
    expect((await get("/v1/vaults/")).status).toBe(404);
    expect((await call("POST", "/v1/info")).status).toBe(405);
    expect((await call("PATCH", "/v1/vaults")).status).toBe(405);
    expect((await call("POST", `/v1/vaults/${NIL}/state`)).status).toBe(405);
  });
});

describe("sign-in by code", () => {
  it("refuses what is not a live code", async () => {
    const exchange = (token: string | undefined, body: unknown, query = "") =>
      call("POST", `/v1/session/exchange${query}`, { token, body });
    expect((await exchange(target.firstCode, {})).status).toBe(401); // dashes: not a bearer token
    expect((await exchange(undefined, {})).status).toBe(401);
    expect((await exchange("0000000000000000", {})).status).toBe(401);
    expect((await exchange("a".repeat(65), {})).status).toBe(401);
    const code = target.firstCode.replaceAll("-", "");
    expect((await exchange(code, {}, "?x=1")).status).toBe(400);
    expect((await exchange(code, "nope")).status).toBe(400);
    expect((await exchange(code, { x: 1 })).status).toBe(400);
    expect((await exchange(code, { device: "bad" })).status).toBe(400);
    expect((await call("POST", "/v1/session/exchange", { token: code })).status).toBe(400);
  });

  it("makes the first account with the first code, once", async () => {
    const code = target.firstCode.replaceAll("-", "");
    const res = await call("POST", "/v1/session/exchange", { token: code, body: {} });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.json).toEqual({
      accessToken: expect.stringMatching(/^[0-9a-f]{64}$/),
      refreshToken: expect.stringMatching(/^[0-9a-f]{64}$/),
      expiresIn: 3600,
      refreshExpiresIn: 30 * 86400,
    });
    expect(res.json.accessToken).not.toBe(res.json.refreshToken);
    expect((await call("POST", "/v1/session/exchange", { token: code, body: {} })).status).toBe(401);
    const me = await get("/v1/session", res.json.accessToken);
    expect(me.status).toBe(200);
    expect(Object.keys(me.json).sort()).toEqual(["accountId", "deviceId"]);
    laptop = { access: res.json.accessToken, refresh: res.json.refreshToken, account: me.json.accountId, device: me.json.deviceId };
  });

  it("knows the session only by its access token", async () => {
    expect((await get("/v1/session?accountId=x", laptop.access)).status).toBe(400);
    expect((await get("/v1/session?", laptop.access)).status).toBe(400);
    expect((await get("/v1/session")).status).toBe(401);
    expect((await get("/v1/session", "bad")).status).toBe(401);
    expect((await get("/v1/session", laptop.refresh)).status).toBe(401);
  });

  it("lets a device make a code for another", async () => {
    const made = await call("POST", "/v1/session/codes", { token: laptop.access });
    expect(made.status).toBe(200);
    expect(made.headers.get("cache-control")).toBe("no-store");
    expect(made.json).toEqual({
      id: expect.stringMatching(/^[0-9a-f]{64}$/),
      code: expect.stringMatching(/^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/),
      expiresIn: 600,
    });
    const at = `/v1/session/codes/${made.json.id}`;
    const live = await get(at, laptop.access);
    expect(live.status).toBe(200);
    expect(live.json).toEqual({ state: "live", expiresIn: expect.any(Number), vault: null });
    expect(live.json.expiresIn).toBeGreaterThanOrEqual(590);
    expect(live.json.expiresIn).toBeLessThanOrEqual(600);
    // Typed in lowercase: the same code.
    phone = await signIn(made.json.code.toLowerCase());
    expect(phone.account).toBe(laptop.account);
    expect(phone.device).not.toBe(laptop.device);
    expect((await get(at, laptop.access)).json.state).toBe("used");
    expect((await call("DELETE", at, { token: laptop.access })).status).toBe(204);
    expect((await get(at, laptop.access)).json.state).toBe("used");
  });

  it("takes back a code not used yet", async () => {
    const made = await call("POST", "/v1/session/codes", { token: laptop.access, body: {} });
    const at = `/v1/session/codes/${made.json.id}`;
    expect((await call("DELETE", at, { token: laptop.access })).status).toBe(204);
    expect((await get(at, laptop.access)).status).toBe(404);
    const spent = await call("POST", "/v1/session/exchange", { token: made.json.code.replaceAll("-", ""), body: {} });
    expect(spent.status).toBe(401);
    expect((await get("/v1/session/codes/NOT-AN-ID", laptop.access)).status).toBe(404);
    expect((await get(`/v1/session/codes/${made.json.id.toUpperCase()}`, laptop.access)).status).toBe(404);
    expect((await get(`${at}?x=1`, laptop.access)).status).toBe(400);
    expect((await get(at)).status).toBe(401);
  });

  it("refuses malformed code requests and too many live codes", async () => {
    const make = (body?: unknown, query = "", token = laptop.access) =>
      call("POST", `/v1/session/codes${query}`, { token, body });
    expect((await make({ for: 1 })).status).toBe(400);
    expect((await make("nope")).status).toBe(400);
    expect((await make({ vault: "bad" })).status).toBe(400);
    expect((await make({}, "?x")).status).toBe(400);
    expect((await make({}, "", "bad")).status).toBe(401);
    expect((await make({ vault: "00000000-0000-4000-8000-000000000000" })).status).toBe(404);
    const ids: string[] = [];
    for (let i = 0; i < 5; i++) {
      const r = await make({});
      expect(r.status).toBe(200);
      ids.push(r.json.id);
    }
    expect((await make({})).status).toBe(429);
    for (const id of ids) {
      expect((await call("DELETE", `/v1/session/codes/${id}`, { token: laptop.access })).status).toBe(204);
    }
  });

  it("keeps an installation signed in again", async () => {
    const made = await call("POST", "/v1/session/codes", { token: phone.access, body: {} });
    laptop2 = await signIn(made.json.code, laptop.device);
    expect(laptop2.device).toBe(laptop.device);
    expect(laptop2.access).not.toBe(laptop.access);
    // Another account's installation is not taken over.
    guest = await signIn(await invite(), laptop.device);
    expect(guest.account).not.toBe(laptop.account);
    expect(guest.device).not.toBe(laptop.device);
  });

  it("lists the account's installations", async () => {
    const list = await get("/v1/devices", phone.access);
    expect(list.status).toBe(200);
    expect(list.json.accountId).toBe(laptop.account);
    expect(list.json.devices).toHaveLength(2);
    expect(list.json.devices[0]).toEqual({ deviceId: phone.device, createdAtMs: expect.any(String), current: true, syncDevices: [] });
    expect(list.json.devices[1]).toMatchObject({ deviceId: laptop.device, current: false, syncDevices: [] });
    expect(Number(list.json.devices[0].createdAtMs)).toBeGreaterThan(1.7e12);
    const own = await get("/v1/devices", guest.access);
    expect(own.json.devices).toEqual([expect.objectContaining({ deviceId: guest.device, current: true })]);
    expect((await get("/v1/devices?accountId=x", laptop.access)).status).toBe(400);
    expect((await get("/v1/devices", "bad")).status).toBe(401);
  });

  it("tells the account's storage", async () => {
    const res = await get("/v1/storage", laptop.access);
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      accountId: laptop.account,
      storage: { quotaBytes: String(QUOTA), usedBytes: "0", reservedBytes: "0", writableUntilMs: null, expired: false },
    });
    expect((await get("/v1/storage?accountId=x", laptop.access)).status).toBe(400);
    expect((await get("/v1/storage", "bad")).status).toBe(401);
  });
});

describe("events", () => {
  it("refuses an upgrade without a session, with a query, or without upgrading", async () => {
    expect(await subscribe("bad")).toBe(401);
    expect(await subscribe(laptop.access, "?token=x")).toBe(400);
    expect((await get("/v1/events", laptop.access)).status).toBe(400);
  });

  it("opens for each signed-in device", async () => {
    laptopEvents = await watch(laptop.access);
    laptop2Events = await watch(laptop2.access);
    phoneEvents = await watch(phone.access);
    guestEvents = await watch(guest.access);
  });

  it.skipIf(target.name === "worker")("pings at once (the Rust server; Workers cannot send a ping)", async () => {
    const e = await watch(phone.access);
    await new Promise((r) => setTimeout(r, 300));
    expect(e.pings).toBeGreaterThan(0);
    e.close();
  });

  // The app pings every 25 s and reconnects after 60 s without an answer:
  // answered at once, and after the socket sat idle (a Durable Object
  // hibernates by then).
  it("answers the app's pings, idle or not", async () => {
    const e = await watch(phone.access);
    expect(await e.pong()).toBe(true);
    await new Promise((r) => setTimeout(r, 12_000));
    expect(await e.pong()).toBe(true);
    e.close();
  }, 20_000);
});

describe("vaults", () => {
  const id = "01".repeat(16);

  it("refuses a malformed vault", async () => {
    const create = (body: unknown, headers?: Record<string, string>) =>
      call("POST", "/v1/vaults", { token: laptop.access, body, headers });
    expect((await create(JSON.stringify(payload(id)), {})).status).toBe(415);
    expect((await create("{", { "content-type": "application/json" })).status).toBe(400);
    expect((await create({ syncVaultId: id })).status).toBe(422);
    expect((await create({ ...payload(id), extra: 1 })).status).toBe(422);
    expect((await create({ ...payload(id), encryptedName: 5 })).status).toBe(422);
    expect((await create(payload("AB".repeat(16)))).status).toBe(400);
    expect((await create({ ...payload(id), encryptedName: "%%%" })).status).toBe(400);
    expect((await create({ ...payload(id), encryptedName: "" })).status).toBe(400);
    expect((await create({ ...payload(id), wrappedKeyFile: payload("02".repeat(16)).wrappedKeyFile })).status).toBe(400);
    expect((await create({ ...payload(id), wrappedKeyFile: b64(JSON.stringify({ version: 2, vault: id })) })).status).toBe(400);
    expect((await create({ ...payload(id), pad: "x".repeat(40000) })).status).toBe(413);
    expect((await call("POST", "/v1/vaults", { token: "bad", body: payload(id) })).status).toBe(401);
  });

  it("makes a vault, once per account", async () => {
    const res = await call("POST", "/v1/vaults", { token: laptop.access, body: payload(id) });
    expect(res.status).toBe(201);
    expect(res.json).toEqual({ id: expect.stringMatching(/^[0-9a-f-]{36}$/), revision: "1" });
    vault = res.json.id;
    expect((await call("POST", "/v1/vaults", { token: phone.access, body: payload(id) })).status).toBe(409);
  });

  it("wakes the account's devices, and no one else", async () => {
    for (const e of [laptopEvents, laptop2Events, phoneEvents]) {
      expect(await e.event()).toEqual({ type: "vault.changed", vaultId: vault, revision: "1" });
    }
    expect(await guestEvents.quiet()).toBe(true);
  });

  it("lists the member's vaults", async () => {
    const list = await get("/v1/vaults", phone.access);
    expect(list.status).toBe(200);
    expect(list.json).toEqual({
      vaults: [{ id: vault, syncVaultId: id, encryptedName: b64("sealed name"), region: "local", role: "owner", revision: "1" }],
    });
    const none = await get("/v1/vaults", guest.access);
    expect(none.text).toBe('{"vaults":[]}');
    expect((await get("/v1/vaults", "bad")).status).toBe(401);
  });

  it("serves the vault's records to its members", async () => {
    const record = (key: string, token = phone.access, v = vault) => get(`/v1/vaults/${v}/records/${b64url(key)}`, token);
    const keyFile = await record("keys/vault.key");
    expect(keyFile.status).toBe(200);
    expect(keyFile.headers.get("content-type")).toBe("application/octet-stream");
    expect(Buffer.from(keyFile.bytes).toString("base64")).toBe(payload(id).wrappedKeyFile);
    expect((await record("format")).text).toBe(`{"atomd-sync":2,"vault":"${id}"}`);
    expect((await record("gc/epoch")).status).toBe(404);
    expect((await record("heads/moved")).status).toBe(404);
    expect((await record("keys/vault.key", guest.access)).status).toBe(404);
    expect((await record("keys/vault.key", "bad")).status).toBe(401);
    expect((await get(`/v1/vaults/${vault}/records/a=`, phone.access)).status).toBe(400);
    expect((await record("format", phone.access, "not-a-uuid")).status).toBe(400);
    expect((await record("format", phone.access, vault.replaceAll("-", ""))).status).toBe(200);
  });

  it("takes a new key file from a writer", async () => {
    const at = `/v1/vaults/${vault}/records/${b64url("keys/vault.key")}`;
    const key = JSON.stringify({ version: 2, vault: id, recovery: `01${"cd".repeat(72)}` });
    expect((await call("PUT", at, { token: laptop.access, body: new TextEncoder().encode(key) })).status).toBe(204);
    expect((await get(at, phone.access)).text).toBe(key);
    const other = JSON.stringify({ version: 2, vault: "02".repeat(16), recovery: `01${"cd".repeat(72)}` });
    expect((await call("PUT", at, { token: laptop.access, body: other })).status).toBe(400);
    expect((await call("PUT", at, { token: guest.access, body: key })).status).toBe(404);
    expect((await call("PUT", `/v1/vaults/${vault}/records/${b64url("format")}`, { token: laptop.access, body: key })).status).toBe(400);
    expect(await laptopEvents.quiet()).toBe(true);
  });

  it("names the vault a device's code was made for", async () => {
    const made = await call("POST", "/v1/session/codes", { token: laptop.access, body: { vault } });
    expect(made.status).toBe(200);
    const at = `/v1/session/codes/${made.json.id}`;
    expect((await get(at, laptop.access)).json.vault).toBe(vault);
    const tablet = await signIn(made.json.code);
    expect((await get(at, tablet.access)).json).toEqual({ state: "used", expiresIn: expect.any(Number), vault });
    expect((await get(at, guest.access)).status).toBe(404);
    expect((await call("DELETE", `/v1/devices/${tablet.device}`, { token: laptop.access })).status).toBe(204);
    expect((await get("/v1/session", tablet.access)).status).toBe(401);
  });
});

describe("heads", () => {
  const register = (token: string, n: number, body: unknown = { record: b64(`record ${n} ${token.slice(0, 4)}`) }) =>
    call("PUT", `/v1/vaults/${vault}/devices/${syncDevice(n)}`, { token, body });
  const publish = (token: string, n: number, body: unknown) =>
    call("PUT", `/v1/vaults/${vault}/heads/${syncDevice(n)}`, { token, body });
  let winner: ReturnType<typeof publication>;
  let tag: string;

  it("binds a vault device to the installation that registers it", async () => {
    expect((await publish(laptop.access, 1, publication(1, 0))).status).toBe(409);
    expect((await register(guest.access, 1)).status).toBe(404);
    const body = { record: b64("laptop record") };
    for (let i = 0; i < 2; i++) {
      const res = await register(laptop.access, 1, body);
      expect(res.status).toBe(200);
      expect(res.json).toEqual({ version: "0", revision: "2" });
    }
    expect((await register(laptop2.access, 1, body)).json).toEqual({ version: "0", revision: "2" });
    expect((await register(phone.access, 1)).status).toBe(409);
    expect((await publish(phone.access, 1, publication(1, 0))).status).toBe(409);
    expect((await call("PUT", `/v1/vaults/${vault}/devices/${"AB".repeat(16)}`, { token: laptop.access, body })).status).toBe(400);
    expect((await call("PUT", `/v1/vaults/${vault}/devices/abc`, { token: laptop.access, body })).status).toBe(400);
    expect((await register(laptop.access, 1, { record: "%%" })).status).toBe(400);
    expect((await register(laptop.access, 1, { record: b64("x"), more: 1 })).status).toBe(422);
    expect((await register("bad", 1)).status).toBe(401);
  });

  it("gives the vault's state, with an ETag", async () => {
    const state = await get(`/v1/vaults/${vault}/state`, phone.access);
    expect(state.status).toBe(200);
    expect(state.json).toEqual({
      revision: "2",
      keyEpoch: 1,
      heads: [],
      devices: [{ syncDeviceId: syncDevice(1), record: b64("laptop record") }],
      removed: [],
      moved: null,
    });
    tag = state.headers.get("etag")!;
    expect(tag).toBe(`"${vault}:2"`);
    for (const match of [tag, `W/${tag}`, "*", `"x", ${tag}`]) {
      const again = await get(`/v1/vaults/${vault}/state`, laptop.access, { "if-none-match": match });
      expect(again.status).toBe(304);
      expect(again.headers.get("etag")).toBe(tag);
      expect(again.bytes.length).toBe(0);
    }
    expect((await get(`/v1/vaults/${vault}/state`, guest.access, { "if-none-match": tag })).status).toBe(404);
    expect((await get(`/v1/vaults/${vault}/state`, "bad", { "if-none-match": tag })).status).toBe(401);
    expect((await get(`/v1/vaults/${NIL}/state`, phone.access)).status).toBe(404);
  });

  it("publishes one head per expected version", async () => {
    const a = publication(1, 0);
    const b = publication(2, 0);
    const [ra, rb] = await Promise.all([publish(laptop.access, 1, a), publish(laptop.access, 1, b)]);
    const [won, lost] = ra.status === 200 ? [ra, rb] : [rb, ra];
    winner = ra.status === 200 ? a : b;
    expect(won.json).toEqual({ version: "1", revision: "3" });
    expect(lost.status).toBe(409);
    // The same operation again: the same answer.
    expect((await publish(laptop.access, 1, winner)).json).toEqual({ version: "1", revision: "3" });
    expect((await publish(laptop.access, 1, { ...winner, head: "AQ==" })).status).toBe(409);
    expect((await publish(laptop.access, 1, { ...publication(3, 1), keyEpoch: 2 })).status).toBe(409);
    expect((await publish(laptop.access, 1, publication(3, 0))).status).toBe(409);
  });

  it("refuses a malformed publication", async () => {
    for (const expectedVersion of ["01", "+1", "-1", "x", "9223372036854775807"]) {
      expect((await publish(laptop.access, 1, { ...publication(3, 1), expectedVersion })).status).toBe(400);
    }
    expect((await publish(laptop.access, 1, { ...publication(3, 1), operationId: NIL })).status).toBe(400);
    expect((await publish(laptop.access, 1, { ...publication(3, 1), operationId: "bad" })).status).toBe(422);
    expect((await publish(laptop.access, 1, { ...publication(3, 1), keyEpoch: "1" })).status).toBe(422);
    expect((await publish(laptop.access, 1, { ...publication(3, 1), head: "" })).status).toBe(400);
  });

  it("shows the head to the vault's devices", async () => {
    const state = await get(`/v1/vaults/${vault}/state`, phone.access, { "if-none-match": tag });
    expect(state.status).toBe(200);
    expect(state.headers.get("etag")).not.toBe(tag);
    expect(state.json.revision).toBe("3");
    expect(state.json.heads).toEqual([{ syncDeviceId: syncDevice(1), head: winner.head, version: "1", keyEpoch: 1 }]);
    const list = await get("/v1/devices", phone.access);
    const runs = Object.fromEntries(list.json.devices.map((d: any) => [d.deviceId, d.syncDevices]));
    expect(runs).toEqual({ [phone.device]: [], [laptop.device]: [syncDevice(1)] });
  });

  it("publishes heads of two devices at once", async () => {
    expect((await register(phone.access, 2)).json.revision).toBe("4");
    const [left, right] = await Promise.all([
      publish(laptop.access, 1, publication(3, 1)),
      publish(phone.access, 2, publication(4, 0)),
    ]);
    expect([left.status, right.status]).toEqual([200, 200]);
    expect(left.json.revision).not.toBe(right.json.revision);
    expect((await publish(laptop.access, 1, winner)).status).toBe(409);
    expect((await publish(laptop.access, 1, publication(3, 1))).json).toEqual({ version: "2", revision: "6" });
    const state = await get(`/v1/vaults/${vault}/state`, laptop.access);
    expect(state.json.heads.map((h: any) => h.syncDeviceId)).toEqual([syncDevice(1), syncDevice(2)]);
  });

  it("woke the devices once per change", async () => {
    for (const e of [laptopEvents, phoneEvents]) {
      const seen = [];
      for (let i = 0; i < 5; i++) seen.push(Number((await e.event()).revision));
      expect(seen.sort()).toEqual([2, 3, 4, 5, 6]);
      expect(await e.quiet()).toBe(true);
    }
    for (let i = 0; i < 5; i++) await laptop2Events.event();
    expect(await guestEvents.quiet()).toBe(true);
  });

  it("keeps the note that the vault moved", async () => {
    const moved = `/v1/vaults/${vault}/moved`;
    const put = await call("PUT", moved, { token: laptop.access, body: new TextEncoder().encode("sealed") });
    expect(put.status).toBe(200);
    expect(put.json).toEqual({ revision: "7", version: "0" });
    expect(await phoneEvents.event()).toMatchObject({ type: "vault.changed", revision: "7" });
    expect((await get(`/v1/vaults/${vault}/state`, phone.access)).json.moved).toBe(b64("sealed"));
    expect((await call("DELETE", moved, { token: laptop.access })).json).toEqual({ revision: "8", version: "0" });
    expect((await call("DELETE", moved, { token: laptop.access })).json).toEqual({ revision: "8", version: "0" });
    expect((await get(`/v1/vaults/${vault}/state`, phone.access)).json.moved).toBeNull();
    expect((await call("PUT", moved, { token: laptop.access, body: new Uint8Array() })).status).toBe(400);
    expect((await call("PUT", moved, { token: guest.access, body: "x" })).status).toBe(404);
    expect((await phoneEvents.event()).revision).toBe("8");
    for (const e of [laptopEvents, laptop2Events]) {
      expect((await e.event()).revision).toBe("7");
      expect((await e.event()).revision).toBe("8");
    }
  });

  it("keeps the mark that a device was removed: the first one stands", async () => {
    const bytes = (text: string) => new TextEncoder().encode(text);
    // A device that never wrote here: a moved vault brings such marks.
    const device = syncDevice(0xab);
    const at = (id: string) => `/v1/vaults/${vault}/devices/${id}/removed`;
    const put = (id: string, token: string, body: Uint8Array) => call("PUT", at(id), { token, body });
    const before = (await get(`/v1/vaults/${vault}/state`, laptop.access)).json;
    for (const [token, body] of [[laptop.access, "first"], [laptop.access, "first"], [phone.access, "second"]]) {
      const res = await put(device, token!, bytes(body!));
      expect(res.status).toBe(200);
      expect(res.json).toEqual({ revision: "9", version: "0" });
    }
    const after = (await get(`/v1/vaults/${vault}/state`, phone.access)).json;
    expect(after).toEqual({ ...before, revision: "9", removed: [{ syncDeviceId: device, record: b64("first") }] });
    expect((await put(device, laptop.access, new Uint8Array())).status).toBe(400);
    expect((await put(device, laptop.access, new Uint8Array(16385))).status).toBe(400);
    expect((await put("AB".repeat(16), laptop.access, bytes("x"))).status).toBe(400);
    expect((await put("abc", laptop.access, bytes("x"))).status).toBe(400);
    expect((await put(device, "bad", bytes("x"))).status).toBe(401);
    expect((await put(device, guest.access, bytes("x"))).status).toBe(404);
    for (const e of [laptopEvents, laptop2Events, phoneEvents]) expect((await e.event()).revision).toBe("9");
  });
});

describe("objects", () => {
  const at = (step: string, v = vault) => `/v1/vaults/${v}/objects/${step}`;
  const prepare = (token: string, objects: unknown) => call("POST", at("prepare"), { token, body: { objects } });
  const complete = (token: string, uploads: unknown) => call("POST", at("complete"), { token, body: { uploads } });
  const download = (token: string, keys: unknown) => call("POST", at("download"), { token, body: { keys } });
  const fill = (n: number, byte: number) => new Uint8Array(n).fill(byte);
  const key = `objects/ab/${"1".repeat(62)}`;
  const pack = `packs/${"e".repeat(32)}`;
  const storage = async () => (await get("/v1/storage", laptop.access)).json.storage;
  let used = 0;

  /**
   * Sends to a URL the server handed out, as the app does: its method, its
   * headers and nothing else; never the session's token.
   */
  async function send(method: string, url: string, headers: Record<string, string> = {}, body?: Uint8Array) {
    const sent = { ...headers };
    // fetch sets the length itself; it must be the one the grant names.
    if (body !== undefined && sent["content-length"] !== undefined) {
      expect(sent["content-length"]).toBe(String(body.length));
      delete sent["content-length"];
    }
    expect(Object.keys(sent).map((h) => h.toLowerCase())).not.toContain("authorization");
    const res = await fetch(new URL(url, `${target.base}/`), { method, headers: sent, body });
    return { status: res.status, bytes: new Uint8Array(await res.arrayBuffer()) };
  }
  const upload = (grant: any, body: Uint8Array) => send(grant.method, grant.url, grant.headers, body);

  /** Prepares, uploads and completes objects: each one's outcome. */
  async function store(token: string, items: [string, Uint8Array][]): Promise<string[]> {
    const ready = await prepare(
      token,
      items.map(([k, b]) => ({ key: k, size: String(b.length) })),
    );
    expect(ready.status).toBe(200);
    const grants = ready.json.objects;
    const sent = await Promise.all(
      grants.map((g: any, i: number) => (g.result === "upload" ? upload(g, items[i][1]) : null)),
    );
    for (const s of sent) if (s) expect(s.status).toBe(201);
    const uploads = grants.filter((g: any) => g.result === "upload");
    if (uploads.length > 0) {
      const done = await complete(
        token,
        uploads.map((g: any) => ({ key: g.key, uploadId: g.uploadId })),
      );
      expect(done.status).toBe(200);
      expect(done.json.uploads.every((u: any) => u.result === "ready")).toBe(true);
    }
    return grants.map((g: any) => (g.result === "refused" ? String(g.error) : g.result));
  }

  async function fetchObject(token: string, k: string) {
    const res = await download(token, [k]);
    expect(res.status).toBe(200);
    const found = res.json.objects[0];
    if (found.result !== "found") return null;
    const got = await send("GET", found.url);
    expect(got.status).toBe(200);
    expect(got.bytes.length).toBe(Number(found.size));
    return got.bytes;
  }

  it("refuses malformed batches, bad keys, and outsiders", async () => {
    const one = { key, size: "1" };
    expect((await prepare(laptop.access, [])).status).toBe(400);
    const many = Array.from({ length: 513 }, (_, n) => ({ key: `objects/cd/${n.toString(16).padStart(62, "0")}`, size: "1" }));
    expect((await prepare(laptop.access, many)).status).toBe(400);
    expect((await prepare(laptop.access, [one, one])).status).toBe(400);
    for (const k of ["../outside", "heads/moved", "objects/ab/cd", "packs/123.idx", `objects/AB/${"1".repeat(62)}`]) {
      expect((await prepare(laptop.access, [{ key: k, size: "1" }])).status).toBe(400);
    }
    for (const size of ["0", "+1", "", "-1", "1.0"]) {
      expect((await prepare(laptop.access, [{ key, size }])).status).toBe(400);
    }
    expect((await prepare(laptop.access, [{ key, size: String((8 << 20) + 1) }])).status).toBe(413);
    expect((await prepare(laptop.access, [{ key, size: 1 }])).status).toBe(422);
    expect((await prepare(laptop.access, [{ ...one, extra: 1 }])).status).toBe(422);
    expect((await call("POST", at("prepare"), { token: laptop.access, body: { objects: [one], extra: 1 } })).status).toBe(422);
    expect((await call("POST", at("prepare"), { token: laptop.access, body: JSON.stringify({ objects: [one] }) })).status).toBe(415);
    expect((await call("POST", at("prepare"), { token: laptop.access, body: { objects: [one], pad: "x".repeat(140_000) } })).status).toBe(413);
    expect((await complete(laptop.access, [{ key, uploadId: NIL }, { key, uploadId: NIL }])).status).toBe(400);
    expect((await download(laptop.access, [key, key])).status).toBe(400);
    expect((await download(laptop.access, ["../outside"])).status).toBe(400);
    expect((await prepare("bad", [one])).status).toBe(401);
    expect((await prepare(guest.access, [one])).status).toBe(404);
    expect((await download(guest.access, [key])).status).toBe(404);
    expect((await complete(guest.access, [{ key, uploadId: NIL }])).status).toBe(404);
    expect((await call("POST", at("prepare", "nope"), { token: laptop.access, body: { objects: [one] } })).status).toBe(400);
    expect((await call("GET", at("prepare"), { token: laptop.access })).status).toBe(405);
    // The old routes that carried the bytes are gone.
    expect((await call("PUT", at(b64url(key)), { token: laptop.access, body: fill(1, 1) })).status).toBe(404);
    expect((await call("PUT", "/v1/blobs/nope", { body: fill(1, 1) })).status).toBe(403);
    expect((await get("/v1/blobs/nope")).status).toBe(403);
    expect((await storage()).reservedBytes).toBe("0");
  });

  it("hands out an upload URL that takes the bytes once, without the session's token", async () => {
    const first = await prepare(laptop.access, [{ key, size: "300" }]);
    expect(first.status).toBe(200);
    const grant = first.json.objects[0];
    expect(grant).toEqual({
      key,
      result: "upload",
      uploadId: expect.stringMatching(/^[0-9a-f-]{36}$/),
      url: expect.any(String),
      method: "PUT",
      headers: expect.objectContaining({ "content-length": "300" }),
      expiresAt: expect.stringMatching(/^\d+$/),
    });
    const left = Number(grant.expiresAt) - Date.now();
    expect(left).toBeGreaterThan(0);
    expect(left).toBeLessThanOrEqual(GRANT_SECONDS * 1000 + 1000);
    expect((await storage()).reservedBytes).toBe("300");
    // Another device wanting the same object shares the upload under way.
    const again = await prepare(phone.access, [{ key, size: "300" }]);
    expect(again.json.objects[0]).toMatchObject({ result: "upload", uploadId: grant.uploadId });
    expect((await prepare(phone.access, [{ key, size: "299" }])).json.objects).toEqual([{ key, result: "refused", error: 409 }]);
    expect((await storage()).reservedBytes).toBe("300");

    // Done before the bytes arrive: refused, and the reservation stays.
    expect((await complete(laptop.access, [{ key, uploadId: grant.uploadId }])).json.uploads).toEqual([
      { key, result: "failed", error: 409 },
    ]);
    expect((await storage()).reservedBytes).toBe("300");

    // The wrong length is refused; the grant still takes the right one.
    const short = await fetch(new URL(grant.url, `${target.base}/`), { method: "PUT", body: fill(299, 0xff) });
    expect([400, 403]).toContain(short.status);
    expect((await upload(grant, fill(300, 0xff))).status).toBe(201);
    expect((await upload(again.json.objects[0], fill(300, 0))).status).toBe(412);

    // Done twice, from either device: counted once.
    for (const token of [laptop.access, phone.access]) {
      expect((await complete(token, [{ key, uploadId: grant.uploadId }])).json.uploads).toEqual([{ key, result: "ready" }]);
    }
    used += 300;
    expect(await storage()).toMatchObject({ usedBytes: String(used), reservedBytes: "0" });
    expect((await complete(laptop.access, [{ key, uploadId: NIL }])).json.uploads).toEqual([
      { key, result: "failed", error: 404 },
    ]);

    // Stored: there to prepare, and not to overwrite.
    expect((await prepare(phone.access, [{ key, size: "300" }])).json.objects).toEqual([{ key, result: "existing" }]);
    expect((await prepare(phone.access, [{ key, size: "301" }])).json.objects).toEqual([{ key, result: "refused", error: 409 }]);
    expect((await upload(grant, fill(300, 0))).status).toBe(412);
  });

  it("hands out download URLs to members", async () => {
    const res = await download(phone.access, [key, pack]);
    expect(res.status).toBe(200);
    expect(res.json.objects).toEqual([
      { key, result: "found", url: expect.any(String), size: "300", expiresAt: expect.stringMatching(/^\d+$/) },
      { key: pack, result: "missing" },
    ]);
    const url = res.json.objects[0].url;
    const back = await send("GET", url);
    expect(back.status).toBe(200);
    expect(back.bytes).toEqual(fill(300, 0xff));
    // A download URL uploads nothing.
    expect((await send("PUT", url, {}, fill(300, 1))).status).toBe(403);
    expect(await fetchObject(phone.access, key)).toEqual(fill(300, 0xff));
  });

  it(
    "lets a grant run out, and its reservation with it",
    async () => {
      const late = `packs/${"d".repeat(32)}`;
      const ready = await prepare(laptop.access, [{ key: late, size: "1000" }]);
      const grant = ready.json.objects[0];
      expect(grant.result).toBe("upload");
      expect((await storage()).reservedBytes).toBe("1000");
      await new Promise((r) => setTimeout(r, GRANT_SECONDS * 1000 + 1500));
      expect((await upload(grant, fill(1000, 7))).status).toBe(403);
      // The sweeper hands the reservation back once it lapses too.
      const until = Date.now() + 4 * GRANT_SECONDS * 1000 + 5000;
      while ((await storage()).reservedBytes !== "0" && Date.now() < until) {
        await new Promise((r) => setTimeout(r, 250));
      }
      expect((await storage()).reservedBytes).toBe("0");
      expect((await complete(laptop.access, [{ key: late, uploadId: grant.uploadId }])).json.uploads).toEqual([
        { key: late, result: "failed", error: 404 },
      ]);
      expect((await download(phone.access, [late])).json.objects).toEqual([{ key: late, result: "missing" }]);
    },
    6 * GRANT_SECONDS * 1000 + 15_000,
  );

  it("lists what is stored, in key order", async () => {
    expect(await store(laptop.access, [[pack, fill(500, 3)], [`${pack}.idx`, fill(50, 4)]])).toEqual(["upload", "upload"]);
    used += 550;
    const list = await get(`/v1/vaults/${vault}/entries?prefix=packs/`, phone.access);
    expect(list.status).toBe(200);
    expect(list.json.nextCursor).toBeNull();
    expect(list.json.entries).toEqual([
      { key: pack, size: "500", modified: expect.any(String) },
      { key: `${pack}.idx`, size: "50", modified: expect.any(String) },
    ]);
    expect(Number(list.json.entries[0].modified)).toBeGreaterThan(1.7e12);
    const exact = await get(`/v1/vaults/${vault}/entries?prefix=${encodeURIComponent("objects/ab/")}`, phone.access);
    expect(exact.json.entries.map((e: any) => e.key)).toEqual([key]);
    expect(await storage()).toMatchObject({ usedBytes: String(used), reservedBytes: "0" });
  });

  it("refuses malformed listings", async () => {
    const list = (q: string, token = phone.access) => get(`/v1/vaults/${vault}/entries${q}`, token);
    expect((await list("")).status).toBe(400);
    expect((await list("?prefix=heads/")).status).toBe(400);
    expect((await list("?prefix=objects/zz/")).status).toBe(400);
    expect((await list("?prefix=packs/&x=1")).status).toBe(400);
    expect((await list("?prefix=packs/&prefix=packs/")).status).toBe(400);
    expect((await list("?prefix=packs/&cursor=%%")).status).toBe(400);
    expect((await list(`?prefix=packs/&cursor=${b64url("elsewhere")}`)).status).toBe(400);
    expect((await list("?prefix=packs/", guest.access)).status).toBe(404);
    expect((await list("?prefix=packs/", "bad")).status).toBe(401);
  });

  it("pages a long listing", async () => {
    const items: [string, Uint8Array][] = Array.from({ length: 101 }, (_, n) => [
      `objects/cd/${n.toString(16).padStart(62, "0")}`,
      fill(1, n),
    ]);
    expect(await store(laptop.access, items)).toEqual(items.map(() => "upload"));
    used += 101;
    const first = await get(`/v1/vaults/${vault}/entries?prefix=objects/cd/`, phone.access);
    expect(first.json.entries).toHaveLength(100);
    const cursor = first.json.nextCursor;
    expect(cursor).toEqual(expect.any(String));
    const second = await get(`/v1/vaults/${vault}/entries?prefix=objects/cd/&cursor=${cursor}`, phone.access);
    expect(second.json).toEqual({
      entries: [{ key: `objects/cd/${(100).toString(16).padStart(62, "0")}`, size: "1", modified: expect.any(String) }],
      nextCursor: null,
    });
    expect((await get(`/v1/vaults/${vault}/entries?prefix=packs/&cursor=${cursor}`, phone.access)).status).toBe(400);
    const all = await get(`/v1/vaults/${vault}/entries?prefix=objects/`, phone.access);
    expect(all.json.entries[0].key).toBe(key);
  });

  it("stores up to the quota, and no more", async () => {
    const left = QUOTA - used;
    const a = `packs/${"a".repeat(32)}`;
    const b = `packs/${"b".repeat(32)}`;
    expect(await store(laptop.access, [[a, fill(left + 1, 9)]])).toEqual(["507"]);
    expect((await storage()).reservedBytes).toBe("0");
    expect(await store(laptop.access, [[a, fill(left, 9)], [b, fill(1, 9)]])).toEqual(["upload", "507"]);
    expect(await fetchObject(phone.access, a)).toEqual(fill(left, 9));
    expect((await get("/v1/storage", phone.access)).json.storage).toEqual({
      quotaBytes: String(QUOTA),
      usedBytes: String(QUOTA),
      reservedBytes: "0",
      writableUntilMs: null,
      expired: false,
    });
    // A full account makes no more vaults, but still publishes heads.
    expect((await call("POST", "/v1/vaults", { token: laptop.access, body: payload("03".repeat(16)) })).status).toBe(507);
    expect((await call("PUT", `/v1/vaults/${vault}/moved`, { token: laptop.access, body: "x" })).status).toBe(200);
    expect((await call("DELETE", `/v1/vaults/${vault}/moved`, { token: laptop.access })).status).toBe(200);
    for (const e of [laptopEvents, laptop2Events, phoneEvents]) {
      expect((await e.event()).revision).toBe("10");
      expect((await e.event()).revision).toBe("11");
    }
  });

  it("does not wake anyone for objects alone", async () => {
    expect(await phoneEvents.quiet()).toBe(true);
  });
});

describe("read keys", () => {
  const at = (v = vault) => `/v1/vaults/${v}/read-keys`;
  const make = (body: unknown, token = laptop.access, v = vault) => call("POST", at(v), { token, body });
  const drop = (id: string, token = laptop.access, v = vault) => call("DELETE", `${at(v)}/${id}`, { token });
  const list = async () => (await get(at(), phone.access)).json.keys;
  const object = `objects/ab/${"1".repeat(62)}`;
  const record = b64url("keys/vault.key");
  const reads = async (token: string, v = vault) => [
    (await get(`/v1/vaults/${v}/state`, token)).status,
    (await get(`/v1/vaults/${v}/records/${record}`, token)).status,
    (await get(`/v1/vaults/${v}/entries?prefix=packs/`, token)).status,
    (await call("POST", `/v1/vaults/${v}/objects/download`, { token, body: { keys: [object] } })).status,
  ];
  const all = (status: number) => [status, status, status, status];
  let id: string;
  let key: string;

  it("makes one, shown once", async () => {
    expect((await get(at(), laptop.access)).text).toBe('{"keys":[]}');
    const made = await make({ name: " \u3000AI\u0085 " });
    expect(made.status).toBe(201);
    expect(made.headers.get("cache-control")).toBe("no-store");
    expect(made.json).toEqual({
      id: expect.stringMatching(/^[0-9a-f-]{36}$/),
      key: expect.stringMatching(/^atr_[0-9a-f]{64}$/),
      name: "AI",
      createdAt: expect.stringMatching(/^\d{13}$/),
    });
    ({ id, key } = made.json);
    expect(await list()).toEqual([
      {
        id,
        name: "AI",
        createdAt: made.json.createdAt,
        lastUsedAt: null,
        device: { id: laptop.device, current: false, syncDevices: [syncDevice(1)] },
      },
    ]);
    expect((await get(at(), laptop.access)).json.keys[0].device.current).toBe(true);
  });

  it("reads the vault with it, as a device does", async () => {
    expect(await reads(key)).toEqual(all(200));
    for (const path of ["state", `records/${record}`, "entries?prefix=packs/"]) {
      const [mine, theirs] = [await get(`/v1/vaults/${vault}/${path}`, key), await get(`/v1/vaults/${vault}/${path}`, phone.access)];
      expect(mine.text).toBe(theirs.text);
    }
    const etag = (await get(`/v1/vaults/${vault}/state`, key)).headers.get("etag")!;
    expect((await get(`/v1/vaults/${vault}/state`, key, { "if-none-match": etag })).status).toBe(304);
    const found = (await call("POST", `/v1/vaults/${vault}/objects/download`, { token: key, body: { keys: [object] } })).json.objects[0];
    const bytes = await fetch(new URL(found.url, `${target.base}/`));
    expect((await bytes.arrayBuffer()).byteLength).toBe(300);
    // Used now; written once an hour at most.
    const used = (await list())[0].lastUsedAt;
    expect(used).toMatch(/^\d{13}$/);
    await reads(key);
    expect((await list())[0].lastUsedAt).toBe(used);
  });

  it("does nothing else with it, on any route", async () => {
    // Every route, from the Worker's own table: one added later is tried too.
    const source = readFileSync(fileURLToPath(import.meta.resolve("../src/server.ts")), "utf8");
    const routes = [...source.matchAll(/^ {6}\["(\/[^"]+)", \{/gm)].map((m) => m[1]);
    expect(routes.length).toBeGreaterThanOrEqual(29);
    const bodies: Record<string, unknown> = {
      "POST /v1/vaults": payload("0f".repeat(16)),
      "PUT /v1/push": { service: "apns", token: "ab".repeat(32), environment: "sandbox" },
      "PUT /v1/vaults/:id/devices/:device": { record: b64("record") },
      "PUT /v1/vaults/:id/heads/:device": publication(99, 0),
      "POST /v1/vaults/:id/objects/prepare": { objects: [{ key: object, size: "300" }] },
      "POST /v1/vaults/:id/objects/complete": { uploads: [{ key: object, uploadId: NIL }] },
      "POST /v1/vaults/:id/objects/download": { keys: [object] },
      "POST /v1/vaults/:id/read-keys": { name: "more" },
    };
    const before = (await get(`/v1/vaults/${vault}/state`, laptop.access)).text;
    const answered: string[] = [];
    for (const route of [...routes, "/v1/blobs/:token"]) {
      const path = route
        .replace(":id", route.startsWith("/v1/vaults/") ? vault : route.startsWith("/v1/devices/") ? NIL : "0".repeat(64))
        .replace(":key", route.includes("/read-keys/") ? id : record)
        .replace(":device", syncDevice(1))
        .replace(":p", "9".repeat(32))
        .replace(":token", "nope");
      for (const method of ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"]) {
        const what = `${method} ${route}`;
        const body = method === "GET" || method === "HEAD" ? undefined : (bodies[what] ?? {});
        const query = route.endsWith("/entries") ? "?prefix=packs/" : "";
        const { status } = await call(method, path + query, { token: key, body });
        if (status === 200 || status === 204) {
          answered.push(what);
          continue;
        }
        // No session at all behind these two: the URL's token is the
        // grant, and there is no push. An event socket is tried below.
        const refused =
          route === "/v1/blobs/:token" ? [403, 405] : what === "PUT /v1/push" ? [404] : route === "/v1/events" ? [400, 405] : [401, 405];
        expect(refused, what).toContain(status);
      }
    }
    expect(answered.sort()).toEqual(
      [
        ...["/readyz", "/v1/info", "/v1/vaults/:id/records/:key", "/v1/vaults/:id/state", "/v1/vaults/:id/entries"].flatMap((r) => [
          `GET ${r}`,
          `HEAD ${r}`,
        ]),
        "POST /v1/vaults/:id/objects/download",
      ].sort(),
    );
    expect(await subscribe(key)).toBe(401);
    expect((await get(`/v1/vaults/${vault}/state`, laptop.access)).text).toBe(before);
    expect((await list()).map((k: any) => k.id)).toEqual([id]);
    expect(await phoneEvents.quiet()).toBe(true);
  });

  it("opens no other vault, and nothing opens it but the whole key", async () => {
    const other = await call("POST", "/v1/vaults", { token: guest.access, body: payload("0e".repeat(16)) });
    expect(other.status).toBe(201);
    await guestEvents.event();
    expect(await reads(key, other.json.id)).toEqual(all(404));
    expect(await reads(key, NIL)).toEqual(all(404));
    for (const bad of [key.slice(4), key.slice(0, 67), `${key}0`, `atr_${key.slice(4).toUpperCase()}`, `atr_${"0".repeat(64)}`]) {
      expect(await reads(bad), bad).toEqual(all(401));
    }
    // A key of the guest's vault, deleted through this one: untouched.
    const theirs = (await make({ name: "guest" }, guest.access, other.json.id)).json;
    expect((await drop(theirs.id)).status).toBe(204);
    expect(await reads(theirs.key, other.json.id)).toEqual([200, 200, 200, 200]);
    expect(await reads(theirs.key)).toEqual(all(404));
  });

  it("refuses bad names and outsiders", async () => {
    const long = "字".repeat(63) + "𠮷";
    const made = await make({ name: ` ${long} ` });
    expect(made.json.name).toBe(long);
    expect((await drop(made.json.id)).status).toBe(204);
    for (const name of ["", " \u3000\n", `${long}x`, "a\0b"]) expect((await make({ name })).status, JSON.stringify(name)).toBe(400);
    // Half a surrogate pair is no text.
    const half = { token: laptop.access, body: '{"name":"\\ud800"}', headers: { "content-type": "application/json" } };
    expect((await call("POST", at(), half)).status).toBe(400);
    // Not white space, to either server.
    const mark = await make({ name: "\ufeffx" });
    expect(mark.json.name).toBe("\ufeffx");
    expect((await drop(mark.json.id)).status).toBe(204);
    expect((await make({})).status).toBe(422);
    expect((await make({ name: 1 })).status).toBe(422);
    expect((await make({ name: "x", more: 1 })).status).toBe(422);
    expect((await call("POST", at(), { token: laptop.access, body: '{"name":"x"}' })).status).toBe(415);
    expect((await make({ name: "x" }, "bad")).status).toBe(401);
    expect((await make({ name: "x" }, guest.access)).status).toBe(404);
    expect((await make({ name: "x" }, laptop.access, "nope")).status).toBe(400);
    expect((await get(at(), guest.access)).status).toBe(404);
    expect((await get(at(), "bad")).status).toBe(401);
    expect((await drop(id, guest.access)).status).toBe(404);
    expect((await drop(id, "bad")).status).toBe(401);
    expect((await drop("nope")).status).toBe(400);
    expect((await call("GET", `${at()}/${id}`, { token: laptop.access })).status).toBe(405);
  });

  it("keeps ten at most, and ends each at once", async () => {
    const more = await Promise.all(Array.from({ length: 11 }, (_, n) => make({ name: `key ${n}` })));
    expect(more.map((m) => m.status).sort()).toEqual([...Array(9).fill(201), 409, 409]);
    for (const m of more) if (m.status === 201) expect((await drop(m.json.id)).status).toBe(204);
    for (let i = 0; i < 2; i++) {
      expect((await drop(id, phone.access)).status).toBe(204);
      expect(await reads(key)).toEqual(all(401));
      expect(await reads(key, NIL)).toEqual(all(401));
    }
    expect(await list()).toEqual([]);
  });
});

// An account of its own: nobody listens to its events.
describe("read keys of a device removed", () => {
  let owner: Session;
  let tablet: Session;
  let one: string;
  let two: string;
  const another = async (device?: string) =>
    signIn((await call("POST", "/v1/session/codes", { token: owner.access, body: {} })).json.code, device);
  const make = (token: string, v = one) => call("POST", `/v1/vaults/${v}/read-keys`, { token, body: { name: "AI" } });
  const keyOf = async (token: string, v = one): Promise<string> => {
    const made = await make(token, v);
    expect(made.status).toBe(201);
    return made.json.key;
  };
  const register = async (token: string, n: number) =>
    expect((await call("PUT", `/v1/vaults/${one}/devices/${syncDevice(n)}`, { token, body: { record: b64("r") } })).status).toBe(200);
  const mark = async (token: string, n: number) =>
    expect((await call("PUT", `/v1/vaults/${one}/devices/${syncDevice(n)}/removed`, { token, body: "mark" })).status).toBe(200);
  const revoke = async (s: Session) =>
    expect((await call("DELETE", `/v1/devices/${s.device}`, { token: owner.access })).status).toBe(204);
  const reads = async (key: string, v = one) => (await get(`/v1/vaults/${v}/state`, key)).status;
  const list = async () => (await get(`/v1/vaults/${one}/read-keys`, owner.access)).json.keys;

  it("outlive its own signing out, and signing in again", async () => {
    owner = await signIn(await invite());
    [one, two] = await Promise.all(
      ["0c", "0d"].map(async (id) => (await call("POST", "/v1/vaults", { token: owner.access, body: payload(id.repeat(16)) })).json.id),
    );
    const before = await another();
    const key = await keyOf(before.access);
    expect((await call("DELETE", "/v1/session", { token: before.access })).status).toBe(204);
    expect(await reads(key)).toBe(200);
    tablet = await another(before.device);
    expect(tablet.device).toBe(before.device);
    expect(await reads(key)).toBe(200);
    const listed = await list();
    expect(listed[0].device).toEqual({ id: tablet.device, current: false, syncDevices: [] });
    expect((await call("DELETE", `/v1/vaults/${one}/read-keys/${listed[0].id}`, { token: owner.access })).status).toBe(204);
  });

  it("end when another device takes it off the vault, for that vault", async () => {
    await register(tablet.access, 20);
    const key = await keyOf(tablet.access);
    const elsewhere = await keyOf(tablet.access, two);
    const owners = await keyOf(owner.access);
    // By itself, or a device nobody registered here: nothing ends.
    await mark(tablet.access, 20);
    await mark(owner.access, 99);
    expect(await reads(key)).toBe(200);
    // By another, though the mark is there already.
    await mark(owner.access, 20);
    expect([await reads(key), await reads(elsewhere, two), await reads(owners)]).toEqual([401, 200, 200]);
    expect((await make(tablet.access)).status).toBe(403);
    // Joined again, as a new vault device: until that one goes.
    await register(tablet.access, 21);
    const again = await keyOf(tablet.access);
    expect((await list())[1].device).toEqual({
      id: tablet.device,
      current: false,
      syncDevices: [syncDevice(20), syncDevice(21)],
    });
    await mark(owner.access, 21);
    expect(await reads(again)).toBe(401);

    // Signed out by another: to every vault, nobody else's.
    expect(await reads(elsewhere, two)).toBe(200);
    await revoke(tablet);
    expect([await reads(elsewhere, two), await reads(owners)]).toEqual([401, 200]);
  });

  it("end also when made in the moment of the removal", async () => {
    const ended = async (made: { status: number; json: any }, refused: number) => {
      if (made.status === 201) expect(await reads(made.json.key)).toBe(401);
      else expect(made.status).toBe(refused);
    };
    for (let n = 0; n < 5; n++) {
      const s = await another();
      await register(s.access, 30 + n);
      await ended((await Promise.all([make(s.access), mark(owner.access, 30 + n)]))[0], 403);
      await register(s.access, 50 + n);
      await ended((await Promise.all([make(s.access), revoke(s)]))[0], 401);
    }
    expect((await list()).map((k: any) => k.device.id)).toEqual([owner.device]);
  });
});

describe("pairings", () => {
  const at = `/v1/vaults/${"x"}/pairings`;
  const pairing = () => `/v1/vaults/${vault}/pairings/${"9".repeat(32)}`;
  const bytes = (s: string) => new TextEncoder().encode(s);

  it("passes a hello, an answer and an outcome between two devices", async () => {
    expect((await call("PUT", pairing(), { token: phone.access, body: bytes("hello") })).status).toBe(201);
    const waiting = await get(`/v1/vaults/${vault}/pairings`, laptop.access);
    expect(waiting.json).toEqual({ pairings: [{ id: "9".repeat(32), hello: b64("hello") }] });
    expect((await get(`/v1/vaults/${vault}/pairings`, phone.access)).json).toEqual({ pairings: [] });
    expect((await get(`${pairing()}/answer`, phone.access)).status).toBe(404);
    expect((await call("PUT", `${pairing()}/answer`, { token: phone.access, body: bytes("self") })).status).toBe(409);
    expect((await call("PUT", `${pairing()}/answer`, { token: laptop.access, body: bytes("answer") })).status).toBe(204);
    expect((await call("PUT", `${pairing()}/answer`, { token: laptop.access, body: bytes("again") })).status).toBe(409);
    expect((await get(`${pairing()}/answer`, phone.access)).text).toBe("answer");
    expect((await get(`${pairing()}/done`, laptop.access)).status).toBe(404);
    expect((await call("PUT", `${pairing()}/done`, { token: laptop.access, body: bytes("ok") })).status).toBe(409);
    expect((await call("PUT", `${pairing()}/done`, { token: phone.access, body: bytes("ok") })).status).toBe(204);
    expect((await get(`${pairing()}/done`, laptop.access)).text).toBe("ok");
    expect((await get(`${pairing()}/done`, phone.access)).status).toBe(410);
    expect((await call("DELETE", pairing(), { token: laptop.access })).status).toBe(204);
    expect((await get(`${pairing()}/answer`, phone.access)).status).toBe(410);
  });

  it("refuses malformed pairings and outsiders", async () => {
    const other = `/v1/vaults/${vault}/pairings/${"8".repeat(32)}`;
    expect((await call("PUT", `/v1/vaults/${vault}/pairings/xyz`, { token: phone.access, body: bytes("hello") })).status).toBe(400);
    expect((await call("PUT", other, { token: phone.access, body: new Uint8Array() })).status).toBe(400);
    expect((await call("PUT", other, { token: phone.access, body: new Uint8Array(1025) })).status).toBe(400);
    expect((await call("PUT", other, { token: guest.access, body: bytes("hello") })).status).toBe(404);
    expect((await call("PUT", other, { token: "bad", body: bytes("hello") })).status).toBe(401);
    expect((await get(`/v1/vaults/${vault}/pairings`, guest.access)).status).toBe(404);
    expect((await get(at, phone.access)).status).toBe(400);
    // A hello by another device under a live id: taken.
    expect((await call("PUT", other, { token: phone.access, body: bytes("hello") })).status).toBe(201);
    expect((await call("PUT", other, { token: laptop.access, body: bytes("hello") })).status).toBe(409);
    expect((await call("PUT", other, { token: phone.access, body: bytes("again") })).status).toBe(201);
    expect((await call("DELETE", other, { token: phone.access })).status).toBe(204);
  });
});

describe("push", () => {
  it("is not offered: no push key", async () => {
    const token = { service: "apns", token: "ab".repeat(32), environment: "sandbox" };
    expect((await call("PUT", "/v1/push", { token: phone.access, body: token })).status).toBe(404);
    expect((await call("PUT", "/v1/push", { body: token })).status).toBe(404);
    expect((await call("PUT", "/v1/push", { token: phone.access, body: JSON.stringify(token), headers: {} })).status).toBe(415);
    expect((await call("PUT", "/v1/push", { token: phone.access, body: "{", headers: { "content-type": "application/json" } })).status).toBe(400);
    expect((await call("PUT", "/v1/push", { token: phone.access, body: { ...token, x: 1 } })).status).toBe(422);
    expect((await call("DELETE", "/v1/push", { token: phone.access })).status).toBe(204);
    expect((await call("DELETE", "/v1/push", { token: "bad" })).status).toBe(401);
  });
});

describe("sessions ending", () => {
  it("rotates both tokens on refresh, and ends the old token's events", async () => {
    const refresh = (token: string, query = "") => call("POST", `/v1/session/refresh${query}`, { token, body: {} });
    expect((await refresh(laptop.access)).status).toBe(401);
    expect((await refresh(laptop.refresh, "?accountId=x")).status).toBe(400);
    const res = await refresh(laptop.refresh);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.json.expiresIn).toBe(3600);
    expect(res.json.refreshExpiresIn).toBeGreaterThan(30 * 86400 - 60);
    expect(res.json.refreshExpiresIn).toBeLessThanOrEqual(30 * 86400);
    expect((await get("/v1/session", laptop.access)).status).toBe(401);
    expect((await get("/v1/devices", res.json.accessToken)).status).toBe(200);
    expect((await refresh(laptop.refresh)).status).toBe(401);
    expect(await laptopEvents.closed()).toBeGreaterThan(0);
    expect(await subscribe(laptop.access)).toBe(401);
    // The same installation's other session goes on.
    expect(await laptop2Events.quiet()).toBe(true);
    laptop = { ...laptop, access: res.json.accessToken, refresh: res.json.refreshToken };
    expect((await get("/v1/session", laptop.access)).json).toEqual({ accountId: laptop.account, deviceId: laptop.device });
  });

  it("refreshes again with the same token until what it gave is used", async () => {
    const refresh = (token: string) => call("POST", "/v1/session/refresh", { token, body: {} });
    const lost = await refresh(laptop.refresh);
    // Asking who one is isn't using it: an older app does before saving.
    expect((await get("/v1/session", lost.json.accessToken)).status).toBe(200);
    const ok = await refresh(laptop.refresh);
    expect([lost.status, ok.status]).toEqual([200, 200]);
    // What the lost answer gave is void.
    expect((await get("/v1/session", lost.json.accessToken)).status).toBe(401);
    expect((await refresh(lost.json.refreshToken)).status).toBe(401);
    expect((await get("/v1/devices", ok.json.accessToken)).status).toBe(200);
    expect((await refresh(laptop.refresh)).status).toBe(401);
    laptop = { ...laptop, access: ok.json.accessToken, refresh: ok.json.refreshToken };
  });

  it("signs out one session, and ends its events", async () => {
    expect((await call("DELETE", "/v1/session?x=1", { token: laptop2.access })).status).toBe(400);
    expect((await call("DELETE", "/v1/session", { token: laptop2.access })).status).toBe(204);
    expect(await laptop2Events.closed()).toBeGreaterThan(0);
    expect((await call("DELETE", "/v1/session", { token: laptop2.access })).status).toBe(401);
    expect((await get("/v1/session", laptop2.access)).status).toBe(401);
    expect((await call("POST", "/v1/session/refresh", { token: laptop2.refresh })).status).toBe(401);
    expect((await get("/v1/session", laptop.access)).status).toBe(200);
  });

  it("revokes another installation, and ends its events", async () => {
    const revoke = (id: string, token = laptop.access, query = "") => call("DELETE", `/v1/devices/${id}${query}`, { token });
    expect((await revoke(laptop.device)).status).toBe(409);
    expect((await revoke(NIL)).status).toBe(404);
    expect((await revoke(guest.device)).status).toBe(404);
    expect((await revoke("not-a-uuid")).status).toBe(400);
    expect((await revoke(phone.device, laptop.access, "?accountId=x")).status).toBe(400);
    expect((await revoke(phone.device, "bad")).status).toBe(401);
    expect((await revoke(phone.device)).status).toBe(204);
    expect((await revoke(phone.device)).status).toBe(204);
    expect(await phoneEvents.closed()).toBeGreaterThan(0);
    expect((await get("/v1/session", phone.access)).status).toBe(401);
    expect(await subscribe(phone.access)).toBe(401);
    expect((await call("POST", "/v1/session/refresh", { token: phone.refresh })).status).toBe(401);
    expect((await revoke(laptop.device, phone.access)).status).toBe(401);
    const list = await get("/v1/devices", laptop.access);
    expect(list.json.devices.map((d: any) => d.deviceId)).toEqual([laptop.device]);
    // Its vault device and head stay.
    expect((await get(`/v1/vaults/${vault}/state`, laptop.access)).json.heads).toHaveLength(2);
  });

  it("keeps other accounts apart", async () => {
    expect((await get(`/v1/vaults/${vault}/state`, guest.access)).status).toBe(404);
    expect(await guestEvents.quiet()).toBe(true);
    expect((await get("/v1/session", guest.access)).status).toBe(200);
  });
});
