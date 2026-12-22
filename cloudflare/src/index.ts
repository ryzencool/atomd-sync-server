// atomd sync server on Cloudflare Workers: the same HTTP API as the Rust
// server (sync-server/src), for a server of one's own without a machine.
//
// The Worker answers /healthz and /v1/blobs: the vaults' encrypted
// objects, streamed between the devices and R2 under a token the Durable
// Object signed when it admitted them (no session goes with it, the
// token is the grant). Everything else, and every decision about an
// object (who may, quota, which upload wins), is the Durable Object's
// (./server.ts), one instance for the whole server.
import { HttpError, empty, fail, finish, readToken, segment, signingKey } from "./http";
import type { Env, SyncServer } from "./server";

export { SyncServer } from "./server";
export type { Env } from "./server";

/** The one Durable Object that holds the server. */
export const server = (env: Env): DurableObjectStub<SyncServer> =>
  env.SERVER.get(env.SERVER.idFromName("server"));

const BLOBS = /^\/v1\/blobs\/([^/]+)$/;

/** The tokens' key, asked of the Durable Object once per isolate. */
let signing: Promise<CryptoKey> | null = null;
function blobKey(env: Env): Promise<CryptoKey> {
  signing ??= server(env)
    .blobKey()
    .then(signingKey)
    .catch((e) => {
      signing = null;
      throw e;
    });
  return signing;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/healthz") {
      if (req.method !== "GET" && req.method !== "HEAD") return empty(405, { allow: "GET,HEAD" });
      return new Response(req.method === "HEAD" ? null : "ok\n", {
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    const blob = BLOBS.exec(url.pathname);
    if (!blob) return server(env).fetch(req);
    let res: Response;
    try {
      res = await blobs(req, env, blob[1]);
    } catch (e) {
      if (e instanceof HttpError) res = empty(e.status);
      else {
        console.error("blob request failed:", (e as Error)?.message ?? e);
        res = empty(503);
      }
    }
    return finish(res);
  },
} satisfies ExportedHandler<Env>;

/**
 * `GET`/`HEAD` and `PUT /v1/blobs/{token}`: 403 for a token this server
 * did not sign, of the other method, or run out (as a bucket refuses a
 * bad or expired signature). A PUT carries exactly the token's length,
 * and lands only where nothing is yet (412 else).
 */
async function blobs(req: Request, env: Env, raw: string): Promise<Response> {
  const method = req.method === "HEAD" ? "GET" : req.method;
  if (method !== "GET" && method !== "PUT") return empty(405, { allow: "GET,HEAD,PUT" });
  const token = await readToken(await blobKey(env), segment(raw));
  if (!token || token.write !== (method === "PUT") || token.until <= Date.now()) fail(403);
  const { id, size } = token!;
  if (method === "GET") {
    const object = req.method === "HEAD" ? await env.FILES.head(id) : await env.FILES.get(id);
    if (!object) fail(404);
    if (object!.size !== size) fail(503);
    const headers = { "content-type": "application/octet-stream", "content-length": String(size) };
    return new Response(req.method === "HEAD" ? null : (object as R2ObjectBody).body, { headers });
  }
  const declared = req.headers.get("content-length");
  if (declared === null) fail(411);
  if (!/^[0-9]+$/.test(declared!) || Number(declared) !== size || !req.body) fail(400);
  const put = await env.FILES.put(id, req.body, { onlyIf: new Headers({ "if-none-match": "*" }) }).catch((e) => {
    // A body cut short.
    console.error("bucket write failed:", (e as Error)?.message ?? e);
    return fail(400);
  });
  return put === null ? empty(412) : empty(201);
}
