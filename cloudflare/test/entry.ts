// The Worker as deployed, plus what the Rust server's `invite` subcommand
// does: POST /__test/invite gives a code that makes a new account. Only
// the contract tests run this entry (test/wrangler.test.jsonc); the
// deployed Worker has no such route.
import worker, { server, type Env } from "../src/index";

export { SyncServer } from "../src/index";

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (new URL(req.url).pathname === "/__test/invite" && req.method === "POST") {
      return new Response(await server(env).invite(1));
    }
    return worker.fetch(req, env);
  },
} satisfies ExportedHandler<Env>;
