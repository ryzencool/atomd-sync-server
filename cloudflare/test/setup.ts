// Starts the server the contract tests run against, and stops it after:
// the Worker under `wrangler dev` (local mode, no Cloudflare account) by
// default, or the Rust server (ATOMD_TEST_TARGET=rust) on a SQLite file.
// Both in a temporary folder of their own; the first sign-in code comes
// from their log, as a person running one would find it.
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { TestProject } from "vitest/node";

const here = path.dirname(fileURLToPath(import.meta.url));
const worker = path.resolve(here, "..");
const rust = path.resolve(worker, "..");

/** Bytes each new account may store, on both servers. */
export const QUOTA = 100_000;
/** How long their upload and download URLs work: short, to see them run out. */
export const GRANT_SECONDS = 4;

export interface Target {
  name: "worker" | "rust";
  base: string;
  /** The code the server logged at its first start. */
  firstCode: string;
  /** How to get a code that makes another account. */
  invite: { url: string } | { bin: string; env: Record<string, string> };
}

declare module "vitest" {
  export interface ProvidedContext {
    target: Target;
  }
}

const CODE = /sign in with\s+([0-9A-Z]{4}(?:-[0-9A-Z]{4}){3})/;

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

/** Resolves when the process's output matches `pattern`; rejects when it exits first. */
function waitFor(child: ChildProcess, log: { text: string }, pattern: RegExp, ms: number): Promise<RegExpMatchArray> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`timed out waiting for ${pattern}:\n${log.text}`));
    }, ms);
    const check = () => {
      const m = log.text.match(pattern);
      if (m) {
        cleanup();
        resolve(m);
      }
    };
    const exit = () => {
      cleanup();
      reject(new Error(`server exited:\n${log.text}`));
    };
    const cleanup = () => {
      clearTimeout(timer);
      child.stdout?.off("data", check);
      child.stderr?.off("data", check);
      child.off("exit", exit);
    };
    child.stdout?.on("data", check);
    child.stderr?.on("data", check);
    child.on("exit", exit);
    check();
  });
}

function capture(child: ChildProcess) {
  const log = { text: "" };
  const add = (d: Buffer) => {
    log.text += d.toString();
    if (process.env.ATOMD_TEST_VERBOSE) process.stderr.write(d);
  };
  child.stdout?.on("data", add);
  child.stderr?.on("data", add);
  return log;
}

function stop(child: ChildProcess): Promise<void> {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) return resolve();
    const done = setTimeout(() => {
      try {
        process.kill(-child.pid!, "SIGKILL");
      } catch {}
    }, 5000);
    child.once("exit", () => {
      clearTimeout(done);
      resolve();
    });
    try {
      // The whole group: wrangler runs workerd as a child of its own.
      process.kill(-child.pid!, "SIGTERM");
    } catch {
      resolve();
    }
  });
}

/** Runs `f`; the server goes if it fails. */
async function stoppedOnError<T>(child: ChildProcess, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    await stop(child);
    throw e;
  }
}

async function startWorker(dir: string): Promise<{ child: ChildProcess; target: Target }> {
  const port = await freePort();
  const inspector = await freePort();
  const child = spawn(
    path.join(worker, "node_modules/.bin/wrangler"),
    [
      "dev",
      "--config",
      "test/wrangler.test.jsonc",
      "--ip",
      "127.0.0.1",
      "--port",
      String(port),
      "--inspector-port",
      String(inspector),
      "--persist-to",
      dir,
      "--var",
      `ATOMD_QUOTA:${QUOTA}`,
      "--var",
      `ATOMD_GRANT_SECONDS:${GRANT_SECONDS}`,
      "--show-interactive-dev-session=false",
    ],
    {
      cwd: worker,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, NO_COLOR: "1", WRANGLER_SEND_METRICS: "false", CI: "1" },
    },
  );
  const log = capture(child);
  return stoppedOnError(child, async () => {
    await waitFor(child, log, /Ready on/, 60_000);
    const base = `http://127.0.0.1:${port}`;
    // The first request starts the Durable Object, which logs the first code.
    const info = await fetch(`${base}/v1/info`);
    if (info.status !== 200) throw new Error(`/v1/info: ${info.status}\n${log.text}`);
    const [, firstCode] = await waitFor(child, log, CODE, 20_000);
    return { child, target: { name: "worker", base, firstCode, invite: { url: `${base}/__test/invite` } } };
  });
}

async function startRust(dir: string): Promise<{ child: ChildProcess; target: Target }> {
  const bin = process.env.ATOMD_RUST_SERVER ?? path.join(rust, "target/debug/atomd-sync-server");
  if (!process.env.ATOMD_RUST_SERVER) {
    const built = spawnSync("cargo", ["build", "--locked"], { cwd: rust, stdio: "inherit" });
    if (built.status !== 0) throw new Error("cargo build failed");
  }
  if (!existsSync(bin)) throw new Error(`no server binary at ${bin}`);
  const port = await freePort();
  const env = {
    ATOMD_DATABASE_URL: `sqlite://${dir}/sync.db`,
    ATOMD_DATA: `${dir}/files`,
    ATOMD_LISTEN: `127.0.0.1:${port}`,
    ATOMD_QUOTA: String(QUOTA),
    ATOMD_GRANT_SECONDS: String(GRANT_SECONDS),
  };
  const child = spawn(bin, [], {
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env.PATH ?? "", ...env },
  });
  const log = capture(child);
  return stoppedOnError(child, async () => {
    const [, firstCode] = await waitFor(child, log, CODE, 30_000);
    await waitFor(child, log, /Listening on/, 30_000);
    return { child, target: { name: "rust", base: `http://127.0.0.1:${port}`, firstCode, invite: { bin, env } } };
  });
}

export default async function setup(project: TestProject) {
  const which = process.env.ATOMD_TEST_TARGET ?? "worker";
  if (which !== "worker" && which !== "rust") throw new Error("ATOMD_TEST_TARGET: worker or rust");
  const dir = await mkdtemp(path.join(tmpdir(), `atomd-contract-${which}-`));
  let started: { child: ChildProcess; target: Target };
  try {
    started = which === "rust" ? await startRust(dir) : await startWorker(dir);
  } catch (e) {
    await rm(dir, { recursive: true });
    throw e;
  }
  project.provide("target", started.target);
  return async () => {
    await stop(started.child);
    await rm(dir, { recursive: true });
  };
}
