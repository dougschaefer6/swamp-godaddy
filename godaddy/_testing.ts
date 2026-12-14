/**
 * Shared fixtures for the godaddy model tests: a token sentinel, a fetch stub
 * that records every call, and a fake method context that records writes.
 * Test-only; no model imports this module.
 */
import type { GoDaddyGlobalArgs, MethodContext } from "./_client.ts";

export const SENTINEL = "gd_pat_TESTSENTINEL_9f3a";
export const g: GoDaddyGlobalArgs = {
  apiToken: SENTINEL,
  baseUrl: "https://api.godaddy.com",
  timeoutMs: 5000,
};

export interface Call {
  method: string;
  url: string;
  path: string;
  auth: string | null;
  body: string | null;
}

export interface Reply {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

/** Everything the code under test emitted, for sentinel checks. */
export const emitted: string[] = [];

/** Swap `globalThis.fetch` for a stub that records calls; returns restore. */
export function mockFetch(
  handler: (call: Call) => Reply,
  calls: Call[],
): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    const url = input.toString();
    const call: Call = {
      method: init?.method ?? "GET",
      url,
      path: new URL(url).pathname,
      auth: headers.get("authorization"),
      body: typeof init?.body === "string" ? init.body : null,
    };
    calls.push(call);
    const { status, body, headers: h } = handler(call);
    const text = body === null ? null : JSON.stringify(body);
    return Promise.resolve(
      new Response(status === 204 ? null : text, { status, headers: h }),
    );
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

export function fakeContext(): {
  ctx: MethodContext;
  writes: Array<
    { spec: string; instance: string; data: Record<string, unknown> }
  >;
} {
  const writes: Array<
    { spec: string; instance: string; data: Record<string, unknown> }
  > = [];
  return {
    writes,
    ctx: {
      globalArgs: g,
      logger: {
        info: (msg, props) => {
          emitted.push(msg + JSON.stringify(props ?? {}));
        },
      },
      writeResource: (spec, instance, data) => {
        writes.push({ spec, instance, data });
        emitted.push(instance + JSON.stringify(data));
        return Promise.resolve({ name: instance });
      },
    },
  };
}

export const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);
export const mutations = (calls: Call[]) =>
  calls.filter((c) => MUTATING.has(c.method));
