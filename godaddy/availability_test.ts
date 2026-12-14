import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.13";
import { model as availability } from "./availability.ts";
import {
  type Call,
  emitted,
  fakeContext,
  mockFetch,
  SENTINEL,
} from "./_testing.ts";

Deno.test("availability check uses one bulk POST and converts prices", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 200,
    body: {
      domains: [
        { domain: "example.com", available: false, definitive: true },
        {
          domain: "contoso.com",
          available: true,
          definitive: true,
          currency: "USD",
          price: 12990000,
          renewalPrice: 22990000,
          period: 1,
        },
      ],
    },
  }), calls);
  const { ctx, writes } = fakeContext();
  try {
    await availability.methods.check.execute(
      availability.methods.check.arguments.parse({
        domains: ["example.com", "CONTOSO.com", "example.com"],
      }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(calls.length, 1);
  assertEquals(calls[0].method, "POST");
  assertEquals(calls[0].path, "/v1/domains/available");
  assertEquals(JSON.parse(calls[0].body ?? "[]"), [
    "example.com",
    "contoso.com",
  ]);
  const fresh = writes.find((w) => w.data.domain === "contoso.com")!;
  assertEquals(fresh.data.price, 12.99);
  assertEquals(fresh.data.renewalPrice, 22.99);
});

Deno.test("availability check surfaces a 403 with a hint and writes nothing", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 403, body: { code: "ACCESS_DENIED", message: "no" } }),
    calls,
  );
  const { ctx, writes } = fakeContext();
  try {
    await assertRejects(
      () =>
        availability.methods.check.execute(
          availability.methods.check.arguments.parse({
            domains: ["example.com"],
          }),
          ctx,
        ),
      Error,
      "HTTP 403",
    );
  } finally {
    restore();
  }
  assertEquals(writes.length, 0);
  assertEquals(calls.length, 1);
});

Deno.test("the token sentinel never appears in errors, logs, or stored data", () => {
  assert(emitted.length > 0);
  for (const e of emitted) assert(!e.includes(SENTINEL), e);
});
