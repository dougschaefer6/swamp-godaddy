import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.13";
import { listAllDomains, redactDomainDetail } from "./_client.ts";
import { model as domains } from "./domains.ts";
import {
  type Call,
  emitted,
  fakeContext,
  g,
  mockFetch,
  SENTINEL,
} from "./_testing.ts";

Deno.test("domain listing follows the marker and flags truncation", async () => {
  const calls: Call[] = [];
  const restore = mockFetch((c) => {
    const q = new URL(c.url).searchParams;
    if (q.get("marker")) {
      return { status: 200, body: [{ domain: "last.example" }] };
    }
    const limit = Number(q.get("limit"));
    return {
      status: 200,
      body: Array.from(
        { length: limit },
        (_, i) => ({ domain: `d${i}.example` }),
      ),
    };
  }, calls);
  try {
    const all = await listAllDomains(g, {}, 5000);
    assertEquals(all.items.length, 1001);
    assertEquals(all.truncated, false);
    assertEquals(
      new URL(calls[1].url).searchParams.get("marker"),
      "d999.example",
    );
    const capped = await listAllDomains(g, {}, 10);
    assertEquals(capped.items.length, 10);
    assertEquals(capped.truncated, true);
  } finally {
    restore();
  }
});

Deno.test("redaction always drops authCode and drops contacts by default", () => {
  const d = {
    domain: "example.com",
    authCode: "secret",
    contactRegistrant: {},
  };
  const out = redactDomainDetail(d, false);
  assert(!("authCode" in out));
  assert(!("contactRegistrant" in out));
  assert("contactRegistrant" in redactDomainDetail(d, true));
  assert(!("authCode" in redactDomainDetail(d, true)));
});

Deno.test("listDomains writes one resource per domain and an index", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 200,
    body: [
      { domain: "example.com", status: "ACTIVE", authCode: "SECRET1" },
      { domain: "my-site.example.com", status: "CANCELLED" },
    ],
  }), calls);
  const { ctx, writes } = fakeContext();
  try {
    await domains.methods.listDomains.execute(
      domains.methods.listDomains.arguments.parse({}),
      ctx,
    );
  } finally {
    restore();
  }
  const index = writes.find((w) => w.spec === "domainIndex")!;
  assertEquals(index.data.count, 2);
  assertEquals(index.data.truncated, false);
  assertEquals(index.data.statusCounts, { ACTIVE: 1, CANCELLED: 1 });
  const perDomain = writes.filter((w) => w.spec === "domain");
  assertEquals(perDomain.map((w) => w.instance), [
    "example-com",
    "my--site-example-com",
  ]);
  for (const w of perDomain) assert(!("authCode" in w.data));
  assertEquals(
    new URL(calls[0].url).searchParams.get("includes"),
    "nameServers",
  );
});

Deno.test("getDomain strips authCode and contacts", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 200,
    body: {
      domain: "example.com",
      status: "ACTIVE",
      authCode: "SECRET2",
      contactRegistrant: { email: "person@example.com" },
      contactAdmin: { email: "admin@example.com" },
    },
  }), calls);
  const { ctx, writes } = fakeContext();
  try {
    await domains.methods.getDomain.execute(
      domains.methods.getDomain.arguments.parse({ domain: "Example.com" }),
      ctx,
    );
  } finally {
    restore();
  }
  const d = writes[0].data;
  assert(!("authCode" in d));
  assert(!("contactRegistrant" in d));
  assert(!("contactAdmin" in d));
  assertEquals(d.redactedFields, [
    "authCode",
    "contactRegistrant",
    "contactAdmin",
  ]);
  assert(!JSON.stringify(d).includes("SECRET2"));
  assert(!JSON.stringify(d).includes("@example.com"));
});

Deno.test("apiUsage rejects a non-object body clearly", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({ status: 200, body: [1, 2] }), calls);
  const { ctx } = fakeContext();
  try {
    await assertRejects(
      () =>
        domains.methods.apiUsage.execute(
          domains.methods.apiUsage.arguments.parse({ month: "2026-01" }),
          ctx,
        ),
      Error,
      "API usage summary",
    );
  } finally {
    restore();
  }
});

Deno.test("the token sentinel never appears in errors, logs, or stored data", () => {
  assert(emitted.length > 0);
  for (const e of emitted) assert(!e.includes(SENTINEL), e);
});
