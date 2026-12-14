import {
  assert,
  assertEquals,
  assertRejects,
  assertThrows,
} from "jsr:@std/assert@1.0.13";
import {
  dnsRecordsV3Path,
  domainSlug,
  encodePathSegment,
  godaddyRequest,
  listAllRecords,
  type MethodContext,
  normalizeDomain,
  normalizeRecordName,
  recordKey,
  recordsPath,
} from "./_client.ts";
import { model as dns } from "./dns.ts";

import {
  type Call,
  emitted,
  fakeContext,
  g,
  mockFetch,
  mutations,
  type Reply,
  SENTINEL,
} from "./_testing.ts";

/** A zone where every GET returns one record, so a write would have work to do. */
const zoneReply = (c: Call): Reply =>
  c.method === "GET"
    ? {
      status: 200,
      body: [{ type: "NS", name: "@", data: "ns1.example.net" }],
    }
    : { status: 200, body: null };

type AnyMethod = {
  arguments: { safeParse: (v: unknown) => { success: boolean } };
  execute: (args: never, ctx: MethodContext) => Promise<unknown>;
};

/**
 * Probe one bypass: the arguments schema must reject it OR the method must
 * throw, and in every case no mutating request may be sent. The method is
 * also executed directly with the raw (unparsed) args, to prove the guard
 * holds even if schema validation were skipped.
 */
async function probe(
  label: string,
  method: AnyMethod,
  raw: Record<string, unknown>,
): Promise<string> {
  const calls: Call[] = [];
  const restore = mockFetch(zoneReply, calls);
  const { ctx } = fakeContext();
  const parsed = method.arguments.safeParse(raw);
  let execError = "";
  try {
    await method.execute(raw as never, ctx);
  } catch (err) {
    execError = (err as Error).message;
  } finally {
    restore();
  }
  emitted.push(execError);
  assertEquals(mutations(calls), [], `${label}: a mutating request was sent`);
  assert(execError !== "", `${label}: direct execute did not refuse`);
  return `${label}: schema ${
    parsed.success ? "accepted" : "REJECTED"
  }, execute REFUSED (${execError.slice(0, 70)}), mutating calls 0`;
}

const replace = dns.methods.replaceRecords as unknown as AnyMethod;
const del = dns.methods.deleteRecords as unknown as AnyMethod;
const add = dns.methods.addRecords as unknown as AnyMethod;
const D = "example.com";

Deno.test("bypass probes: no mutating request for any unsafe name/type", async () => {
  const results = [
    await probe("replace A '..'", replace, {
      domain: D,
      type: "A",
      name: "..",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace NS '.'", replace, {
      domain: D,
      type: "NS",
      name: ".",
      records: [{ data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("replace NS ''", replace, {
      domain: D,
      type: "NS",
      name: "",
      records: [{ data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("replace A 'a/b'", replace, {
      domain: D,
      type: "A",
      name: "a/b",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A 'www/..'", replace, {
      domain: D,
      type: "A",
      name: "www/..",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A 'a?b'", replace, {
      domain: D,
      type: "A",
      name: "a?b",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A 'a#b'", replace, {
      domain: D,
      type: "A",
      name: "a#b",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A 'a b'", replace, {
      domain: D,
      type: "A",
      name: "a b",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A '%2e%2e'", replace, {
      domain: D,
      type: "A",
      name: "%2e%2e",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A 'a\\b'", replace, {
      domain: D,
      type: "A",
      name: "a\\b",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace A 'a..b'", replace, {
      domain: D,
      type: "A",
      name: "a..b",
      records: [{ data: "192.0.2.1" }],
      dryRun: false,
    }),
    await probe("replace NS FQDN apex 'example.com.'", replace, {
      domain: D,
      type: "NS",
      name: "example.com.",
      records: [{ data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("replace NS bare apex 'EXAMPLE.COM'", replace, {
      domain: D,
      type: "NS",
      name: "EXAMPLE.COM",
      records: [{ data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("replace NS '@.'", replace, {
      domain: D,
      type: "NS",
      name: "@.",
      records: [{ data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("replace NS whole type, sub-named records", replace, {
      domain: D,
      type: "NS",
      records: [{ name: "sub", data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("replace mixed-case 'nS' '@'", replace, {
      domain: D,
      type: "nS",
      name: "@",
      records: [{ data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("delete mixed-case 'Ns' '@'", del, {
      domain: D,
      type: "Ns",
      name: "@",
      dryRun: false,
    }),
    await probe("delete NS '..'", del, {
      domain: D,
      type: "NS",
      name: "..",
      dryRun: false,
    }),
    await probe("delete 'soa' '@'", del, {
      domain: D,
      type: "soa",
      name: "@",
      dryRun: false,
    }),
    await probe("add NS '@' (no override exists)", add, {
      domain: D,
      records: [{ type: "NS", name: "@", data: "ns.example.net" }],
      dryRun: false,
    }),
    await probe("add NS 'example.com.'", add, {
      domain: D,
      records: [{ type: "ns", name: "example.com.", data: "ns.example.net" }],
      dryRun: false,
    }),
  ];
  console.log("\n" + results.join("\n"));
});

Deno.test("safe names normalise to the intended path", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(zoneReply, calls);
  const { ctx } = fakeContext();
  try {
    for (const name of ["www.example.com", "WWW", "www.", "*"]) {
      await dns.methods.replaceRecords.execute(
        dns.methods.replaceRecords.arguments.parse({
          domain: D,
          type: "a",
          name,
          records: [{ data: "192.0.2.1" }],
          dryRun: false,
        }),
        ctx,
      );
    }
  } finally {
    restore();
  }
  assertEquals(mutations(calls).map((c) => c.path), [
    "/v1/domains/example.com/records/A/www",
    "/v1/domains/example.com/records/A/www",
    "/v1/domains/example.com/records/A/www",
    "/v1/domains/example.com/records/A/*",
  ]);
});

Deno.test("record-name normaliser rules", () => {
  assertEquals(normalizeRecordName("@."), "@");
  assertEquals(normalizeRecordName("example.com", D), "@");
  assertEquals(normalizeRecordName("example.com.", D), "@");
  assertEquals(normalizeRecordName("_DMARC.example.com.", D), "_dmarc");
  assertEquals(normalizeRecordName("*.sub"), "*.sub");
  for (
    const bad of [
      "",
      " ",
      ".",
      "..",
      "...",
      "a/b",
      "a?b",
      "a#b",
      "a b",
      "a..b",
      "a.*",
      "%41",
    ]
  ) {
    assertThrows(() => normalizeRecordName(bad), Error, undefined, bad);
  }
  assertEquals(recordsPath(D, "a", "@"), "/v1/domains/example.com/records/A/@");
  assertThrows(() => recordsPath(D, undefined, "www"));
  assertThrows(() => recordsPath(D, "A", ".."));
  assertThrows(() => recordsPath(D, "BOGUS"));
  assertEquals(normalizeDomain("Example.COM."), "example.com");
  assertThrows(() => normalizeDomain("not a domain"));
});

Deno.test("instance slugs do not collide", () => {
  assert(domainSlug("a.b.example.com") !== domainSlug("a-b.example.com"));
});

Deno.test("requests use Bearer PAT auth", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({ status: 200, body: [] }), calls);
  try {
    await godaddyRequest(g, "/v1/domains");
  } finally {
    restore();
  }
  assertEquals(calls[0].auth, `Bearer ${SENTINEL}`);
});

Deno.test("422 errors include fields detail, never the token", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 422,
    body: {
      code: "INVALID_BODY",
      message: "Request body doesn't fulfill schema",
      fields: [{ path: "records[0].ttl", code: "MIN", message: "below 600" }],
    },
  }), calls);
  try {
    const err = await assertRejects(() =>
      godaddyRequest(g, "/v1/domains/example.com/records", {
        method: "PATCH",
        body: [],
      })
    );
    const msg = (err as Error).message;
    emitted.push(msg);
    assert(msg.includes("422"));
    assert(msg.includes("records[0].ttl MIN below 600"));
    assert(!msg.includes(SENTINEL));
  } finally {
    restore();
  }
});

Deno.test("writes are never retried on 429; GETs are", async () => {
  for (const method of ["PUT", "DELETE", "PATCH"] as const) {
    const calls: Call[] = [];
    const restore = mockFetch(() => ({
      status: 429,
      body: { code: "TOO_MANY_REQUESTS" },
      headers: { "retry-after": "1" },
    }), calls);
    try {
      await assertRejects(() =>
        godaddyRequest(g, recordsPath(D, "TXT", "available"), {
          method,
          body: method === "DELETE" ? undefined : [],
        })
      );
    } finally {
      restore();
    }
    assertEquals(calls.length, 1, `${method} was retried`);
  }
  const calls: Call[] = [];
  let n = 0;
  const restore = mockFetch(
    () =>
      n++ === 0
        ? { status: 429, body: null, headers: { "retry-after": "1" } }
        : { status: 200, body: [] },
    calls,
  );
  try {
    await godaddyRequest(g, "/v1/domains");
  } finally {
    restore();
  }
  assertEquals(calls.length, 2);
});

Deno.test("records paging: 1-based offset, repeat guard, truncation", async () => {
  // Normal two-page listing.
  let calls: Call[] = [];
  let restore = mockFetch((c) => {
    const page = new URL(c.url).searchParams.get("offset");
    return {
      status: 200,
      body: page === "1"
        ? [{ type: "A", name: "a", data: "1" }, {
          type: "A",
          name: "b",
          data: "2",
        }]
        : [{ type: "A", name: "c", data: "3" }],
    };
  }, calls);
  try {
    const r = await listAllRecords(g, D, undefined, undefined, 2);
    assertEquals(r.items.length, 3);
    assertEquals(r.truncated, false);
    assertEquals(
      calls.map((c) => new URL(c.url).searchParams.get("offset")),
      ["1", "2"],
    );
  } finally {
    restore();
  }
  // An API that ignores offset: the same full page repeats.
  calls = [];
  restore = mockFetch(() => ({
    status: 200,
    body: [{ type: "A", name: "a", data: "1" }, {
      type: "A",
      name: "b",
      data: "2",
    }],
  }), calls);
  try {
    const r = await listAllRecords(g, D, undefined, undefined, 2);
    assertEquals(calls.length, 2);
    assertEquals(r.items.length, 2);
    assertEquals(r.truncated, true);
  } finally {
    restore();
  }
});

Deno.test("deleteRecords defaults to dry run and sends only GETs", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 200,
    body: [{ type: "TXT", name: "probe", data: "x", ttl: 600 }],
  }), calls);
  const { ctx, writes } = fakeContext();
  try {
    const args = dns.methods.deleteRecords.arguments.parse({
      domain: D,
      type: "TXT",
      name: "probe",
    });
    assertEquals(args.dryRun, true);
    await dns.methods.deleteRecords.execute(args, ctx);
  } finally {
    restore();
  }
  assertEquals(mutations(calls), []);
  assertEquals(writes[0].data.applied, false);
  assertEquals(writes[0].data.dryRun, true);
  assert(writes[0].instance.endsWith("-dryrun"));
  assertEquals((writes[0].data.before as unknown[]).length, 1);
});

Deno.test("addRecords is idempotent: existing records are not re-sent", async () => {
  const existing = { type: "TXT", name: "probe", data: "x" };
  const calls: Call[] = [];
  const restore = mockFetch(
    (c) =>
      c.method === "GET"
        ? { status: 200, body: [existing] }
        : { status: 200, body: null },
    calls,
  );
  const { ctx, writes } = fakeContext();
  try {
    // Everything already exists: no PATCH at all, even with dryRun false.
    await dns.methods.addRecords.execute(
      dns.methods.addRecords.arguments.parse({
        domain: D,
        records: [existing],
        dryRun: false,
      }),
      ctx,
    );
    assertEquals(mutations(calls), []);
    assertEquals(writes[0].data.applied, false);
    assertEquals(writes[0].data.dryRun, false);
    assertEquals((writes[0].data.planned as unknown[]).length, 1);

    // One new, one existing: PATCH carries only the new one.
    await dns.methods.addRecords.execute(
      dns.methods.addRecords.arguments.parse({
        domain: D,
        records: [existing, { type: "TXT", name: "probe", data: "y" }],
        dryRun: false,
      }),
      ctx,
    );
    const patches = mutations(calls);
    assertEquals(patches.length, 1);
    assertEquals(JSON.parse(patches[0].body ?? "[]").length, 1);
    assertEquals((writes[1].data.planned as unknown[]).length, 2);
    assert(writes[1].instance.endsWith("-applied"));
  } finally {
    restore();
  }
});

Deno.test("a failed re-read after a write still records the change", async () => {
  const calls: Call[] = [];
  let writesDone = 0;
  const restore = mockFetch((c) => {
    if (c.method !== "GET") {
      writesDone++;
      return { status: 204, body: null };
    }
    return writesDone > 0
      ? { status: 404, body: { code: "NOT_FOUND" } }
      : { status: 200, body: [{ type: "TXT", name: "probe", data: "x" }] };
  }, calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.deleteRecords.execute(
      dns.methods.deleteRecords.arguments.parse({
        domain: D,
        type: "TXT",
        name: "probe",
        dryRun: false,
      }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(writes.length, 1);
  assertEquals(writes[0].data.applied, true);
  assertEquals(writes[0].data.after, null);
  assert(
    (writes[0].data.notes as string[]).some((n) =>
      n.includes("follow-up read failed")
    ),
  );
});

const DOUBLED = [
  "example.com.example.com",
  "example.com.example.com.",
  "www.example.com.example.com",
  "EXAMPLE.COM.example.com",
];

Deno.test("doubled-zone probes: refused for replace, delete and add on NS, A, TXT", async () => {
  const results: string[] = [];
  for (const type of ["NS", "A", "TXT"]) {
    for (const name of DOUBLED) {
      results.push(
        await probe(`replace ${type} '${name}'`, replace, {
          domain: D,
          type,
          name,
          records: [{ data: "ns1.attacker.example" }],
          allowApexNameservers: false,
          dryRun: false,
        }),
        await probe(`delete ${type} '${name}'`, del, {
          domain: D,
          type,
          name,
          dryRun: false,
        }),
        await probe(`add ${type} '${name}'`, add, {
          domain: D,
          records: [{ type, name, data: "ns1.attacker.example" }],
          dryRun: false,
        }),
        await probe(`replace ${type} whole-type record '${name}'`, replace, {
          domain: D,
          type,
          records: [{ name, data: "ns1.attacker.example" }],
          allowApexNameservers: true,
          dryRun: false,
        }),
      );
    }
  }
  console.log("\n" + results.join("\n"));
});

Deno.test("normalizeRecordName is idempotent with a domain", () => {
  const tricky = [
    "@",
    "@.",
    "www",
    "WWW.",
    "www.example.com",
    "www.example.com.",
    "example.com",
    "EXAMPLE.COM.",
    "_dmarc.Example.Com",
    "*",
    "*.sub",
    "sub.www",
    "example",
    "com",
    "example.com.example.com",
    "www.example.com.example.com",
    "a.b.c.example.com",
    "example-com",
    "notest.example.com",
    "xtest.example.com",
  ];
  for (const x of tricky) {
    let once: string;
    try {
      once = normalizeRecordName(x, D);
    } catch {
      continue; // rejected outright: nothing to re-normalise
    }
    assertEquals(normalizeRecordName(once, D), once, `not idempotent: ${x}`);
  }
  // The doubled form is rejected, not silently turned into the apex.
  for (const x of DOUBLED) assertThrows(() => normalizeRecordName(x, D));
  // A name that merely ends in the zone's letters is not the zone.
  assertEquals(
    normalizeRecordName("notest.example.com", "test.example.com"),
    "notest.example.com",
  );
});

Deno.test("recordsPath only accepts an already-normalised name", () => {
  assertThrows(() => recordsPath(D, "A", "WWW"));
  assertThrows(() => recordsPath(D, "A", "www.example.com"));
  assertThrows(() => recordsPath(D, "NS", "example.com"));
  assertEquals(
    recordsPath(D, "A", "www"),
    "/v1/domains/example.com/records/A/www",
  );
});

/** Execute on raw, unparsed args with dryRun left out; no write may happen. */
async function rawNoDryRun(
  label: string,
  method: AnyMethod,
  raw: Record<string, unknown>,
): Promise<string> {
  const calls: Call[] = [];
  const restore = mockFetch(
    (c) =>
      c.method === "GET"
        ? { status: 200, body: [{ type: "TXT", name: "probe", data: "old" }] }
        : { status: 200, body: null },
    calls,
  );
  const { ctx, writes } = fakeContext();
  try {
    await method.execute(raw as never, ctx);
  } finally {
    restore();
  }
  assertEquals(mutations(calls), [], `${label}: wrote without dryRun: false`);
  assertEquals(writes[0].data.applied, false);
  assertEquals(writes[0].data.dryRun, true);
  return `${label}: dryRun omitted, unparsed -> mutating calls 0, applied false`;
}

Deno.test("raw args without dryRun never write", async () => {
  const results = [
    await rawNoDryRun("replace TXT probe", replace, {
      domain: D,
      type: "TXT",
      name: "probe",
      records: [{ data: "new" }],
    }),
    await rawNoDryRun("delete TXT probe", del, {
      domain: D,
      type: "TXT",
      name: "probe",
    }),
    await rawNoDryRun("add TXT probe", add, {
      domain: D,
      records: [{ type: "TXT", name: "probe", data: "new" }],
    }),
  ];
  console.log("\n" + results.join("\n"));
});

Deno.test("duplicate detection ignores hostname case and trailing dot", async () => {
  assertEquals(
    recordKey({ type: "CNAME", name: "www", data: "Target.Example.NET." }),
    recordKey(
      { type: "cname", name: "WWW", data: "target.example.net" } as never,
    ),
  );
  assert(
    recordKey({ type: "TXT", name: "t", data: "AbC" }) !==
      recordKey({ type: "TXT", name: "t", data: "abc" }),
    "TXT data must stay case-sensitive",
  );
  const calls: Call[] = [];
  const restore = mockFetch(
    (c) =>
      c.method === "GET"
        ? {
          status: 200,
          body: [{ type: "CNAME", name: "www", data: "Target.Example.NET." }],
        }
        : { status: 200, body: null },
    calls,
  );
  const { ctx } = fakeContext();
  try {
    await dns.methods.addRecords.execute(
      dns.methods.addRecords.arguments.parse({
        domain: D,
        records: [{ type: "CNAME", name: "www", data: "target.example.net" }],
        dryRun: false,
      }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(mutations(calls), []);
});

// ---------------------------------------------------------------------------
// v3 record-ID methods
// ---------------------------------------------------------------------------

const V3 = "/v3/domains/zones/example.com/dns-records";

/** A v3 list page: `items`, plus a rel=next link when `next` is true. */
function v3Page(items: unknown[], next: boolean): Reply {
  return {
    status: 200,
    body: {
      items,
      links: next ? [{ rel: "self" }, { rel: "next" }] : [{ rel: "self" }],
    },
  };
}

const v3Rec = (i: number) => ({
  recordId: `rec_${i}`,
  type: "TXT",
  name: `t${i}`,
  data: `v${i}`,
  ttl: 3600,
});

Deno.test("listRecordsV3 pages by page/pageSize, keeps recordIds, stops without next", async () => {
  const calls: Call[] = [];
  const restore = mockFetch((c) => {
    const page = Number(new URL(c.url).searchParams.get("page"));
    return page === 1
      ? v3Page(Array.from({ length: 100 }, (_, i) => v3Rec(i)), true)
      : v3Page([v3Rec(100), v3Rec(101)], false);
  }, calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.listRecordsV3.execute(
      dns.methods.listRecordsV3.arguments.parse({ domain: "Example.com." }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(calls.map((c) => c.path), [V3, V3]);
  const q = new URL(calls[1].url).searchParams;
  assertEquals([q.get("page"), q.get("pageSize")], ["2", "100"]);
  assertEquals(writes[0].spec, "recordSetV3");
  assertEquals(writes[0].instance, "example-com-v3-zone");
  assertEquals(writes[0].data.count, 102);
  assertEquals(writes[0].data.truncated, false);
  const recs = writes[0].data.records as Array<{ recordId: string }>;
  assertEquals(recs[101].recordId, "rec_101");
  assertEquals(mutations(calls), []);
});

Deno.test("listRecordsV3 sends type and name filters and flags a repeated full page", async () => {
  const calls: Call[] = [];
  const full = Array.from({ length: 100 }, (_, i) => v3Rec(i));
  const restore = mockFetch(() => v3Page(full, true), calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.listRecordsV3.execute(
      dns.methods.listRecordsV3.arguments.parse({
        domain: D,
        type: "txt",
        name: "example.com",
      }),
      ctx,
    );
  } finally {
    restore();
  }
  const q = new URL(calls[0].url).searchParams;
  assertEquals([q.get("type"), q.get("name")], ["TXT", "@"]);
  assertEquals(calls.length, 2);
  assertEquals(writes[0].data.truncated, true);
});

Deno.test("listRecordsV3 flags a full page without links as truncated", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 200,
    body: { items: Array.from({ length: 100 }, (_, i) => v3Rec(i)) },
  }), calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.listRecordsV3.execute(
      dns.methods.listRecordsV3.arguments.parse({ domain: D }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(calls.length, 1);
  assertEquals(writes[0].data.count, 100);
  assertEquals(writes[0].data.truncated, true);
});

Deno.test("listRecordsV3 treats a short page without links as complete", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => ({
    status: 200,
    body: { items: [v3Rec(1), v3Rec(2)] },
  }), calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.listRecordsV3.execute(
      dns.methods.listRecordsV3.arguments.parse({ domain: D }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(calls.length, 1);
  assertEquals(writes[0].data.truncated, false);
});

Deno.test("v3 writes default to dry run and send only GETs", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(() => v3Page([v3Rec(1)], false), calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.createRecord.execute(
      dns.methods.createRecord.arguments.parse({
        domain: D,
        record: { type: "TXT", name: "new", data: "x", ttl: 600 },
      }),
      ctx,
    );
    await dns.methods.replaceRecordById.execute(
      dns.methods.replaceRecordById.arguments.parse({
        domain: D,
        recordId: "rec_1",
        record: { type: "TXT", name: "t1", data: "changed", ttl: 600 },
      }),
      ctx,
    );
    await dns.methods.deleteRecordById.execute(
      dns.methods.deleteRecordById.arguments.parse({
        domain: D,
        recordId: "rec_1",
      }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(mutations(calls), []);
  assertEquals(writes.map((w) => w.instance), [
    "example-com-add-v3-dryrun",
    "example-com-replace-v3-dryrun",
    "example-com-delete-v3-dryrun",
  ]);
  for (const w of writes) {
    assertEquals(w.data.applied, false);
    assertEquals(w.data.dryRun, true);
  }
  assertEquals((writes[2].data.before as unknown[]).length, 1);
  assertEquals(
    (writes[1].data.request as { path: string }).path,
    `${V3}/rec_1`,
  );
});

Deno.test("v3 applied writes hit the record-ID paths once each", async () => {
  const calls: Call[] = [];
  const restore = mockFetch(
    (c) =>
      c.method === "GET"
        ? v3Page([v3Rec(1)], false)
        : c.method === "DELETE"
        ? { status: 204, body: null }
        : { status: c.method === "POST" ? 201 : 200, body: v3Rec(9) },
    calls,
  );
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.createRecord.execute(
      dns.methods.createRecord.arguments.parse({
        domain: D,
        dryRun: false,
        record: { type: "TXT", name: "new", data: "x", ttl: 600 },
      }),
      ctx,
    );
    await dns.methods.replaceRecordById.execute(
      dns.methods.replaceRecordById.arguments.parse({
        domain: D,
        dryRun: false,
        recordId: "rec_1",
        record: { type: "TXT", name: "t1", data: "changed", ttl: 600 },
      }),
      ctx,
    );
    await dns.methods.deleteRecordById.execute(
      dns.methods.deleteRecordById.arguments.parse({
        domain: D,
        dryRun: false,
        recordId: "rec_1",
      }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(
    mutations(calls).map((c) => `${c.method} ${c.path}`),
    [`POST ${V3}`, `PUT ${V3}/rec_1`, `DELETE ${V3}/rec_1`],
  );
  const posted = JSON.parse(mutations(calls)[0].body ?? "{}");
  assertEquals(posted, { type: "TXT", name: "new", data: "x", ttl: 600 });
  assert(writes.every((w) => w.data.applied === true));
  assert(writes[0].instance.endsWith("-add-v3-applied"));
  assert((writes[0].data.notes as string[]).includes("Created recordId rec_9"));
});

Deno.test("v3 guards: SOA, apex NS, unknown and unsafe record IDs never write", async () => {
  const create = dns.methods.createRecord as unknown as AnyMethod;
  const replaceById = dns.methods.replaceRecordById as unknown as AnyMethod;
  const deleteById = dns.methods.deleteRecordById as unknown as AnyMethod;
  const nsApex = { recordId: "rec_ns", type: "NS", name: "@", data: "ns1.x" };
  const restoreZone = (c: Call): Reply =>
    c.method === "GET" ? v3Page([nsApex], false) : { status: 200, body: null };
  const run = async (method: AnyMethod, raw: Record<string, unknown>) => {
    const calls: Call[] = [];
    const restore = mockFetch(restoreZone, calls);
    const { ctx } = fakeContext();
    let err = "";
    try {
      await method.execute(raw as never, ctx);
    } catch (e) {
      err = (e as Error).message;
    } finally {
      restore();
    }
    assertEquals(mutations(calls), [], JSON.stringify(raw));
    assert(err !== "", `not refused: ${JSON.stringify(raw)}`);
  };
  const rec = (type: string, name: string) => ({
    type,
    name,
    data: "ns9.example.net",
    ttl: 3600,
  });
  await run(create, { domain: D, dryRun: false, record: rec("SOA", "@") });
  await run(create, { domain: D, dryRun: false, record: rec("NS", "@") });
  await run(create, {
    domain: D,
    dryRun: false,
    record: rec("NS", "example.com."),
  });
  // Current record is apex NS: replacing or deleting it needs the flag.
  await run(replaceById, {
    domain: D,
    dryRun: false,
    recordId: "rec_ns",
    allowApexNameservers: false,
    record: rec("NS", "sub"),
  });
  await run(deleteById, {
    domain: D,
    dryRun: false,
    recordId: "rec_ns",
    allowApexNameservers: false,
  });
  // Unknown ID on replace is an error; unsafe IDs never build a path.
  await run(replaceById, {
    domain: D,
    dryRun: false,
    recordId: "rec_missing",
    allowApexNameservers: false,
    record: rec("TXT", "a"),
  });
  for (
    const id of ["..", ".", "a/b", "a\\b", "a%2Fb", "", "a?b", "a#b", "a b"]
  ) {
    assertEquals(
      dns.methods.deleteRecordById.arguments.safeParse({
        domain: D,
        recordId: id,
      }).success,
      false,
      id,
    );
    await run(deleteById, {
      domain: D,
      dryRun: false,
      recordId: id,
      allowApexNameservers: true,
    });
  }
});

Deno.test("v3 createRecord: CAA records differing only by tag are distinct; ttl bounds enforced", async () => {
  const calls: Call[] = [];
  const existing = {
    recordId: "rec_caa",
    type: "CAA",
    name: "@",
    data: "letsencrypt.org",
    ttl: 3600,
    flag: 0,
    tag: "issue",
  };
  const restore = mockFetch(() => v3Page([existing], false), calls);
  const { ctx, writes } = fakeContext();
  try {
    await dns.methods.createRecord.execute(
      dns.methods.createRecord.arguments.parse({
        domain: D,
        record: { ...existing, recordId: undefined, tag: "issuewild" },
      }),
      ctx,
    );
    await dns.methods.createRecord.execute(
      dns.methods.createRecord.arguments.parse({
        domain: D,
        record: { ...existing, recordId: undefined },
      }),
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals((writes[0].data.planned as unknown[]).length, 2);
  assertEquals((writes[1].data.planned as unknown[]).length, 1);
  assert(
    (writes[1].data.notes as string[]).some((n) =>
      n.includes("already exists")
    ),
  );
  for (const ttl of [599, 86401, undefined]) {
    assertEquals(
      dns.methods.createRecord.arguments.safeParse({
        domain: D,
        record: { type: "TXT", name: "a", data: "x", ttl },
      }).success,
      false,
      String(ttl),
    );
  }
});

Deno.test("the token sentinel never appears in errors, logs, or stored data", () => {
  assert(emitted.length > 0);
  for (const e of emitted) assert(!e.includes(SENTINEL), e);
});

Deno.test("dnsRecordsV3Path percent-encodes live-style record IDs", () => {
  assertEquals(
    dnsRecordsV3Path("example.com", "<1234567890>-[1000]-0a1b2c3d"),
    "/v3/domains/zones/example.com/dns-records/%3C1234567890%3E-%5B1000%5D-0a1b2c3d",
  );
  assertEquals(
    dnsRecordsV3Path("example.com", "00000000-0000-0000-0000-000000000001"),
    "/v3/domains/zones/example.com/dns-records/00000000-0000-0000-0000-000000000001",
  );
  // The spec's own example ID (base64url) needs no encoding at all.
  assertEquals(
    dnsRecordsV3Path("example.com", "Aad7oqdXCms9mlJvm_m6UFYq-wjyP20H2KBm"),
    "/v3/domains/zones/example.com/dns-records/Aad7oqdXCms9mlJvm_m6UFYq-wjyP20H2KBm",
  );
});

Deno.test("encodePathSegment encodes every non-unreserved character per RFC 3986", () => {
  assertEquals(encodePathSegment("a!b'c(d)e*f"), "a%21b%27c%28d%29e%2Af");
  assertEquals(encodePathSegment("<1>-[2]"), "%3C1%3E-%5B2%5D");
  assertEquals(encodePathSegment("A-z_0.9~"), "A-z_0.9~");
  assertEquals(
    encodePathSegment("a+b=c;d,e:f@g$h&i"),
    "a%2Bb%3Dc%3Bd%2Ce%3Af%40g%24h%26i",
  );
  // Round-trips to the original ID.
  const id = "<1234567890>-[1000]-(x)!*'";
  assertEquals(decodeURIComponent(encodePathSegment(id)), id);
});

Deno.test("dnsRecordsV3Path refuses IDs that could change the route", () => {
  for (const bad of ["a/b", "a?b", "a#b", "a%2Fb", "..", ".", "a b", ""]) {
    assertThrows(() => dnsRecordsV3Path("example.com", bad));
  }
});
