import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.13";
import type { DnsRecord, MethodContext } from "./_client.ts";
import { convertZone, quoteTxt, toBind } from "./_zone_export.ts";
import { model as domains } from "./domains.ts";

const rec = (
  r: Partial<DnsRecord> & { type: string; name: string; data: string },
): DnsRecord => ({ ttl: 3600, ...r }) as DnsRecord;

Deno.test("convertZone drops GoDaddy plumbing and keeps real records", () => {
  const out = convertZone("example.com", [
    rec({ type: "NS", name: "@", data: "ns1.domaincontrol.com" }),
    rec({ type: "SOA", name: "@", data: "x" }),
    rec({
      type: "CNAME",
      name: "_domainconnect",
      data: "_domainconnect.gd.domaincontrol.com",
    }),
    rec({ type: "A", name: "app", data: "192.0.2.10" }),
    rec({ type: "MX", name: "@", data: "Mail.Example.NET.", priority: 10 }),
    rec({ type: "NS", name: "sub", data: "ns.other.net" }),
  ]);
  assertEquals(out.records.map((r) => `${r.type} ${r.name} ${r.content}`), [
    "A app.example.com 192.0.2.10",
    "MX example.com mail.example.net",
    "NS sub.example.com ns.other.net",
  ]);
  assertEquals(out.records[1].priority, 10);
  assertEquals(out.excluded.filter((e) => e.kind === "dropped").length, 3);
  assertEquals(out.forwardedHosts, []);
});

Deno.test("forwarded apex takes CNAMEs aimed at it into the redirect", () => {
  const out = convertZone("example.com", [
    rec({ type: "A", name: "@", data: "15.197.225.128" }),
    rec({ type: "A", name: "@", data: "3.33.251.168" }),
    rec({ type: "CNAME", name: "www", data: "@" }),
    rec({ type: "CNAME", name: "mail", data: "pop.secureserver.net" }),
  ]);
  assertEquals(out.forwardedHosts.sort(), ["example.com", "www.example.com"]);
  assertEquals(out.records.map((r) => r.name), ["mail.example.com"]);
  assert(out.records[0].note?.includes("GoDaddy service"));
});

Deno.test("placeholder addresses are unportable, not exported", () => {
  const out = convertZone("contoso.com", [
    rec({ type: "A", name: "@", data: "Parked" }),
    rec({ type: "A", name: "shop", data: "WebsiteBuilder Site" }),
  ]);
  assertEquals(out.records, []);
  assertEquals(out.excluded.map((e) => e.kind), ["unportable", "unportable"]);
});

Deno.test("SRV names, content and BIND rendering", () => {
  const out = convertZone("example.com", [
    rec({
      type: "SRV",
      name: "@",
      service: "_sip",
      protocol: "_tcp",
      port: 5060,
      weight: 100,
      priority: 10,
      data: "sip.example.net",
    }),
    rec({
      type: "SRV",
      name: "rooms",
      service: "_h323cs",
      protocol: "_tcp",
      port: 1720,
      weight: 5,
      priority: 50,
      data: "gk.example.net",
    }),
  ]);
  assertEquals(out.records.map((r) => [r.name, r.content, r.priority]), [
    ["_sip._tcp.example.com", "100 5060 sip.example.net", 10],
    ["_h323cs._tcp.rooms.example.com", "5 1720 gk.example.net", 50],
  ]);
  const bind = toBind("example.com", out.records);
  assert(
    bind.includes(
      "_sip._tcp.example.com.\t3600\tIN\tSRV\t10 100 5060 sip.example.net.",
    ),
  );
});

Deno.test("duplicates collapse and TXT is quoted and split at 255 bytes", () => {
  const long = "v=DKIM1; p=" + "A".repeat(400);
  const out = convertZone("example.com", [
    rec({ type: "TXT", name: "@", data: 'say "hi"' }),
    rec({ type: "TXT", name: "@", data: 'say "hi"' }),
    rec({ type: "TXT", name: "k._domainkey", data: long }),
  ]);
  assertEquals(out.records.length, 2);
  assertEquals(quoteTxt('say "hi"'), '"say \\"hi\\""');
  const split = quoteTxt(long);
  assertEquals(split.split('" "').length, 2);
});

/** Context that records writes; fetch is stubbed per test. */
function ctx(): {
  context: MethodContext;
  writes: Array<{ spec: string; data: Record<string, unknown> }>;
} {
  const writes: Array<{ spec: string; data: Record<string, unknown> }> = [];
  return {
    writes,
    context: {
      globalArgs: {
        apiToken: "gd_pat_TEST",
        baseUrl: "https://api.godaddy.com",
        timeoutMs: 5000,
      },
      logger: { info: () => {} },
      writeResource: (spec, _instance, data) => {
        writes.push({ spec, data });
        return Promise.resolve({ name: spec });
      },
    },
  };
}

function stubFetch(
  detail: Record<string, unknown>,
  methods: string[],
): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = ((_input: string | URL | Request, init?: RequestInit) => {
    methods.push(init?.method ?? "GET");
    return Promise.resolve(
      new Response(JSON.stringify(detail), { status: 200 }),
    );
  }) as typeof fetch;
  return () => (globalThis.fetch = original);
}

Deno.test("setNameservers dry run sends no write", async () => {
  const methods: string[] = [];
  const restore = stubFetch({
    domain: "example.com",
    nameServers: ["ns1.domaincontrol.com", "ns2.domaincontrol.com"],
  }, methods);
  try {
    const { context, writes } = ctx();
    await domains.methods.setNameservers.execute(
      {
        domain: "example.com",
        nameServers: ["a.ns.cloudflare.com", "b.ns.cloudflare.com"],
        dryRun: true,
      },
      context,
    );
    assertEquals(methods.filter((m) => m !== "GET"), []);
    assertEquals(writes[0].data.applied, false);
  } finally {
    restore();
  }
});

Deno.test("prepareTransfer dry run never reads the authCode into data", async () => {
  const methods: string[] = [];
  const restore = stubFetch({
    domain: "example.com",
    locked: true,
    transferProtected: false,
    authCode: "SECRET-CODE",
  }, methods);
  try {
    const { context, writes } = ctx();
    await domains.methods.prepareTransfer.execute({
      domain: "example.com",
      dryRun: true,
    }, context);
    assertEquals(methods.filter((m) => m !== "GET"), []);
    assertEquals(writes.map((w) => w.spec), ["transferPlan"]);
    assert(!JSON.stringify(writes).includes("SECRET-CODE"));
  } finally {
    restore();
  }
});

Deno.test("prepareTransfer refuses while Domain Protection is on, even with dryRun false", async () => {
  const methods: string[] = [];
  const restore = stubFetch({
    domain: "example.com",
    locked: true,
    transferProtected: true,
    authCode: "SECRET-CODE",
  }, methods);
  try {
    const { context } = ctx();
    await assertRejects(
      () =>
        domains.methods.prepareTransfer.execute({
          domain: "example.com",
          dryRun: false,
        }, context),
      Error,
      "Domain Protection",
    );
    assertEquals(methods.filter((m) => m !== "GET"), []);
  } finally {
    restore();
  }
});

Deno.test("readDomainUntil waits for GoDaddy's asynchronous apply", async () => {
  const { readDomainUntil } = await import("./_client.ts");
  const answers = [{ locked: true }, { locked: true }, { locked: false }];
  let calls = 0;
  const original = globalThis.fetch;
  globalThis.fetch = (() => {
    const body = answers[Math.min(calls++, answers.length - 1)];
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  }) as typeof fetch;
  try {
    const g = {
      apiToken: "gd_pat_TEST",
      baseUrl: "https://api.godaddy.com",
      timeoutMs: 5000,
    };
    const ok = await readDomainUntil(
      g,
      "/v1/domains/example.com",
      (d) => d.locked !== true,
      {
        timeoutMs: 1000,
        intervalMs: 10,
      },
    );
    assertEquals(ok.settled, true);
    assertEquals(calls, 3);
    calls = 0;
    answers.splice(0, answers.length, { locked: true });
    const stuck = await readDomainUntil(
      g,
      "/v1/domains/example.com",
      (d) => d.locked !== true,
      {
        timeoutMs: 50,
        intervalMs: 10,
      },
    );
    assertEquals(stuck.settled, false);
  } finally {
    globalThis.fetch = original;
  }
});

Deno.test("removePrivacy dry run sends no DELETE; apply cancels and waits", async () => {
  const methods: string[] = [];
  let privacy = true;
  const original = globalThis.fetch;
  globalThis.fetch = ((_input: string | URL | Request, init?: RequestInit) => {
    const m = init?.method ?? "GET";
    methods.push(m);
    if (m === "DELETE") privacy = false;
    return Promise.resolve(
      new Response(
        m === "DELETE"
          ? null
          : JSON.stringify({ domain: "example.com", privacy }),
        { status: m === "DELETE" ? 204 : 200 },
      ),
    );
  }) as typeof fetch;
  try {
    const { context, writes } = ctx();
    await domains.methods.removePrivacy.execute({
      domain: "example.com",
      allowExposeWhois: false,
      dryRun: true,
    }, context);
    assertEquals(methods.filter((m) => m !== "GET"), []);
    assertEquals(writes[0].data.applied, false);
    await domains.methods.removePrivacy.execute({
      domain: "example.com",
      allowExposeWhois: false,
      dryRun: false,
    }, context);
    assertEquals(methods.filter((m) => m !== "GET"), ["DELETE"]);
    assertEquals(writes[1].data.after, false);
    assertEquals(writes[1].data.settled, true);
  } finally {
    globalThis.fetch = original;
  }
});

Deno.test("removePrivacy falls back to exposeWhois for GoDaddy's free privacy tier", async () => {
  const sent: string[] = [];
  let exposeWhois = false;
  const original = globalThis.fetch;
  globalThis.fetch = ((_input: string | URL | Request, init?: RequestInit) => {
    const m = init?.method ?? "GET";
    sent.push(m === "PATCH" ? `PATCH ${init?.body}` : m);
    if (m === "DELETE") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            code: "CONFLICTING_STATUS",
            message:
              "Free DBP cannot be canceled, please use PATCH /v1/domains/{domain} to set exposeWhoIs to true.",
          }),
          { status: 409 },
        ),
      );
    }
    if (m === "PATCH") {
      exposeWhois = true;
      return Promise.resolve(new Response(null, { status: 204 }));
    }
    return Promise.resolve(
      new Response(
        JSON.stringify({ domain: "example.com", privacy: true, exposeWhois }),
      ),
    );
  }) as typeof fetch;
  try {
    const { context, writes } = ctx();
    await domains.methods.removePrivacy.execute({
      domain: "example.com",
      dryRun: false,
      allowExposeWhois: true,
      consentIp: "198.51.100.7",
    }, context);
    const changes = sent.filter((m) => m !== "GET");
    assertEquals(changes[0], "DELETE");
    const patch = JSON.parse(changes[1].slice("PATCH ".length));
    assertEquals(patch.exposeWhois, true);
    assertEquals(patch.consent.agreementKeys, ["EXPOSE_WHOIS"]);
    assertEquals(patch.consent.agreedBy, "198.51.100.7");
    assertEquals(writes[0].data.method, "exposeWhois");
    assertEquals(writes[0].data.settled, true);
  } finally {
    globalThis.fetch = original;
  }
});

/**
 * Stub fetch as a free-tier GoDaddy domain: DELETE .../privacy answers 409,
 * PATCH flips exposeWhois, and 1.1.1.1's trace answers a fixed IP.
 */
function freeTierFetch(sent: string[]): () => void {
  let exposeWhois = false;
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = input.toString();
    const m = init?.method ?? "GET";
    sent.push(
      url.startsWith("https://1.1.1.1/")
        ? "TRACE"
        : m === "PATCH"
        ? `PATCH ${init?.body}`
        : m,
    );
    if (url.startsWith("https://1.1.1.1/")) {
      return Promise.resolve(
        new Response("fl=1\nip=192.0.2.44\nts=1\n", { status: 200 }),
      );
    }
    if (m === "DELETE") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            code: "CONFLICTING_STATUS",
            message:
              "Free DBP cannot be canceled, please use PATCH /v1/domains/{domain} to set exposeWhoIs to true.",
          }),
          { status: 409 },
        ),
      );
    }
    if (m === "PATCH") {
      exposeWhois = true;
      return Promise.resolve(new Response(null, { status: 204 }));
    }
    return Promise.resolve(
      new Response(
        JSON.stringify({ domain: "example.com", privacy: true, exposeWhois }),
      ),
    );
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

Deno.test("removePrivacy refuses to expose WHOIS without allowExposeWhois", async () => {
  const sent: string[] = [];
  const restore = freeTierFetch(sent);
  try {
    const { context, writes } = ctx();
    await assertRejects(
      () =>
        domains.methods.removePrivacy.execute(
          domains.methods.removePrivacy.arguments.parse({
            domain: "example.com",
            dryRun: false,
            consentIp: "198.51.100.7",
          }),
          context,
        ),
      Error,
      "re-run with allowExposeWhois: true",
    );
    assertEquals(sent.filter((m) => m !== "GET"), ["DELETE"]);
    assertEquals(writes.length, 0);
  } finally {
    restore();
  }
});

Deno.test("removePrivacy with allowExposeWhois and no consentIp records the 1.1.1.1 public IP", async () => {
  const sent: string[] = [];
  const restore = freeTierFetch(sent);
  try {
    const { context, writes } = ctx();
    await domains.methods.removePrivacy.execute(
      domains.methods.removePrivacy.arguments.parse({
        domain: "example.com",
        dryRun: false,
        allowExposeWhois: true,
      }),
      context,
    );
    const changes = sent.filter((m) => m !== "GET");
    assertEquals(changes.slice(0, 2), ["DELETE", "TRACE"]);
    const patch = JSON.parse(changes[2].slice("PATCH ".length));
    assertEquals(patch.consent.agreedBy, "192.0.2.44");
    assertEquals(writes[0].data.method, "exposeWhois");
    assertEquals(writes[0].data.freeTierFallback, "exposeWhois");
  } finally {
    restore();
  }
});

Deno.test("removePrivacy dry run states the free-tier path and sends nothing", async () => {
  for (const allow of [false, true]) {
    const sent: string[] = [];
    const logs: string[] = [];
    const restore = freeTierFetch(sent);
    try {
      const { context, writes } = ctx();
      context.logger = {
        info: (msg: string, props?: Record<string, unknown>) => {
          logs.push(msg.replace(/\{(\w+)\}/g, (_, k) => String(props?.[k])));
        },
      };
      await domains.methods.removePrivacy.execute(
        domains.methods.removePrivacy.arguments.parse({
          domain: "example.com",
          allowExposeWhois: allow,
        }),
        context,
      );
      assertEquals(sent.filter((m) => m !== "GET"), []);
      assertEquals(writes[0].data.applied, false);
      assertEquals(
        writes[0].data.freeTierFallback,
        allow ? "exposeWhois" : "refuse",
      );
      const dry = logs.find((l) => l.startsWith("DRY RUN"))!;
      assert(
        dry.includes(
          allow
            ? "PATCH exposeWhois: true"
            : "because allowExposeWhois is not true",
        ),
      );
    } finally {
      restore();
    }
  }
});
