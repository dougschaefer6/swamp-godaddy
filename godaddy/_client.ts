import { z } from "npm:zod@4.3.6";

/**
 * Shared GoDaddy API client, schemas, and context types for the
 * `@dougschaefer/godaddy-*` models.
 *
 * Authentication uses a GoDaddy **Personal Access Token** (prefix `gd_pat_`)
 * sent as a Bearer token on every request:
 *
 *     Authorization: Bearer gd_pat_...
 *
 * The legacy `Authorization: sso-key KEY:SECRET` scheme is not used. PATs are
 * scope-bound (`domains.domain:read`, `domains.dns:update`, ...), expire on a
 * schedule chosen at creation, and can be revoked individually.
 *
 * Credentials come from globalArguments, normally resolved from a vault:
 *
 *     apiToken: ${{ vault.get(godaddy, api-token) }}
 *
 * The token is never logged, written to a resource, or echoed into an error
 * message. Errors carry the HTTP status, the verb and path, and GoDaddy's own
 * `code`/`message` fields only.
 *
 * Two traps shape this client:
 *
 * 1. **Domain detail carries secrets and personal data.** `GET
 *    /v1/domains/{domain}` returns the transfer `authCode` and the registrant
 *    contact block. {@link redactDomainDetail} always drops `authCode` and drops
 *    contacts unless the caller opts in, so neither lands in the data model by
 *    accident.
 * 2. **DNS record paging is page-numbered, not offset-numbered.** On `GET
 *    /v1/domains/{domain}/records` the `offset` query parameter is a 1-based
 *    page index (`offset=0` and `offset=1` return the same page).
 *    {@link listAllRecords} pages accordingly.
 */

/** Connection settings for one GoDaddy account. */
export const GoDaddyGlobalArgsSchema = z.object({
  apiToken: z.string().meta({ sensitive: true }).describe(
    "GoDaddy Personal Access Token (gd_pat_...). Use: ${{ vault.get(godaddy, api-token) }}",
  ),
  baseUrl: z.string().default("https://api.godaddy.com").describe(
    "API base URL. Production is https://api.godaddy.com; OTE (test) is https://api.ote-godaddy.com",
  ),
  shopperId: z.string().optional().describe(
    "Optional X-Shopper-Id header. Only needed by resellers acting on a domain outside their own account.",
  ),
  timeoutMs: z.number().int().positive().default(30000).describe(
    "Per-request timeout in milliseconds",
  ),
});

/** Resolved connection settings for one GoDaddy account. */
export type GoDaddyGlobalArgs = z.infer<typeof GoDaddyGlobalArgsSchema>;

/** DNS record types the v1 Domains API accepts. */
export const DNS_RECORD_TYPES = [
  "A",
  "AAAA",
  "CAA",
  "CNAME",
  "MX",
  "NS",
  "SOA",
  "SRV",
  "TXT",
] as const;

/**
 * Zod enum of {@link DNS_RECORD_TYPES}. Input is trimmed and upper-cased
 * first, so `ns`, `Ns` and ` NS ` all parse as `NS` and hit the same guards.
 */
export const DnsRecordTypeSchema = z.preprocess(
  (v) => typeof v === "string" ? v.trim().toUpperCase() : v,
  z.enum(DNS_RECORD_TYPES),
);

/** One DNS record type accepted by the v1 Domains API. */
export type DnsRecordType = z.infer<typeof DnsRecordTypeSchema>;

/** Human statement of the record-name rule, used in validation errors. */
export const RECORD_NAME_RULE =
  "Record name must be @ or dot-separated labels of a-z, 0-9, _ and - (a leading * label is allowed); no empty labels, no /, ?, #, %, \\ or whitespace";

const LABEL_RE = /^[a-z0-9_-]{1,63}$/;

/** Record body fields shared by every write shape (no type, no name). */
export const DnsRecordValueSchema = z.object({
  data: z.string().min(1).describe(
    "Record value, e.g. 192.0.2.10, mail.example.com, or a TXT string",
  ),
  ttl: z.number().int().positive().optional().describe(
    "TTL in seconds. GoDaddy applies its default when omitted.",
  ),
  priority: z.number().int().nonnegative().optional().describe(
    "Priority (MX and SRV only)",
  ),
  weight: z.number().int().nonnegative().optional().describe(
    "Weight (SRV only)",
  ),
  port: z.number().int().min(1).max(65535).optional().describe(
    "Port (SRV only)",
  ),
  service: z.string().optional().describe("Service, e.g. _sip (SRV only)"),
  protocol: z.string().optional().describe("Protocol, e.g. _tcp (SRV only)"),
});

/** A record value without type or name, used by replace-by-type-and-name. */
export type DnsRecordValue = z.infer<typeof DnsRecordValueSchema>;

/** A complete DNS record (type, relative name, and value fields). */
export const DnsRecordSchema = DnsRecordValueSchema.extend({
  type: DnsRecordTypeSchema.describe("Record type"),
  name: z.string().refine(isValidRecordName, RECORD_NAME_RULE).describe(
    "Record name relative to the zone: @ for the apex, www, _dmarc, *",
  ),
});

/** Stored shape of a DNS record as GoDaddy returns it. */
// passthrough() is deliberate on raw vendor payloads: GoDaddy adds fields over
// time and the stored record should keep them rather than silently drop them.
export const StoredDnsRecordSchema = z.object({
  type: z.string(),
  name: z.string(),
  data: z.string(),
  ttl: z.number().optional(),
  priority: z.number().optional(),
  weight: z.number().optional(),
  port: z.number().optional(),
  service: z.string().optional(),
  protocol: z.string().optional(),
}).passthrough();

/** A complete DNS record (type, relative name, and value fields). */
export type DnsRecord = z.infer<typeof DnsRecordSchema>;

/**
 * Raised for any non-2xx answer from the GoDaddy API. Carries the status, the
 * verb and path, GoDaddy's error code, and a short hint explaining what the
 * status usually means for this API. Never carries the token.
 */
export class GoDaddyApiError extends Error {
  /** HTTP status code (0 when no response arrived). */
  readonly status: number;
  /** HTTP verb of the failed request. */
  readonly method: string;
  /** Request path, without the base URL. */
  readonly path: string;
  /** GoDaddy's machine-readable error code, when one was returned. */
  readonly code: string | null;

  /** Build an error from the failed request and the parsed response body. */
  constructor(
    status: number,
    method: string,
    path: string,
    body: unknown,
  ) {
    const b = (body && typeof body === "object")
      ? body as Record<string, unknown>
      : {};
    const code = typeof b.code === "string" ? b.code : null;
    const msg = typeof b.message === "string"
      ? b.message
      : (typeof body === "string" ? body.slice(0, 300) : "");
    const fields = Array.isArray(b.fields)
      ? (b.fields as Array<Record<string, unknown>>).slice(0, 10).map((f) =>
        [f.path, f.code, f.message].filter((x) => typeof x === "string")
          .join(" ")
      ).filter(Boolean)
      : [];
    super(
      `GoDaddy API ${method} ${path} -> HTTP ${status}${
        code ? ` ${code}` : ""
      }${msg ? `: ${msg}` : ""}${
        fields.length ? ` [fields: ${fields.join("; ")}]` : ""
      } (${statusHint(status)})`,
    );
    this.name = "GoDaddyApiError";
    this.status = status;
    this.method = method;
    this.path = path;
    this.code = code;
  }
}

/** Human explanation of what a status usually means on the GoDaddy API. */
export function statusHint(status: number): string {
  switch (status) {
    case 0:
      return "no HTTP response: timeout, DNS, or connection reset";
    case 401:
      return "token missing, expired, revoked, or not accepted by this API (some APIs, e.g. shoppers and certificates, do not take PATs)";
    case 403:
      return "token lacks the required scope, or the account is not eligible for this API";
    case 404:
      return "resource not found, or not owned by this account";
    case 409:
      return "conflict with the current state of the resource";
    case 422:
      return "request failed validation (bad domain name, record shape, or TTL)";
    case 429:
      return "rate limited; honour Retry-After";
    default:
      return status >= 500 ? "GoDaddy server error" : "unexpected status";
  }
}

/** Options for {@link godaddyRequest}. */
export interface RequestOptions {
  /** HTTP verb. Defaults to GET. */
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** Query parameters; undefined and empty values are skipped. */
  query?: Record<string, string | number | boolean | undefined>;
  /** JSON request body. */
  body?: unknown;
  /** Total attempts for GET on 429/5xx. Writes are never retried. */
  attempts?: number;
}

/**
 * Call the GoDaddy API and return the parsed JSON body (or `null` for an
 * empty 2xx body such as a 204).
 *
 * GETs and the read-only bulk availability POST are retried on 429 and 5xx,
 * honouring `Retry-After`. Mutating verbs are attempted exactly once, so a
 * timeout on a write is never silently replayed.
 */
export async function godaddyRequest(
  g: GoDaddyGlobalArgs,
  path: string,
  opts: RequestOptions = {},
): Promise<unknown> {
  const method = opts.method ?? "GET";
  const base = new URL(g.baseUrl);
  const url = new URL(path, base);
  if (url.origin !== base.origin) {
    throw new Error(`Refusing cross-origin request to ${url.origin}`);
  }
  for (const [k, v] of Object.entries(opts.query ?? {})) {
    if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
  }

  const headers: Record<string, string> = {
    "Authorization": `Bearer ${g.apiToken}`,
    "Accept": "application/json",
  };
  if (g.shopperId) headers["X-Shopper-Id"] = g.shopperId;
  let body: string | undefined;
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }

  // Only reads are retried. The bulk availability check is a POST but is
  // read-only; it is matched by exact path so a write to a record that happens
  // to be named "available" is never replayed.
  const retryable = method === "GET" ||
    (method === "POST" && path === "/v1/domains/available");
  const attempts = retryable ? (opts.attempts ?? 3) : 1;

  for (let attempt = 1; attempt <= attempts; attempt++) {
    let res: Response;
    try {
      res = await fetch(url, {
        method,
        headers,
        body,
        signal: AbortSignal.timeout(g.timeoutMs),
      });
    } catch (err) {
      if (attempt < attempts) {
        await delay(attempt * 1000);
        continue;
      }
      throw new GoDaddyApiError(
        0,
        method,
        path,
        err instanceof Error ? err.message : String(err),
      );
    }
    const text = await res.text();
    const parsed = parseBody(text);

    if ((res.status === 429 || res.status >= 500) && attempt < attempts) {
      const retryAfter = Number(res.headers.get("retry-after") ?? 0);
      await delay(
        retryAfter > 0 ? Math.min(retryAfter, 60) * 1000 : attempt * 1000,
      );
      continue;
    }
    if (!res.ok) throw new GoDaddyApiError(res.status, method, path, parsed);
    return parsed;
  }
  throw new GoDaddyApiError(0, method, path, "retries exhausted");
}

function parseBody(text: string): unknown {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Validate and normalise a domain name argument (lower-case, no trailing dot,
 * at least one dot, DNS label characters only). Throws on anything else so a
 * typo can never be interpolated into an API path.
 */
export function normalizeDomain(domain: string): string {
  const d = domain.trim().toLowerCase().replace(/\.$/, "");
  if (
    !/^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/
      .test(d)
  ) {
    throw new Error(`Not a valid domain name: ${domain}`);
  }
  return d;
}

/**
 * Normalise a DNS record name, or throw. Rules, in order:
 *
 * - trim surrounding whitespace and lower-case (DNS names are case-insensitive);
 * - `@` and `@.` mean the apex and return `@`;
 * - strip one trailing dot (FQDN form);
 * - reject the empty string, `.`, `..`, any empty or dots-only label, and any
 *   character outside `a-z 0-9 _ - * .` (so `/`, `?`, `#`, `%`, `\` and
 *   whitespace can never reach a URL path);
 * - `*` is allowed only as a whole first label (wildcard).
 *
 * When `domain` is given, the bare domain or its FQDN maps to `@` and a name
 * ending in `.<domain>` is made zone-relative (`www.example.com` -> `www`),
 * exactly once: a name that still contains the zone after one strip (the
 * doubled form `example.com.example.com`) is rejected. The function is
 * idempotent: normalising its output again returns the same string.
 */
export function normalizeRecordName(name: string, domain?: string): string {
  let n = String(name).trim().toLowerCase();
  if (n === "@" || n === "@.") return "@";
  if (n.endsWith(".")) n = n.slice(0, -1);
  if (!n || n.length > 253) throw new Error(`${RECORD_NAME_RULE}: "${name}"`);
  if (domain) {
    const d = domain.toLowerCase().replace(/\.$/, "");
    if (n === d) return "@";
    if (n.endsWith(`.${d}`)) {
      n = n.slice(0, -(d.length + 1));
      // Strip the zone exactly once. A remainder that still is, or still ends
      // in, the zone (e.g. "example.com.example.com") is ambiguous, and a
      // second pass would turn it into the apex, so it is rejected outright.
      // This keeps the function idempotent.
      if (n === d || n.endsWith(`.${d}`)) {
        throw new Error(
          `Record name repeats the zone name and is ambiguous: "${name}". Use a zone-relative name (www, @) instead.`,
        );
      }
    }
  }
  const labels = n.split(".");
  labels.forEach((l, i) => {
    if (l === "*" && i === 0) return;
    if (!LABEL_RE.test(l)) throw new Error(`${RECORD_NAME_RULE}: "${name}"`);
  });
  return n;
}

/** True when {@link normalizeRecordName} accepts `name`. Used by zod refinements. */
export function isValidRecordName(name: string): boolean {
  try {
    normalizeRecordName(name);
    return true;
  } catch {
    return false;
  }
}

/**
 * Build the v1 records path for a domain, optionally narrowed by type and
 * name. The name is normalised first, and the result is checked against what
 * a URL parser makes of it, so no dot segment or separator can ever turn a
 * type/name request into a whole-type or whole-zone request.
 */
export function recordsPath(
  domain: string,
  type?: string,
  name?: string,
): string {
  const d = normalizeDomain(domain);
  let p = `/v1/domains/${encodeURIComponent(d)}/records`;
  if (type) {
    const t = type.trim().toUpperCase();
    if (!(DNS_RECORD_TYPES as readonly string[]).includes(t)) {
      throw new Error(`Unknown DNS record type: ${type}`);
    }
    p += `/${t}`;
    if (name !== undefined) {
      // The name must already be normalised by the caller, so the string the
      // guards checked is exactly the string that goes into the path.
      if (normalizeRecordName(name, d) !== name) {
        throw new Error(
          `recordsPath requires a normalised record name; got "${name}"`,
        );
      }
      const n = name;
      p += `/${encodeURIComponent(n).replace(/%40/g, "@")}`;
    }
  } else if (name !== undefined) {
    throw new Error("A record name filter requires a record type");
  }
  if (new URL(p, "https://path-check.invalid").pathname !== p) {
    throw new Error(`Refusing ambiguous records path: ${p}`);
  }
  return p;
}

/** Throw a clear error unless `value` is an array. */
export function requireArray(value: unknown, what: string): unknown[] {
  if (!Array.isArray(value)) {
    throw new Error(
      `GoDaddy returned ${
        value === null ? "an empty body" : `a ${typeof value}`
      } where ${what} (an array) was expected`,
    );
  }
  return value;
}

/** Throw a clear error unless `value` is a non-null, non-array object. */
export function requireObject(
  value: unknown,
  what: string,
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(
      `GoDaddy returned ${
        value === null ? "an empty body" : `a ${typeof value}`
      } where ${what} (an object) was expected`,
    );
  }
  return value as Record<string, unknown>;
}

/** A paged listing and whether a cap or a paging fault cut it short. */
export interface PagedResult<T> {
  /** Items collected. */
  items: T[];
  /** True when more items may exist than were returned. */
  truncated: boolean;
}

/**
 * List every domain on the account, following `marker` pagination
 * (`limit` up to 1000 per page; the marker is the last domain of the previous
 * page). Stops at `maxItems`, and reports `truncated` when it stopped on a
 * full page (a cap or a repeated marker) rather than at the end of the list.
 */
export async function listAllDomains(
  g: GoDaddyGlobalArgs,
  query: Record<string, string | undefined>,
  maxItems: number,
): Promise<PagedResult<Record<string, unknown>>> {
  const out: Array<Record<string, unknown>> = [];
  const seen = new Set<string>();
  let marker: string | undefined;
  for (let page = 0; page < 1000; page++) {
    if (out.length >= maxItems) return { items: out, truncated: true };
    const limit = Math.min(1000, maxItems - out.length);
    const batch = requireArray(
      await godaddyRequest(g, "/v1/domains", {
        query: { ...query, limit, marker },
      }),
      "the domain list",
    ) as Array<Record<string, unknown>>;
    let added = 0;
    for (const d of batch) {
      const key = String(d.domain ?? d.domainId);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(d);
      added++;
    }
    if (batch.length < limit) return { items: out, truncated: false };
    const last = batch[batch.length - 1];
    if (added === 0 || typeof last.domain !== "string") {
      return { items: out, truncated: true };
    }
    marker = last.domain;
  }
  return { items: out, truncated: true };
}

/** Maximum record pages fetched before a listing is reported truncated. */
export const MAX_RECORD_PAGES = 200;

/** Record types whose `data` is a hostname, compared case-insensitively. */
const HOSTNAME_TYPES = new Set(["CNAME", "MX", "NS", "SRV", "PTR"]);

/**
 * Stable identity for a record: type, name, and value fields. Names, and the
 * data of hostname-valued types, are compared case-insensitively and without
 * a trailing dot, matching DNS semantics.
 */
export function recordKey(r: Partial<DnsRecord>): string {
  const type = String(r.type ?? "").toUpperCase();
  let data = r.data;
  if (typeof data === "string" && HOSTNAME_TYPES.has(type)) {
    data = data.trim().toLowerCase().replace(/\.$/, "");
  }
  return JSON.stringify([
    type,
    typeof r.name === "string" ? r.name.toLowerCase() : r.name,
    data,
    r.priority ?? null,
    r.weight ?? null,
    r.port ?? null,
    r.service ?? null,
    r.protocol ?? null,
  ]);
}

/**
 * List DNS records for a domain, optionally narrowed by type and name, paging
 * with GoDaddy's 1-based page index in `offset`. Records are de-duplicated.
 * Paging stops, with `truncated: true`, at {@link MAX_RECORD_PAGES} full pages
 * or when a full page adds nothing new (an API that ignores `offset` would
 * otherwise loop to the cap).
 */
export async function listAllRecords(
  g: GoDaddyGlobalArgs,
  domain: string,
  type?: string,
  name?: string,
  pageSize = 500,
): Promise<PagedResult<DnsRecord>> {
  const path = recordsPath(domain, type, name);
  const out: DnsRecord[] = [];
  const seen = new Set<string>();
  for (let page = 1; page <= MAX_RECORD_PAGES; page++) {
    const batch = requireArray(
      await godaddyRequest(g, path, {
        query: { limit: pageSize, offset: page },
      }),
      "a DNS record list",
    ) as DnsRecord[];
    let added = 0;
    for (const r of batch) {
      const k = recordKey(r);
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(r);
      added++;
    }
    if (batch.length < pageSize) return { items: out, truncated: false };
    if (added === 0) return { items: out, truncated: true };
  }
  return { items: out, truncated: true };
}

/**
 * Server-assigned v3 DNS record ID. GoDaddy documents it only as an opaque
 * string, and live IDs are not URL-safe: besides UUIDs they include forms
 * such as `<1234567890>-[1000]-0a1b2c3d-...` (seen 2026-12-14). The client
 * therefore accepts any ID without whitespace, `/`, `\`, `?`, `#` or `%`, and
 * not `.` or `..`, and percent-encodes it into the path, so an ID can never
 * add or remove a path segment.
 */
export const RECORD_ID_RE = /^(?!\.{1,2}$)[^\s/\\?#%]{1,512}$/;

/** Largest page the v3 record listing accepts (`pageSize` maximum). */
export const V3_PAGE_SIZE = 100;

/**
 * Percent-encode one path segment the way OpenAPI 3 requires for a `simple`
 * style path parameter: every character outside RFC 3986's unreserved set
 * (`A-Z a-z 0-9 - . _ ~`) is encoded. `encodeURIComponent` leaves the
 * sub-delimiters `! ' ( ) *` bare, so those are encoded here as well; a
 * generated client for GoDaddy's domains-v3 spec would send the same bytes.
 */
export function encodePathSegment(segment: string): string {
  return encodeURIComponent(segment).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Build a v3 DNS record path: `/v3/domains/zones/{zone}/dns-records`, or one
 * record under it when `recordId` is given. The zone is normalised and the
 * record ID must match {@link RECORD_ID_RE}.
 */
export function dnsRecordsV3Path(domain: string, recordId?: string): string {
  const d = normalizeDomain(domain);
  let p = `/v3/domains/zones/${encodeURIComponent(d)}/dns-records`;
  if (recordId !== undefined) {
    if (!RECORD_ID_RE.test(recordId)) {
      throw new Error(`Not a valid DNS record ID: ${JSON.stringify(recordId)}`);
    }
    // domains-v3.json declares recordId as a plain `type: string` path
    // parameter (no format, no pattern; its example is base64url). OpenAPI 3
    // path parameters are percent-encoded per RFC 3986, so the ID is sent
    // encoded rather than raw.
    p += `/${encodePathSegment(recordId)}`;
  }
  if (new URL(p, "https://path-check.invalid").pathname !== p) {
    throw new Error(`Refusing ambiguous records path: ${p}`);
  }
  return p;
}

/**
 * List DNS records through the v3 API (`GET /v3/domains/zones/{zone}/dns-records`),
 * optionally filtered by type and/or name (GoDaddy ANDs the two). Each record
 * carries its `recordId`. Pages are 1-based `page` numbers of up to
 * {@link V3_PAGE_SIZE}; paging stops on a short page or a full page whose
 * `links` has no `rel=next`, or, with `truncated: true`, at
 * {@link MAX_RECORD_PAGES} pages, on a full page with no `links` array at all,
 * or when a full page adds no new record ID.
 */
export async function listAllRecordsV3(
  g: GoDaddyGlobalArgs,
  domain: string,
  type?: string,
  name?: string,
): Promise<PagedResult<DnsRecord & { recordId: string }>> {
  const path = dnsRecordsV3Path(domain);
  const out: Array<DnsRecord & { recordId: string }> = [];
  const seen = new Set<string>();
  for (let page = 1; page <= MAX_RECORD_PAGES; page++) {
    const body = requireObject(
      await godaddyRequest(g, path, {
        query: { type, name, page, pageSize: V3_PAGE_SIZE },
      }),
      "a v3 DNS record page",
    );
    const batch = requireArray(body.items, "the v3 record items") as Array<
      DnsRecord & { recordId: string }
    >;
    let added = 0;
    for (const r of batch) {
      if (typeof r.recordId !== "string") {
        throw new Error("GoDaddy returned a v3 DNS record with no recordId");
      }
      if (seen.has(r.recordId)) continue;
      seen.add(r.recordId);
      out.push(r);
      added++;
    }
    if (batch.length < V3_PAGE_SIZE) return { items: out, truncated: false };
    // A full page without a `links` array cannot say whether more records
    // follow, so the result is flagged truncated rather than assumed whole.
    if (!Array.isArray(body.links)) return { items: out, truncated: true };
    const links = body.links as Array<Record<string, unknown>>;
    if (!links.some((l) => l?.rel === "next")) {
      return { items: out, truncated: false };
    }
    if (added === 0) return { items: out, truncated: true };
  }
  return { items: out, truncated: true };
}

/** Contact blocks on a domain detail record (personal data). */
const CONTACT_KEYS = [
  "contactRegistrant",
  "contactAdmin",
  "contactBilling",
  "contactTech",
  "contacts",
];

/**
 * Strip secrets and personal data from a domain record before it is stored.
 * `authCode` (the transfer secret) is always removed. Contact blocks are
 * removed unless `includeContacts` is true.
 */
export function redactDomainDetail(
  detail: Record<string, unknown>,
  includeContacts: boolean,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...detail };
  const redacted: string[] = [];
  if ("authCode" in out) {
    delete out.authCode;
    redacted.push("authCode");
  }
  if (!includeContacts) {
    for (const k of CONTACT_KEYS) {
      if (k in out) {
        delete out[k];
        redacted.push(k);
      }
    }
  }
  out.redactedFields = redacted;
  return out;
}

/** Convert GoDaddy's currency micro-units (1/1,000,000) to a decimal amount. */
export function microsToAmount(micros: unknown): number | null {
  return typeof micros === "number" ? micros / 1_000_000 : null;
}

/**
 * Collision-free data instance name for a domain. Dots become `-` and literal
 * hyphens become `--`; because a valid domain label never starts or ends with
 * a hyphen, `a.b.example.com` (`a-b-example-com`) and `a-b.example.com`
 * (`a--b-example-com`) differ.
 */
export function domainSlug(domain: string): string {
  return domain.toLowerCase().replace(/-/g, "--").replace(/\./g, "-");
}

/** Short, synchronous FNV-1a hash (8 hex chars) used to disambiguate slugs. */
export function shortHash(value: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < value.length; i++) {
    h ^= value.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

/** Turn an arbitrary string into a data-instance-safe slug. */
export function slugify(value: string): string {
  const s = value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(
    /^-+|-+$/g,
    "",
  );
  return s || "item";
}

/** Structured logger surface used by these models. Only `info` is visible without `-v`. */
export interface MethodLogger {
  /** Log an informational message. */
  info: (msg: string, props?: Record<string, unknown>) => void;
}

/** Handle returned by `writeResource`. */
export interface DataHandle {
  /** Data artifact name. */
  name: string;
}

/** Method context fields these models use. */
export interface MethodContext {
  /** Validated global arguments from the model definition. */
  globalArgs: GoDaddyGlobalArgs;
  /** Structured logger for progress and diagnostics. */
  logger: MethodLogger;
  /** Persist a structured resource under one of the model's specs. */
  writeResource: (
    spec: string,
    instance: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
}

/**
 * Re-read a domain until `done` accepts it or the timeout passes.
 *
 * GoDaddy applies a `PATCH /v1/domains/{domain}` (nameservers, lock)
 * asynchronously: the request succeeds at once, but a read straight afterwards
 * still shows the old value for several seconds (measured 2026-10-09: the
 * unlock showed within about 15 seconds, nameservers within a minute). Writes
 * must therefore poll before reporting what changed.
 */
export async function readDomainUntil(
  g: GoDaddyGlobalArgs,
  path: string,
  done: (detail: Record<string, unknown>) => boolean,
  opts: { timeoutMs?: number; intervalMs?: number } = {},
): Promise<{ detail: Record<string, unknown>; settled: boolean }> {
  const deadline = Date.now() + (opts.timeoutMs ?? 90_000);
  const interval = opts.intervalMs ?? 5_000;
  for (;;) {
    const detail = requireObject(
      await godaddyRequest(g, path),
      "domain detail",
    );
    if (done(detail)) return { detail, settled: true };
    if (Date.now() + interval > deadline) return { detail, settled: false };
    await delay(interval);
  }
}
