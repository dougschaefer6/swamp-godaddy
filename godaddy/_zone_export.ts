/**
 * Turn a GoDaddy-hosted zone into something another DNS host can load.
 *
 * GoDaddy's record list mixes three kinds of entry, and only one of them is
 * real DNS:
 *
 * 1. **Portable records** — ordinary A, CNAME, MX, TXT, SRV, CAA and delegated
 *    NS records. These are converted to a canonical form ({@link PortableRecord})
 *    and rendered as a BIND zone file.
 * 2. **GoDaddy plumbing** — apex NS and SOA (the new host assigns its own), and
 *    `_domainconnect` (GoDaddy's Domain Connect discovery record). These are
 *    dropped with a reason.
 * 3. **GoDaddy features dressed as records** — an apex A record pointing at
 *    GoDaddy's forwarding service, and A records whose "address" is a label
 *    such as `Parked` or `WebsiteBuilder Site`. Copying these does nothing
 *    useful: forwarding must be rebuilt as a redirect at the new host, and the
 *    labels are not addresses at all. They are reported, never exported.
 *
 * The canonical {@link PortableRecord} form is also what a parity check at the
 * new host compares against, so it is deliberately simple: FQDN names without
 * a trailing dot, hostnames lower-cased without a trailing dot, TXT as the raw
 * unquoted string, MX/SRV priority as a separate field, and SRV content as
 * `weight port target`.
 */

import type { DnsRecord } from "./_client.ts";

/**
 * Addresses of GoDaddy's domain-forwarding front end. An apex A record with one
 * of these values means "this domain is forwarded", not "this site is hosted
 * here".
 */
export const GODADDY_FORWARDING_IPS = new Set([
  "15.197.225.128",
  "3.33.251.168",
  "15.197.142.173",
  "3.33.152.147",
]);

/** Hostname suffixes of GoDaddy services that may stop answering once a domain leaves. */
const GODADDY_SERVICE_SUFFIXES = [
  "godaddy.com",
  "secureserver.net",
  "domaincontrol.com",
  "onsecureserver.net",
];

/** One record in the host-neutral form used for export and parity checks. */
export interface PortableRecord {
  /** Record type, upper-case. */
  type: string;
  /** Fully qualified name, lower-case, no trailing dot. */
  name: string;
  /** Canonical content; see the module comment. */
  content: string;
  /** MX and SRV priority. */
  priority?: number;
  /** TTL in seconds. */
  ttl: number;
  /** Set when the record points at a GoDaddy service that may stop working. */
  note?: string;
}

/** A GoDaddy record that was not exported, and why. */
export interface ExcludedRecord {
  /** The record as GoDaddy returned it. */
  record: DnsRecord;
  /** `dropped` (GoDaddy plumbing), `forwarding`, or `unportable` (needs a decision). */
  kind: "dropped" | "forwarding" | "unportable";
  /** Why it was not exported. */
  reason: string;
}

/** Result of classifying one zone. */
export interface ZoneConversion {
  /** Records to load at the new host. */
  records: PortableRecord[];
  /** Records left behind, each with a reason. */
  excluded: ExcludedRecord[];
  /**
   * Hosts that resolve to GoDaddy forwarding: the apex when its A record is a
   * forwarding address, plus every CNAME that points at the apex. These need a
   * redirect at the new host.
   */
  forwardedHosts: string[];
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const HOSTNAME_TYPES = new Set(["CNAME", "NS", "MX", "SRV"]);

function isIp(type: string, data: string): boolean {
  if (type === "A") return IPV4.test(data);
  // Loose IPv6 check: hex groups and colons, at least two colons.
  return /^[0-9a-f:]+$/i.test(data) && (data.match(/:/g) ?? []).length >= 2;
}

/** `@` or a zone-relative name to an FQDN (lower-case, no trailing dot). */
export function toFqdn(name: string, domain: string): string {
  const n = name.trim().toLowerCase().replace(/\.$/, "");
  return n === "@" || n === "" ? domain : `${n}.${domain}`;
}

/** GoDaddy hostname data (`@`, FQDN, or FQDN with a dot) to canonical form. */
export function canonicalHost(data: string, domain: string): string {
  const d = data.trim().toLowerCase().replace(/\.$/, "");
  return d === "@" ? domain : d;
}

function godaddyServiceNote(host: string): string | undefined {
  return GODADDY_SERVICE_SUFFIXES.some((s) =>
      host === s || host.endsWith(`.${s}`)
    )
    ? `Points at a GoDaddy service (${host}); it may stop working once the domain leaves GoDaddy`
    : undefined;
}

/**
 * Classify every record in a GoDaddy zone. Pure: no network access. Duplicate
 * records (GoDaddy sometimes lists the same record twice) are collapsed.
 */
export function convertZone(
  domain: string,
  input: DnsRecord[],
): ZoneConversion {
  const records: PortableRecord[] = [];
  const excluded: ExcludedRecord[] = [];
  const seen = new Set<string>();
  let apexForwarded = false;

  for (const r of input) {
    const type = String(r.type).toUpperCase();
    const name = String(r.name ?? "@").toLowerCase();
    const data = String(r.data ?? "").trim();
    const ttl = typeof r.ttl === "number" && r.ttl > 0 ? r.ttl : 3600;

    if (type === "SOA") {
      excluded.push({
        record: r,
        kind: "dropped",
        reason: "SOA is generated by the DNS host",
      });
      continue;
    }
    if (type === "NS" && name === "@") {
      excluded.push({
        record: r,
        kind: "dropped",
        reason: "Apex NS is assigned by the new DNS host",
      });
      continue;
    }
    if (name === "_domainconnect") {
      excluded.push({
        record: r,
        kind: "dropped",
        reason: "GoDaddy Domain Connect discovery record",
      });
      continue;
    }
    if (type === "A" && name === "@" && GODADDY_FORWARDING_IPS.has(data)) {
      apexForwarded = true;
      excluded.push({
        record: r,
        kind: "forwarding",
        reason:
          "Apex points at GoDaddy domain forwarding; rebuild it as a redirect",
      });
      continue;
    }
    if ((type === "A" || type === "AAAA") && !isIp(type, data)) {
      excluded.push({
        record: r,
        kind: "unportable",
        reason:
          `"${data}" is a GoDaddy placeholder, not an address; decide what this host should serve`,
      });
      continue;
    }

    let rec: PortableRecord;
    if (type === "SRV") {
      const service = String(r.service ?? "").toLowerCase();
      const protocol = String(r.protocol ?? "").toLowerCase();
      if (!service || !protocol || r.port === undefined) {
        excluded.push({
          record: r,
          kind: "unportable",
          reason: "SRV record is missing service, protocol or port",
        });
        continue;
      }
      const target = canonicalHost(data, domain);
      rec = {
        type,
        name: toFqdn(
          name === "@"
            ? `${service}.${protocol}`
            : `${service}.${protocol}.${name}`,
          domain,
        ),
        content: `${r.weight ?? 0} ${r.port} ${target}`,
        priority: r.priority ?? 0,
        ttl,
        note: godaddyServiceNote(target),
      };
    } else if (HOSTNAME_TYPES.has(type)) {
      const host = canonicalHost(data, domain);
      rec = {
        type,
        name: toFqdn(name, domain),
        content: host,
        ...(type === "MX" ? { priority: r.priority ?? 0 } : {}),
        ttl,
        note: godaddyServiceNote(host),
      };
    } else {
      rec = { type, name: toFqdn(name, domain), content: data, ttl };
    }
    if (rec.note === undefined) delete rec.note;

    const key = recordIdentity(rec);
    if (seen.has(key)) continue;
    seen.add(key);
    records.push(rec);
  }

  // Any CNAME aimed at a forwarded apex is forwarded too: at the new host it
  // would resolve to a placeholder address, so it moves to the redirect.
  const forwardedHosts: string[] = [];
  if (apexForwarded) {
    forwardedHosts.push(domain);
    for (let i = records.length - 1; i >= 0; i--) {
      const rec = records[i];
      if (rec.type === "CNAME" && rec.content === domain) {
        forwardedHosts.push(rec.name);
        excluded.push({
          record: {
            type: "CNAME",
            name: rec.name,
            data: "@",
            ttl: rec.ttl,
          } as DnsRecord,
          kind: "forwarding",
          reason:
            "CNAME to a forwarded apex; rebuild it as part of the redirect",
        });
        records.splice(i, 1);
      }
    }
  }

  return { records, excluded, forwardedHosts };
}

/** Identity of a canonical record, ignoring TTL and notes. */
export function recordIdentity(
  r: Pick<PortableRecord, "type" | "name" | "content" | "priority">,
): string {
  return JSON.stringify([
    r.type.toUpperCase(),
    r.name.toLowerCase(),
    r.content,
    r.priority ?? null,
  ]);
}

/** Quote a TXT value for a zone file, splitting it into 255-byte strings. */
export function quoteTxt(value: string): string {
  const bytes = new TextEncoder().encode(value);
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += 255) {
    chunks.push(new TextDecoder().decode(bytes.slice(i, i + 255)));
  }
  if (chunks.length === 0) chunks.push("");
  return chunks.map((c) => `"${c.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`)
    .join(" ");
}

/** Render canonical records as a BIND zone file (no SOA or apex NS). */
export function toBind(domain: string, records: PortableRecord[]): string {
  const lines = [
    `; ${domain} exported from GoDaddy`,
    `$ORIGIN ${domain}.`,
  ];
  for (const r of records) {
    let rdata: string;
    switch (r.type) {
      case "CNAME":
      case "NS":
        rdata = `${r.content}.`;
        break;
      case "MX":
        rdata = `${r.priority ?? 0} ${r.content}.`;
        break;
      case "SRV":
        rdata = `${r.priority ?? 0} ${r.content}.`;
        break;
      case "TXT":
        rdata = quoteTxt(r.content);
        break;
      default:
        rdata = r.content;
    }
    lines.push(`${r.name}.\t${r.ttl}\tIN\t${r.type}\t${rdata}`);
  }
  return lines.join("\n") + "\n";
}

/** Where a forwarded host redirects today, read from its HTTP response. */
export interface ForwardingProbe {
  /** Host probed. */
  host: string;
  /** HTTP status, or 0 when no response arrived. */
  status: number;
  /** Redirect target from the Location header, or null. */
  location: string | null;
  /** Error text when the probe failed. */
  error?: string;
}

/**
 * Ask a forwarded host where it redirects. GoDaddy's forwarding API refuses
 * Personal Access Tokens, so the forwarding target is read from the service
 * itself: a plain HTTP GET with redirects not followed.
 */
export async function probeForwarding(
  host: string,
  timeoutMs = 10000,
): Promise<ForwardingProbe> {
  try {
    const res = await fetch(`http://${host}/`, {
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    await res.body?.cancel();
    return { host, status: res.status, location: res.headers.get("location") };
  } catch (err) {
    return {
      host,
      status: 0,
      location: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Whether the parent zone publishes a DS record for `domain` (DNSSEC on), read
 * over DNS-over-HTTPS. Returns null when the lookup itself failed.
 */
export async function hasDsRecord(
  domain: string,
  timeoutMs = 10000,
): Promise<boolean | null> {
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${
        encodeURIComponent(domain)
      }&type=DS`,
      {
        headers: { accept: "application/dns-json" },
        signal: AbortSignal.timeout(timeoutMs),
      },
    );
    if (!res.ok) return null;
    const body = await res.json() as {
      Status?: number;
      Answer?: Array<{ type: number }>;
    };
    if (body.Status !== 0 && body.Status !== 3) return null;
    return (body.Answer ?? []).some((a) => a.type === 43);
  } catch {
    return null;
  }
}
