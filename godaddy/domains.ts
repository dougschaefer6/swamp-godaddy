import { z } from "npm:zod@4.3.6";
import {
  domainSlug,
  GoDaddyApiError,
  GoDaddyGlobalArgsSchema,
  godaddyRequest,
  listAllDomains,
  type MethodContext,
  normalizeDomain,
  readDomainUntil,
  redactDomainDetail,
  requireObject,
} from "./_client.ts";
import { hasDsRecord } from "./_zone_export.ts";

const ListDomainsArgs = z.object({
  statuses: z.array(z.string()).optional().describe(
    'Only include domains whose status is in this set, e.g. ["ACTIVE"]',
  ),
  statusGroups: z.array(
    z.enum([
      "INACTIVE",
      "PRE_REGISTRATION",
      "REDEMPTION",
      "RENEWABLE",
      "VERIFICATION_ICANN",
      "VISIBLE",
    ]),
  ).optional().describe("Only include domains in any of these status groups"),
  includeNameServers: z.boolean().default(true).describe(
    "Ask GoDaddy to include each domain's nameservers (they are null otherwise)",
  ),
  modifiedSince: z.string().optional().describe(
    "Only include domains modified since this ISO date-time",
  ),
  maxItems: z.number().int().positive().default(10000).describe(
    "Stop after this many domains",
  ),
});

const GetDomainArgs = z.object({
  domain: z.string().describe("Domain name, e.g. example.com"),
  includeContacts: z.boolean().default(false).describe(
    "Keep registrant/admin/billing/tech contact blocks (personal data). The transfer authCode is always removed.",
  ),
});

const ApiUsageArgs = z.object({
  month: z.string().regex(/^\d{4}-\d{2}$/).optional().describe(
    "Month as yyyy-mm. Defaults to the current UTC month. GoDaddy keeps three months.",
  ),
  includeDetail: z.boolean().default(true).describe(
    "Include per-request-path detail records",
  ),
});

const TransferReadinessArgs = z.object({
  domains: z.array(z.string()).min(1).describe(
    'Domains to assess, e.g. data.latest("<this model>", "all").attributes.domains',
  ),
});

const HOSTNAME_RE =
  /^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

const SetNameserversArgs = z.object({
  domain: z.string().describe("Domain name, e.g. example.com"),
  nameServers: z.array(
    z.string().transform((s) => s.trim().toLowerCase().replace(/\.$/, ""))
      .refine((s) => HOSTNAME_RE.test(s), "Not a valid nameserver hostname"),
  ).min(2).max(13).describe(
    "The complete new nameserver set, e.g. the two Cloudflare assigns to the zone",
  ),
  dryRun: z.boolean().default(true).describe(
    "When true (the default) only record the planned change; nothing is sent to GoDaddy",
  ),
});

const RemovePrivacyArgs = z.object({
  domain: z.string().describe("Domain name, e.g. example.com"),
  allowExposeWhois: z.boolean().default(false).describe(
    "GoDaddy's free privacy tier cannot be cancelled (DELETE answers 409); it is switched off only by exposing WHOIS, which publishes the registrant contact data and records an EXPOSE_WHOIS legal consent on the owner's behalf. When false (the default) that 409 fails the method and nothing changes; set true only with the domain owner's agreement",
  ),
  consentIp: z.union([z.ipv4(), z.ipv6()]).optional().describe(
    "IP address recorded as agreedBy on the EXPOSE_WHOIS consent (used only when allowExposeWhois is true). Defaults to this machine's public IP, looked up from https://1.1.1.1/cdn-cgi/trace at apply time",
  ),
  dryRun: z.boolean().default(true).describe(
    "When true (the default) only report whether privacy is on and which path an apply would take; nothing is sent to GoDaddy",
  ),
});

const PrepareTransferArgs = z.object({
  domain: z.string().describe("Domain name, e.g. example.com"),
  dryRun: z.boolean().default(true).describe(
    "When true (the default) only report what would happen; the domain is not unlocked",
  ),
});

/** This machine's public IP, read from Cloudflare's trace endpoint. */
async function publicIp(): Promise<string> {
  const res = await fetch("https://1.1.1.1/cdn-cgi/trace", {
    signal: AbortSignal.timeout(10000),
  });
  const ip = /^ip=(.+)$/m.exec(await res.text())?.[1]?.trim();
  if (!ip) {
    throw new Error("Could not determine the public IP for the WHOIS consent");
  }
  return ip;
}

/** Days from now until an ISO date (negative when past); null when absent. */
function daysUntil(iso: unknown): number | null {
  if (typeof iso !== "string") return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.floor((t - Date.now()) / 86_400_000);
}

/**
 * `@dougschaefer/godaddy-domains` model — read-only inventory of the domains
 * registered on a GoDaddy account, via the v1 Domains API with a Personal
 * Access Token.
 *
 * `listDomains` fans out one `domain` resource per registration plus a single
 * `domainIndex` summary, so workflows can address either one domain or the
 * whole portfolio with CEL. `getDomain` reads full registration detail with
 * the transfer `authCode` always stripped and contact blocks stripped unless
 * requested. `apiUsage` reads GoDaddy's own monthly request counters for the
 * token, which is the only way to see how close the account is to its rate
 * limit (the API does not send RateLimit headers on success).
 *
 * Four methods support moving a domain to another registrar or DNS host.
 * `transferReadiness` is read-only and reports what blocks a transfer.
 * `setNameservers`, `removePrivacy` and `prepareTransfer` change the domain
 * and are dry-run by default; `removePrivacy` exposes WHOIS on GoDaddy's free
 * privacy tier only when called with `allowExposeWhois: true`. `prepareTransfer` unlocks the domain and confirms GoDaddy holds a
 * transfer `authCode`, without storing it: a stored code cannot be passed to a
 * later workflow step anyway (swamp refuses to evaluate a vault reference that
 * arrives as data), so the gaining registrar's step reads it from GoDaddy at
 * transfer time. Nothing here registers, renews, or initiates a
 * transfer.
 */
export const model = {
  type: "@dougschaefer/godaddy-domains",
  version: "2026.12.14.2",
  globalArguments: GoDaddyGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.10.07.1",
      description:
        "Add transferReadiness, setNameservers and prepareTransfer; no globalArguments change",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.1",
      description:
        "No globalArguments change; ships with the v3 DNS record-ID methods. removePrivacy no longer falls back to exposing WHOIS on GoDaddy's free privacy tier unless called with allowExposeWhois: true; without it the 409 fails the method and nothing changes. privacyChange records gain freeTierFallback (exposeWhois or refuse)",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "License metadata only. No change to globalArguments, methods or resource data.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    domain: {
      description:
        "One registered domain from the account list: status, expiry, renewal and lock flags, nameservers",
      schema: z.object({
        domain: z.string(),
        status: z.string().optional(),
        expires: z.string().optional(),
        renewAuto: z.boolean().optional(),
        locked: z.boolean().optional(),
        nameServers: z.array(z.string()).nullable().optional(),
        redactedFields: z.array(z.string()),
        capturedAt: z.iso.datetime(),
        // passthrough() is deliberate: keep vendor fields GoDaddy adds later.
      }).passthrough(),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    domainIndex: {
      description:
        "Portfolio summary: domain count, counts by status, and the list of domain names",
      schema: z.object({
        count: z.number(),
        empty: z.boolean(),
        truncated: z.boolean(),
        statusCounts: z.record(z.string(), z.number()),
        domains: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    domainDetail: {
      description:
        "Full registration detail for one domain, with authCode removed and contacts removed unless requested",
      schema: z.object({
        domain: z.string(),
        status: z.string().optional(),
        expires: z.string().optional(),
        renewAuto: z.boolean().optional(),
        locked: z.boolean().optional(),
        nameServers: z.array(z.string()).nullable().optional(),
        redactedFields: z.array(z.string()),
        capturedAt: z.iso.datetime(),
        // passthrough() is deliberate: keep vendor fields GoDaddy adds later.
      }).passthrough(),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    transferReadiness: {
      description:
        "What stands between one domain and a registrar transfer: status, locks, Domain Protection, DNSSEC, expiry, and the 60-day rule",
      schema: z.object({
        domain: z.string(),
        ready: z.boolean(),
        blockers: z.array(z.string()),
        steps: z.array(z.string()),
        warnings: z.array(z.string()),
        status: z.string().nullable(),
        locked: z.boolean().nullable(),
        transferProtected: z.boolean().nullable(),
        dnssec: z.boolean().nullable(),
        expires: z.string().nullable(),
        daysToExpiry: z.number().nullable(),
        nameServers: z.array(z.string()).nullable(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    transferReadinessIndex: {
      description: "Summary of one transferReadiness run",
      schema: z.object({
        ready: z.array(z.string()),
        blocked: z.array(z.object({
          domain: z.string(),
          blockers: z.array(z.string()),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    nameserverChange: {
      description:
        "A planned (dry-run) or applied nameserver change: before, planned, and after",
      schema: z.object({
        domain: z.string(),
        dryRun: z.boolean(),
        applied: z.boolean(),
        before: z.array(z.string()),
        planned: z.array(z.string()),
        after: z.array(z.string()).nullable(),
        settled: z.boolean().nullable().describe(
          "True once GoDaddy shows the planned nameservers; false if it still did not after 90s; null when nothing was applied",
        ),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 50,
    },
    transferUnlock: {
      description:
        "A domain unlocked for transfer, and whether GoDaddy holds an authCode for it. The code itself is never stored; the gaining registrar's step reads it from GoDaddy at transfer time",
      schema: z.object({
        domain: z.string(),
        unlocked: z.boolean(),
        authCodeAvailable: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    privacyChange: {
      description:
        "A planned or applied removal of Domains By Proxy privacy, with the privacy state before and after",
      schema: z.object({
        domain: z.string(),
        dryRun: z.boolean(),
        applied: z.boolean(),
        before: z.boolean(),
        after: z.boolean().nullable(),
        settled: z.boolean().nullable(),
        method: z.enum(["cancel", "exposeWhois"]).nullable().describe(
          "cancel: paid Domains By Proxy cancelled; exposeWhois: GoDaddy's free privacy switched off by exposing WHOIS",
        ),
        freeTierFallback: z.enum(["exposeWhois", "refuse"]).nullish()
          .describe(
            "What an apply does if GoDaddy refuses the cancel as free privacy: exposeWhois (allowExposeWhois was true) or refuse (fail with nothing changed). Null when privacy was already off",
          ),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    transferPlan: {
      description: "Dry-run result of prepareTransfer: what would be done",
      schema: z.object({
        domain: z.string(),
        wouldUnlock: z.boolean(),
        transferProtected: z.boolean(),
        notes: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    apiUsage: {
      description: "GoDaddy Domains API request counts for one month",
      schema: z.object({
        month: z.string(),
        total: z.number().nullable(),
        capturedAt: z.iso.datetime(),
        // passthrough() is deliberate: keep vendor fields GoDaddy adds later.
      }).passthrough(),
      lifetime: "infinite",
      garbageCollection: 12,
    },
  },
  methods: {
    listDomains: {
      description:
        "List every domain on the account (marker-paginated). Writes one `domain` resource per domain and a `domainIndex` summary.",
      arguments: ListDomainsArgs,
      execute: async (
        args: z.infer<typeof ListDomainsArgs>,
        context: MethodContext,
      ) => {
        const query: Record<string, string | undefined> = {
          statuses: args.statuses?.join(","),
          statusGroups: args.statusGroups?.join(","),
          includes: args.includeNameServers ? "nameServers" : undefined,
          modifiedDate: args.modifiedSince,
        };
        context.logger.info("Listing domains (maxItems {max})", {
          max: args.maxItems,
        });
        const { items: domains, truncated } = await listAllDomains(
          context.globalArgs,
          query,
          args.maxItems,
        );
        const capturedAt = new Date().toISOString();
        const handles = [];
        const statusCounts: Record<string, number> = {};
        for (const d of domains) {
          const status = String(d.status ?? "UNKNOWN");
          statusCounts[status] = (statusCounts[status] ?? 0) + 1;
          handles.push(
            await context.writeResource(
              "domain",
              domainSlug(String(d.domain ?? d.domainId)),
              { ...redactDomainDetail(d, false), capturedAt },
            ),
          );
        }
        handles.push(
          await context.writeResource("domainIndex", "all", {
            count: domains.length,
            empty: domains.length === 0,
            truncated,
            statusCounts,
            domains: domains.map((d) => String(d.domain)),
            capturedAt,
          }),
        );
        context.logger.info("Listed {count} domains ({statuses})", {
          count: domains.length,
          statuses: JSON.stringify(statusCounts),
        });
        if (truncated) {
          context.logger.info(
            "Domain list was TRUNCATED at maxItems {max}; more domains may exist",
            { max: args.maxItems },
          );
        }
        return { dataHandles: handles };
      },
    },

    getDomain: {
      description:
        "Get full registration detail for one domain. The transfer authCode is always removed; contacts are removed unless includeContacts is true.",
      arguments: GetDomainArgs,
      execute: async (
        args: z.infer<typeof GetDomainArgs>,
        context: MethodContext,
      ) => {
        const domain = normalizeDomain(args.domain);
        context.logger.info("Reading detail for {domain}", { domain });
        const detail = requireObject(
          await godaddyRequest(
            context.globalArgs,
            `/v1/domains/${encodeURIComponent(domain)}`,
          ),
          "domain detail",
        );
        const clean = redactDomainDetail(detail, args.includeContacts);
        const handle = await context.writeResource(
          "domainDetail",
          domainSlug(domain),
          { ...clean, domain, capturedAt: new Date().toISOString() },
        );
        context.logger.info(
          "Read detail for {domain}: status {status}, expires {expires}",
          { domain, status: detail.status, expires: detail.expires },
        );
        return { dataHandles: [handle] };
      },
    },

    transferReadiness: {
      description:
        "Assess domains for a registrar transfer in one sweep: status, transfer lock, GoDaddy Domain Protection (cannot be turned off by API), DNSSEC (DS at the parent), expiry, and the 60-day rule. Writes one `transferReadiness` per domain and a `transferReadinessIndex`. Read-only.",
      arguments: TransferReadinessArgs,
      execute: async (
        args: z.infer<typeof TransferReadinessArgs>,
        context: MethodContext,
      ) => {
        const domains = [...new Set(args.domains.map(normalizeDomain))];
        const handles = [];
        const ready: string[] = [];
        const blocked: Array<{ domain: string; blockers: string[] }> = [];
        for (const domain of domains) {
          const d = requireObject(
            await godaddyRequest(
              context.globalArgs,
              `/v1/domains/${encodeURIComponent(domain)}`,
            ),
            "domain detail",
          );
          const blockers: string[] = [];
          const steps: string[] = [];
          const warnings: string[] = [];
          const status = typeof d.status === "string" ? d.status : null;
          if (status !== "ACTIVE") {
            blockers.push(`Status is ${status ?? "unknown"}, not ACTIVE`);
          }
          if (d.transferProtected === true) {
            blockers.push(
              "GoDaddy Domain Protection is on. Turn it off in the GoDaddy dashboard (identity verification): the v1 update schema has no transferProtected field (PATCH returns 422 INVALID_PROPERTY) and the customers API refuses PATs.",
            );
          }
          if (d.privacy === true && d.exposeWhois !== true) {
            steps.push(
              "Turn off Domains By Proxy privacy (removePrivacy): while it is on, the proxy registrant objects to every outbound transfer",
            );
          }
          if (d.locked === true) {
            steps.push("Unlock the domain (prepareTransfer)");
          }
          const dnssec = await hasDsRecord(domain);
          if (dnssec === true) {
            blockers.push(
              "DNSSEC is on (DS record at the parent). Remove it at GoDaddy and wait for the DS TTL before changing nameservers.",
            );
          } else if (dnssec === null) {
            warnings.push("DNSSEC state could not be read");
          }
          const eligible = daysUntil(d.transferAwayEligibleAt);
          if (eligible !== null && eligible > 0) {
            blockers.push(
              `Not eligible to transfer away for ${eligible} more day(s) (transferAwayEligibleAt ${d.transferAwayEligibleAt})`,
            );
          }
          for (const field of ["createdAt", "registrarCreatedAt"]) {
            const age = daysUntil(d[field]);
            if (age !== null && age > -60) {
              blockers.push(
                `${field} is ${-age} day(s) ago; ICANN blocks transfers within 60 days`,
              );
            }
          }
          const daysToExpiry = daysUntil(d.expires);
          if (daysToExpiry !== null && daysToExpiry < 15) {
            warnings.push(
              `Expires in ${daysToExpiry} day(s); renew at GoDaddy first, a transfer this close to expiry can fail`,
            );
          } else if (daysToExpiry !== null && daysToExpiry < 45) {
            warnings.push(
              `Expires in ${daysToExpiry} day(s); start the transfer soon, or let GoDaddy renew first`,
            );
          }
          if (d.transferProtected !== true && d.expirationProtected === true) {
            warnings.push(
              "GoDaddy expiration protection is on; check it is not tied to Domain Protection",
            );
          }
          steps.push(
            "Move DNS first: the new registrar requires the zone to be active there",
          );
          const nameServers = Array.isArray(d.nameServers)
            ? (d.nameServers as unknown[]).map((n) => String(n).toLowerCase())
            : null;
          const isReady = blockers.length === 0;
          if (isReady) ready.push(domain);
          else blocked.push({ domain, blockers });
          handles.push(
            await context.writeResource(
              "transferReadiness",
              `${domainSlug(domain)}-readiness`,
              {
                domain,
                ready: isReady,
                blockers,
                steps,
                warnings,
                status,
                locked: typeof d.locked === "boolean" ? d.locked : null,
                transferProtected: typeof d.transferProtected === "boolean"
                  ? d.transferProtected
                  : null,
                dnssec,
                expires: typeof d.expires === "string" ? d.expires : null,
                daysToExpiry,
                nameServers,
                capturedAt: new Date().toISOString(),
              },
            ),
          );
          context.logger.info("{domain}: {verdict}{detail}", {
            domain,
            verdict: isReady ? "ready" : "BLOCKED",
            detail: [...blockers, ...warnings].length
              ? ` (${[...blockers, ...warnings].join("; ")})`
              : "",
          });
        }
        handles.push(
          await context.writeResource("transferReadinessIndex", "all", {
            ready,
            blocked,
            capturedAt: new Date().toISOString(),
          }),
        );
        return { dataHandles: handles };
      },
    },

    setNameservers: {
      description:
        "Point a domain at new nameservers (PATCH /v1/domains/{domain}). Dry-run by default; this moves the domain's DNS to whatever host the nameservers belong to.",
      arguments: SetNameserversArgs,
      execute: async (
        args: z.infer<typeof SetNameserversArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const path = `/v1/domains/${encodeURIComponent(domain)}`;
        const planned = [...new Set(args.nameServers)];
        if (planned.length < 2) {
          throw new Error("At least two distinct nameservers are required");
        }
        const detail = requireObject(
          await godaddyRequest(g, path, { query: { includes: "nameServers" } }),
          "domain detail",
        );
        const before = Array.isArray(detail.nameServers)
          ? (detail.nameServers as unknown[]).map((n) =>
            String(n).toLowerCase().replace(/\.$/, "")
          )
          : [];
        const same = before.length === planned.length &&
          planned.every((n) => before.includes(n));
        let applied = false;
        let after: string[] | null = null;
        let settled: boolean | null = null;
        if (same) {
          context.logger.info("{domain} already uses {ns}; nothing to change", {
            domain,
            ns: planned.join(", "),
          });
        } else if (args.dryRun === false) {
          context.logger.info("Setting {domain} nameservers to {ns}", {
            domain,
            ns: planned.join(", "),
          });
          await godaddyRequest(g, path, {
            method: "PATCH",
            body: { nameServers: planned },
          });
          applied = true;
          const nsOf = (d: Record<string, unknown>) =>
            Array.isArray(d.nameServers)
              ? (d.nameServers as unknown[]).map((n) =>
                String(n).toLowerCase().replace(/\.$/, "")
              )
              : [];
          const { detail: reread, settled: done } = await readDomainUntil(
            g,
            path,
            (d) => {
              const ns = nsOf(d);
              return ns.length === planned.length &&
                planned.every((n) => ns.includes(n));
            },
          );
          after = nsOf(reread);
          settled = done;
          if (!done) {
            context.logger.info(
              "GoDaddy accepted the change but still shows {ns} after 90s; it applies nameserver changes asynchronously. Re-check with getDomain.",
              { ns: after.join(", ") },
            );
          }
        } else {
          context.logger.info(
            "DRY RUN: {domain} would move from {before} to {planned}. Re-run with dryRun: false to apply.",
            { domain, before: before.join(", "), planned: planned.join(", ") },
          );
        }
        const handle = await context.writeResource(
          "nameserverChange",
          `${domainSlug(domain)}-${applied ? "applied" : "dryrun"}`,
          {
            domain,
            dryRun: args.dryRun !== false,
            applied,
            before,
            planned,
            after,
            settled,
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    removePrivacy: {
      description:
        "Cancel Domains By Proxy privacy on a domain (DELETE /v1/domains/{domain}/privacy) and wait for GoDaddy to show it. GoDaddy's free privacy tier refuses the cancel; only with allowExposeWhois: true is it then switched off by exposing WHOIS with an EXPOSE_WHOIS consent (agreedBy consentIp, else this machine's public IP from 1.1.1.1). Needed before a transfer away: the proxy registrant objects to outbound transfers. Dry-run by default.",
      arguments: RemovePrivacyArgs,
      execute: async (
        args: z.infer<typeof RemovePrivacyArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const path = `/v1/domains/${encodeURIComponent(domain)}`;
        const detail = requireObject(
          await godaddyRequest(g, path),
          "domain detail",
        );
        const before = detail.privacy === true;
        let applied = false;
        let after: boolean | null = null;
        let settled: boolean | null = null;
        let method: "cancel" | "exposeWhois" | null = null;
        if (!before || detail.exposeWhois === true) {
          context.logger.info("{domain} has no privacy to remove", { domain });
        } else if (args.dryRun !== false) {
          context.logger.info(
            "DRY RUN: {domain} has privacy on. An apply would DELETE {path}/privacy (cancels paid Domains By Proxy). If GoDaddy answers 409 because this is its free privacy tier, the apply would {fallback}. Re-run with dryRun: false to apply.",
            {
              domain,
              path,
              fallback: args.allowExposeWhois === true
                ? `PATCH exposeWhois: true, publishing WHOIS contact data and recording an EXPOSE_WHOIS consent agreedBy ${
                  args.consentIp ??
                    "this machine's public IP (looked up from 1.1.1.1)"
                }`
                : "stop with an error and change nothing, because allowExposeWhois is not true",
            },
          );
        } else {
          context.logger.info("Cancelling privacy on {domain}", { domain });
          // Paid Domains By Proxy is cancelled with DELETE .../privacy. GoDaddy's
          // free tier refuses that (409 CONFLICTING_STATUS, "Free DBP cannot be
          // canceled") and is switched off by exposing WHOIS instead.
          let freeTier = false;
          try {
            await godaddyRequest(g, `${path}/privacy`, { method: "DELETE" });
          } catch (err) {
            if (
              !(err instanceof GoDaddyApiError && err.status === 409 &&
                /exposeWhoIs/i.test(err.message))
            ) {
              throw err;
            }
            if (args.allowExposeWhois !== true) {
              throw new Error(
                `${domain} has GoDaddy's free privacy tier, which cannot be cancelled (DELETE answered 409). The only way to switch it off is PATCH exposeWhois: true, which publishes the registrant contact data in public WHOIS and records an EXPOSE_WHOIS consent on the owner's behalf. Nothing was changed. With the domain owner's agreement, re-run with allowExposeWhois: true (and optionally consentIp).`,
              );
            }
            freeTier = true;
            context.logger.info(
              "{domain} has free privacy; exposing WHOIS instead (PATCH exposeWhois: true)",
              { domain },
            );
            // GoDaddy requires the owner's consent to publish WHOIS data:
            // agreement key EXPOSE_WHOIS, the consenting client's IP, and when.
            await godaddyRequest(g, path, {
              method: "PATCH",
              body: {
                exposeWhois: true,
                consent: {
                  agreementKeys: ["EXPOSE_WHOIS"],
                  agreedBy: args.consentIp ?? await publicIp(),
                  agreedAt: new Date().toISOString(),
                },
              },
            });
          }
          applied = true;
          const result = await readDomainUntil(
            g,
            path,
            (d) => freeTier ? d.exposeWhois === true : d.privacy !== true,
          );
          method = freeTier ? "exposeWhois" : "cancel";
          after = result.detail.privacy === true;
          settled = result.settled;
          context.logger.info(
            settled
              ? "{domain} privacy is off"
              : "{domain}: GoDaddy accepted the cancellation but still shows privacy on after 90s; re-check with getDomain",
            { domain },
          );
        }
        const handle = await context.writeResource(
          "privacyChange",
          `${domainSlug(domain)}-privacy-${applied ? "applied" : "dryrun"}`,
          {
            domain,
            dryRun: args.dryRun !== false,
            applied,
            before,
            after,
            settled,
            method,
            freeTierFallback: before && detail.exposeWhois !== true
              ? (args.allowExposeWhois === true ? "exposeWhois" : "refuse")
              : null,
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    prepareTransfer: {
      description:
        "Prepare a domain to transfer away: unlock it (waiting for GoDaddy to apply the unlock) and confirm it has a transfer authCode, which is never stored. Refuses while GoDaddy Domain Protection is on. Dry-run by default.",
      arguments: PrepareTransferArgs,
      execute: async (
        args: z.infer<typeof PrepareTransferArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const path = `/v1/domains/${encodeURIComponent(domain)}`;
        const detail = requireObject(
          await godaddyRequest(g, path),
          "domain detail",
        );
        const transferProtected = detail.transferProtected === true;
        const locked = detail.locked === true;
        const notes: string[] = [];
        if (transferProtected) {
          notes.push(
            "GoDaddy Domain Protection is on; turn it off in the GoDaddy dashboard first (identity verification). It has no API path for a PAT: PATCH with transferProtected returns 422 INVALID_PROPERTY.",
          );
        }
        if (args.dryRun !== false || transferProtected) {
          const handle = await context.writeResource(
            "transferPlan",
            `${domainSlug(domain)}-transfer-plan`,
            {
              domain,
              wouldUnlock: locked && !transferProtected,
              transferProtected,
              notes,
              capturedAt: new Date().toISOString(),
            },
          );
          if (transferProtected) {
            throw new Error(`${domain}: ${notes[0]}`);
          }
          context.logger.info(
            "DRY RUN: {domain} would be {action}. Re-run with dryRun: false to apply.",
            { domain, action: locked ? "unlocked" : "left unlocked" },
          );
          return { dataHandles: [handle] };
        }
        if (locked) {
          context.logger.info("Unlocking {domain}", { domain });
          await godaddyRequest(g, path, {
            method: "PATCH",
            body: { locked: false },
          });
        }
        const { detail: fresh, settled } = await readDomainUntil(
          g,
          path,
          (d) => d.locked !== true,
        );
        if (!settled) {
          throw new Error(
            `${domain} still shows as locked 90s after the unlock request (GoDaddy applies it asynchronously). Re-run prepareTransfer; it skips the unlock once the domain shows unlocked.`,
          );
        }
        const authCodeAvailable = typeof fresh.authCode === "string" &&
          fresh.authCode.length > 0;
        if (!authCodeAvailable) {
          throw new Error(`GoDaddy returned no authCode for ${domain}`);
        }
        const handle = await context.writeResource(
          "transferUnlock",
          `${domainSlug(domain)}-transfer-unlock`,
          {
            domain,
            unlocked: true,
            authCodeAvailable,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "{domain} is unlocked and GoDaddy holds its authCode",
          { domain },
        );
        return { dataHandles: [handle] };
      },
    },

    apiUsage: {
      description:
        "Read GoDaddy's monthly API request counts for this credential (GET /v2/domains/usage/{yyyy-mm}).",
      arguments: ApiUsageArgs,
      execute: async (
        args: z.infer<typeof ApiUsageArgs>,
        context: MethodContext,
      ) => {
        const month = args.month ?? new Date().toISOString().slice(0, 7);
        context.logger.info("Reading API usage for {month}", { month });
        const usage = requireObject(
          await godaddyRequest(
            context.globalArgs,
            `/v2/domains/usage/${month}`,
            { query: { includes: args.includeDetail ? "details" : undefined } },
          ),
          "the API usage summary",
        );
        const total = typeof usage.total === "number" ? usage.total : null;
        const handle = await context.writeResource("apiUsage", month, {
          ...usage,
          month,
          total,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info("API usage for {month}: {total} requests", {
          month,
          total,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};
