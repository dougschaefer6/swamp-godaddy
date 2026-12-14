import { z } from "npm:zod@4.3.6";
import {
  domainSlug,
  GoDaddyGlobalArgsSchema,
  godaddyRequest,
  type MethodContext,
  microsToAmount,
  normalizeDomain,
  requireArray,
  requireObject,
  slugify,
} from "./_client.ts";

const CheckArgs = z.object({
  domains: z.array(z.string()).min(1).max(500).describe(
    'Domain names to check, e.g. ["example.com", "example.net"]. Up to 500 per call.',
  ),
  checkType: z.enum(["FAST", "FULL"]).default("FAST").describe(
    "FAST answers from cache; FULL verifies with the registry (slower, more often definitive)",
  ),
});

const SuggestArgs = z.object({
  query: z.string().min(1).describe(
    "Keyword or domain to base suggestions on, e.g. example",
  ),
  tlds: z.array(z.string()).optional().describe(
    'Restrict suggestions to these TLDs, e.g. ["com", "net"]',
  ),
  limit: z.number().int().positive().max(100).default(25).describe(
    "Maximum suggestions to return",
  ),
  waitMs: z.number().int().positive().default(1000).describe(
    "How long GoDaddy may spend gathering suggestions",
  ),
});

/** One availability answer, with price normalised from micro-units. */
const AvailabilitySchema = z.object({
  domain: z.string(),
  available: z.boolean(),
  definitive: z.boolean(),
  currency: z.string().nullable(),
  price: z.number().nullable(),
  renewalPrice: z.number().nullable(),
  period: z.number().nullable(),
  checkType: z.string(),
  capturedAt: z.iso.datetime(),
});

function normalizeAnswer(
  r: Record<string, unknown>,
  checkType: string,
  capturedAt: string,
): z.infer<typeof AvailabilitySchema> {
  return {
    domain: String(r.domain),
    available: r.available === true,
    definitive: r.definitive === true,
    currency: typeof r.currency === "string" ? r.currency : null,
    price: microsToAmount(r.price),
    renewalPrice: microsToAmount(r.renewalPrice),
    period: typeof r.period === "number" ? r.period : null,
    checkType,
    capturedAt,
  };
}

/**
 * `@dougschaefer/godaddy-availability` model — read-only domain availability,
 * name suggestions, and the TLD catalogue.
 *
 * `check` takes one or many names and uses the bulk endpoint
 * (`POST /v1/domains/available`, itself read-only) so a batch costs one
 * request against the rate limit. GoDaddy returns prices in currency
 * micro-units; they are stored here as decimal amounts. An answer with
 * `definitive: false` came from cache and should be re-checked with
 * `checkType: FULL` before anyone acts on it.
 *
 * Nothing in this model purchases, reserves, or quotes a registration.
 */
export const model = {
  type: "@dougschaefer/godaddy-availability",
  version: "2026.12.14.2",
  globalArguments: GoDaddyGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description:
        "Version aligned with the extension; no schema or globalArguments change",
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
    availability: {
      description:
        "Availability answer for one domain name, with list price and renewal price when offered",
      schema: AvailabilitySchema,
      lifetime: "7d",
      garbageCollection: 10,
    },
    suggestions: {
      description: "Domain name suggestions for a query",
      schema: z.object({
        query: z.string(),
        count: z.number(),
        suggestions: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    tlds: {
      description: "TLDs GoDaddy supports and has enabled for sale",
      schema: z.object({
        count: z.number(),
        countByType: z.record(z.string(), z.number()),
        tlds: z.array(z.object({ name: z.string(), type: z.string() })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 5,
    },
  },
  methods: {
    check: {
      description:
        "Check availability of one or more domain names (bulk, read-only). Writes one `availability` resource per name. Never purchases.",
      arguments: CheckArgs,
      execute: async (
        args: z.infer<typeof CheckArgs>,
        context: MethodContext,
      ) => {
        const names = [...new Set(args.domains.map(normalizeDomain))];
        context.logger.info("Checking availability of {n} name(s)", {
          n: names.length,
        });
        const res = requireObject(
          await godaddyRequest(
            context.globalArgs,
            "/v1/domains/available",
            {
              method: "POST",
              query: { checkType: args.checkType },
              body: names,
            },
          ),
          "the availability answer",
        ) as {
          domains?: Array<Record<string, unknown>>;
          errors?: Array<Record<string, unknown>>;
        };
        const capturedAt = new Date().toISOString();
        const handles = [];
        let available = 0;
        for (
          const r of requireArray(res.domains ?? [], "domains") as Array<
            Record<string, unknown>
          >
        ) {
          const a = normalizeAnswer(r, args.checkType, capturedAt);
          if (a.available) available++;
          handles.push(
            await context.writeResource(
              "availability",
              domainSlug(a.domain),
              a,
            ),
          );
        }
        const errors = requireArray(res.errors ?? [], "errors") as Array<
          Record<string, unknown>
        >;
        for (const e of errors) {
          context.logger.info("No answer for {domain}: {code} {message}", {
            domain: e.domain,
            code: e.code,
            message: e.message,
          });
        }
        context.logger.info(
          "Checked {n} name(s): {available} available, {errors} without an answer",
          { n: names.length, available, errors: errors.length },
        );
        return { dataHandles: handles };
      },
    },

    suggest: {
      description:
        "Suggest alternative domain names for a keyword (GET /v1/domains/suggest). Read-only.",
      arguments: SuggestArgs,
      execute: async (
        args: z.infer<typeof SuggestArgs>,
        context: MethodContext,
      ) => {
        context.logger.info("Requesting suggestions for {query}", {
          query: args.query,
        });
        const res = await godaddyRequest(
          context.globalArgs,
          "/v1/domains/suggest",
          {
            query: {
              query: args.query,
              tlds: args.tlds?.join(","),
              limit: args.limit,
              waitMs: args.waitMs,
            },
          },
        );
        const suggestions = (requireArray(res, "suggestions") as Array<
          { domain?: unknown }
        >).map((s) => String(s.domain));
        const handle = await context.writeResource(
          "suggestions",
          slugify(args.query),
          {
            query: args.query,
            count: suggestions.length,
            suggestions,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("{count} suggestion(s) for {query}", {
          count: suggestions.length,
          query: args.query,
        });
        return { dataHandles: [handle] };
      },
    },

    listTlds: {
      description:
        "List TLDs supported and enabled for sale (GET /v1/domains/tlds).",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ) => {
        context.logger.info("Listing TLDs enabled for sale");
        const res = await godaddyRequest(
          context.globalArgs,
          "/v1/domains/tlds",
        );
        const tlds = (requireArray(res, "the TLD list") as Array<
          { name?: unknown; type?: unknown }
        >).map((t) => ({
          name: String(t.name),
          type: String(t.type ?? "GENERIC"),
        }));
        const countByType: Record<string, number> = {};
        for (const t of tlds) {
          countByType[t.type] = (countByType[t.type] ?? 0) + 1;
        }
        const handle = await context.writeResource("tlds", "all", {
          count: tlds.length,
          countByType,
          tlds,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info("{count} TLDs enabled for sale", {
          count: tlds.length,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};
