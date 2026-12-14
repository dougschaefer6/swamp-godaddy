import { z } from "npm:zod@4.3.6";
import {
  type DnsRecord,
  DnsRecordSchema,
  dnsRecordsV3Path,
  DnsRecordTypeSchema,
  DnsRecordValueSchema,
  domainSlug,
  GoDaddyGlobalArgsSchema,
  godaddyRequest,
  isValidRecordName,
  listAllRecords,
  listAllRecordsV3,
  type MethodContext,
  normalizeDomain,
  normalizeRecordName,
  RECORD_ID_RE,
  RECORD_NAME_RULE,
  recordKey,
  recordsPath,
  shortHash,
  slugify,
  StoredDnsRecordSchema,
} from "./_client.ts";
import {
  convertZone,
  type ForwardingProbe,
  probeForwarding,
  toBind,
} from "./_zone_export.ts";

const RecordNameArg = z.string().refine(isValidRecordName, RECORD_NAME_RULE);

const DryRunArg = z.boolean().default(true).describe(
  "When true (the default) only plan the change; nothing is sent to GoDaddy except reads",
);

const ListRecordsArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  type: DnsRecordTypeSchema.optional().describe(
    "Only records of this type, e.g. TXT",
  ),
  name: RecordNameArg.optional().describe(
    "Only records with this name (@, www, _dmarc; FQDN form is made zone-relative). Requires type.",
  ),
});

const AddRecordsArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  records: z.array(DnsRecordSchema).min(1).describe(
    "Records to add; existing records are kept and identical records are skipped",
  ),
  dryRun: DryRunArg,
});

const ReplaceRecordsArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  type: DnsRecordTypeSchema.describe("Record type to replace"),
  name: RecordNameArg.optional().describe(
    "Record name. When set, replaces only type+name; when omitted, replaces every record of the type (each record then needs a name).",
  ),
  records: z.array(DnsRecordValueSchema.extend({
    name: RecordNameArg.optional().describe(
      "Required only when replacing a whole type (no top-level name)",
    ),
  })).min(1).describe("The complete new set of records for the type/name"),
  allowApexNameservers: z.boolean().default(false).describe(
    "Required for NS at the apex (@) and for any whole-type NS replace, which can take the whole domain offline",
  ),
  dryRun: DryRunArg,
});

const DeleteRecordsArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  type: DnsRecordTypeSchema.describe("Record type to delete"),
  name: RecordNameArg.describe("Record name, e.g. www or @"),
  allowApexNameservers: z.boolean().default(false).describe(
    "Required to delete NS records at the apex (@)",
  ),
  dryRun: DryRunArg,
});

const ExportZonesArgs = z.object({
  domains: z.array(z.string()).min(1).describe(
    'Domains (zones) to export, e.g. data.latest("<domains model>", "all").attributes.domains',
  ),
  probeForwarding: z.boolean().default(true).describe(
    "Read each forwarded host's current redirect target over plain HTTP (GoDaddy's forwarding API refuses PATs)",
  ),
});

const RecordIdArg = z.string().regex(RECORD_ID_RE).describe(
  "Server-assigned v3 record ID, from a listRecordsV3 recordSet",
);

/**
 * One record as the v3 API takes it. GoDaddy requires `ttl` on v3 writes and
 * bounds it to 600..86400 seconds; CAA records also carry `flag` and `tag`.
 */
const V3RecordSchema = z.object({
  type: DnsRecordTypeSchema.describe("Record type"),
  name: RecordNameArg.describe(
    "Record name relative to the zone: @ for the apex, www, _dmarc, *",
  ),
  data: z.string().min(1).max(512).describe("Record value"),
  ttl: z.number().int().min(600).max(86400).describe(
    "TTL in seconds (GoDaddy v3 requires 600 to 86400)",
  ),
  priority: z.number().int().min(0).max(65535).optional().describe(
    "Priority (MX and SRV only)",
  ),
  weight: z.number().int().min(0).max(65535).optional().describe(
    "Weight (SRV only)",
  ),
  port: z.number().int().min(0).max(65535).optional().describe(
    "Port (SRV only)",
  ),
  service: z.string().optional().describe("Service, e.g. _sip (SRV only)"),
  protocol: z.string().optional().describe("Protocol, e.g. _tcp (SRV only)"),
  flag: z.number().int().min(0).max(255).optional().describe(
    "Flag byte (CAA only)",
  ),
  tag: z.string().optional().describe("Tag, e.g. issue (CAA only)"),
});

const ListRecordsV3Args = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  type: DnsRecordTypeSchema.optional().describe(
    "Only records of this type, e.g. TXT",
  ),
  name: RecordNameArg.optional().describe(
    "Only records with this name (@ for the apex; FQDN form is made zone-relative). Combines with type when both are set.",
  ),
});

const CreateRecordArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  record: V3RecordSchema.describe(
    "The record to create; an identical existing record is not created again",
  ),
  dryRun: DryRunArg,
});

const ReplaceRecordByIdArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  recordId: RecordIdArg,
  record: V3RecordSchema.describe(
    "The complete new record; v3 replaces every writable field",
  ),
  allowApexNameservers: z.boolean().default(false).describe(
    "Required when the current or new record is NS at the apex (@)",
  ),
  dryRun: DryRunArg,
});

const DeleteRecordByIdArgs = z.object({
  domain: z.string().describe("Domain (zone) name, e.g. example.com"),
  recordId: RecordIdArg,
  allowApexNameservers: z.boolean().default(false).describe(
    "Required to delete an NS record at the apex (@)",
  ),
  dryRun: DryRunArg,
});

const StoredV3RecordSchema = StoredDnsRecordSchema.extend({
  recordId: z.string(),
});

const RecordList = z.array(StoredDnsRecordSchema);

const PortableRecordSchema = z.object({
  type: z.string(),
  name: z.string(),
  content: z.string(),
  priority: z.number().optional(),
  ttl: z.number(),
  note: z.string().optional(),
});

const ExcludedRecordSchema = z.object({
  record: StoredDnsRecordSchema,
  kind: z.enum(["dropped", "forwarding", "unportable"]),
  reason: z.string(),
});

const ForwardingProbeSchema = z.object({
  host: z.string(),
  status: z.number(),
  location: z.string().nullable(),
  error: z.string().optional(),
});

/**
 * Guard rails shared by the write methods. `type` and `name` must already be
 * normalised (upper-case type, zone-relative lower-case name or `undefined`
 * for a whole-type operation). SOA is never writable. NS at the apex, or NS
 * across a whole type, needs `allowApexNameservers`.
 */
function assertWritable(
  type: string,
  name: string | undefined,
  allowApexNameservers: boolean,
): void {
  const t = type.trim().toUpperCase();
  if (t === "SOA") {
    throw new Error("SOA records are managed by GoDaddy and are not writable");
  }
  if (t === "NS" && (name === undefined || name === "@")) {
    if (!allowApexNameservers) {
      throw new Error(
        name === undefined
          ? "Refusing a whole-type NS change without allowApexNameservers: true"
          : "Refusing to change apex NS records without allowApexNameservers: true",
      );
    }
  }
}

/** Uppercase a record type (the schema already does; this is belt and braces). */
function normType(type: string): string {
  return type.trim().toUpperCase();
}

/** Re-read a slice after a write; never throws, so the change is always recorded. */
async function reread(
  context: MethodContext,
  domain: string,
  slices: Array<[string, string | undefined]>,
  notes: string[],
  api: "v1" | "v3" = "v1",
): Promise<DnsRecord[] | null> {
  try {
    const after: DnsRecord[] = [];
    const list = api === "v3" ? listAllRecordsV3 : listAllRecords;
    for (const [type, name] of slices) {
      after.push(
        ...(await list(context.globalArgs, domain, type, name)).items,
      );
    }
    return after;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    notes.push(`Write succeeded but the follow-up read failed: ${msg}`);
    context.logger.info(
      "Write to {domain} succeeded but the follow-up read failed: {error}",
      { domain, error: msg },
    );
    return null;
  }
}

/**
 * Find one v3 record by ID. The v3 API has no single-record GET, so the whole
 * zone is listed. Returns the record (or `null`) and whether the listing was
 * complete, because a missing ID in a truncated listing proves nothing.
 */
async function findRecordV3(
  context: MethodContext,
  domain: string,
  recordId: string,
): Promise<
  { record: (DnsRecord & { recordId: string }) | null; truncated: boolean }
> {
  const { items, truncated } = await listAllRecordsV3(
    context.globalArgs,
    domain,
  );
  return {
    record: items.find((r) => r.recordId === recordId) ?? null,
    truncated,
  };
}

/**
 * Identity of a v3 record: {@link recordKey} plus the CAA `flag` and `tag`,
 * which v3 carries as separate fields (two CAA records can share `data`).
 */
function recordKeyV3(r: Partial<DnsRecord> & Record<string, unknown>): string {
  return JSON.stringify([recordKey(r), r.flag ?? null, r.tag ?? null]);
}

/** Normalise a v3 record argument: upper-case type, zone-relative name. */
function normV3Record(
  record: z.infer<typeof V3RecordSchema>,
  domain: string,
): DnsRecord & z.infer<typeof V3RecordSchema> {
  return {
    ...record,
    type: normType(record.type) as DnsRecord["type"],
    name: normalizeRecordName(record.name, domain),
  };
}

/**
 * `@dougschaefer/godaddy-dns` model — DNS records for zones hosted on GoDaddy
 * nameservers, via the v1 Domains API.
 *
 * `listRecords` reads a whole zone or a type / type+name slice and stores it as
 * one `recordSet`. The three write methods (`addRecords`, `replaceRecords`,
 * `deleteRecords`) are **dry-run by default**: with `dryRun` left at `true`
 * they read the current records, compute the planned result, and store it as
 * a `change` resource without sending any mutating request. Only an explicit
 * `dryRun: false` applies the change, after which the affected slice is
 * re-read and recorded as `after`.
 *
 * Record names are normalised and validated before any guard or URL is built
 * (see `normalizeRecordName`), so `.`, `..`, empty names, separators and
 * FQDN-form apex names cannot widen a type/name request. SOA records are never
 * writable; apex NS and whole-type NS changes need an extra explicit flag, and
 * `addRecords` refuses apex NS outright. Replacing an entire zone
 * (`PUT /v1/domains/{domain}/records`) is deliberately not exposed.
 *
 * The v3 methods (`listRecordsV3`, `createRecord`, `replaceRecordById`,
 * `deleteRecordById`) use GoDaddy's v3 Domains API
 * (`/v3/domains/zones/{zone}/dns-records`), which addresses one record by its
 * server-assigned `recordId` instead of every record of a type and name. The
 * v3 writes are dry-run by default, apply the same SOA and apex-NS guards, and
 * record the same `change` resource under a `-v3-` instance name.
 */
export const model = {
  type: "@dougschaefer/godaddy-dns",
  version: "2026.12.14.2",
  globalArguments: GoDaddyGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.10.07.1",
      description: "Add exportZones; no globalArguments change",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.1",
      description:
        "Add the v3 record-ID methods listRecordsV3, createRecord, replaceRecordById and deleteRecordById, and the recordSetV3 resource; no globalArguments change",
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
    recordSet: {
      description:
        "DNS records for a zone, or for one type / type+name slice of it",
      schema: z.object({
        domain: z.string(),
        type: z.string().nullable(),
        name: z.string().nullable(),
        count: z.number(),
        empty: z.boolean(),
        truncated: z.boolean(),
        countByType: z.record(z.string(), z.number()),
        records: RecordList,
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    recordSetV3: {
      description:
        "DNS records for a zone, or a type and/or name slice of it, read through the v3 API with each record's recordId",
      schema: z.object({
        domain: z.string(),
        type: z.string().nullable(),
        name: z.string().nullable(),
        count: z.number(),
        empty: z.boolean(),
        truncated: z.boolean(),
        countByType: z.record(z.string(), z.number()),
        records: z.array(StoredV3RecordSchema),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    zoneExport: {
      description:
        "A zone converted for another DNS host: BIND text, canonical records for parity checks, and every record left behind with a reason",
      schema: z.object({
        domain: z.string(),
        bind: z.string(),
        records: z.array(PortableRecordSchema),
        excluded: z.array(ExcludedRecordSchema),
        forwardedHosts: z.array(z.string()),
        forwarding: z.array(ForwardingProbeSchema),
        unportableCount: z.number(),
        truncated: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    zoneExportIndex: {
      description:
        "Summary of one exportZones run: per-domain record, forwarding and unportable counts",
      schema: z.object({
        domains: z.array(z.object({
          domain: z.string(),
          exported: z.number(),
          dropped: z.number(),
          forwarded: z.array(z.string()),
          unportable: z.number(),
          truncated: z.boolean(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    change: {
      description:
        "A planned (dry-run) or applied DNS change: before, planned, and after record sets",
      schema: z.object({
        domain: z.string(),
        operation: z.enum(["add", "replace", "delete"]),
        dryRun: z.boolean(),
        applied: z.boolean(),
        request: z.object({
          method: z.string(),
          path: z.string(),
          body: z.unknown().optional(),
        }),
        before: RecordList,
        planned: RecordList,
        after: RecordList.nullable(),
        notes: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 50,
    },
  },
  methods: {
    listRecords: {
      description:
        "List DNS records for a domain, optionally filtered by type, or by type and name. Writes one `recordSet` resource.",
      arguments: ListRecordsArgs,
      execute: async (
        args: z.infer<typeof ListRecordsArgs>,
        context: MethodContext,
      ) => {
        const domain = normalizeDomain(args.domain);
        if (args.name !== undefined && !args.type) {
          throw new Error("Filtering by name requires a type");
        }
        const type = args.type ? normType(args.type) : undefined;
        const name = args.name !== undefined
          ? normalizeRecordName(args.name, domain)
          : undefined;
        context.logger.info("Listing records for {domain} {filter}", {
          domain,
          filter: type ? `${type}${name ? `/${name}` : ""}` : "(whole zone)",
        });
        const { items: records, truncated } = await listAllRecords(
          context.globalArgs,
          domain,
          type,
          name,
        );
        const countByType: Record<string, number> = {};
        for (const r of records) {
          countByType[r.type] = (countByType[r.type] ?? 0) + 1;
        }
        const readable = slugify(
          [type, name === "@" ? "apex" : name === "*" ? "wildcard" : name]
            .filter(Boolean).join("-"),
        );
        const instance = type
          ? `${domainSlug(domain)}-${readable}-${
            shortHash(`${domain}|${type}|${name ?? ""}`)
          }`
          : `${domainSlug(domain)}-zone`;
        const handle = await context.writeResource("recordSet", instance, {
          domain,
          type: type ?? null,
          name: name ?? null,
          count: records.length,
          empty: records.length === 0,
          truncated,
          countByType,
          records,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "{domain}: {count} record(s) written to {instance}",
          { domain, count: records.length, instance },
        );
        if (truncated) {
          context.logger.info(
            "Record listing for {domain} was TRUNCATED (page cap or repeated page); the set is incomplete",
            { domain },
          );
        }
        return { dataHandles: [handle] };
      },
    },

    exportZones: {
      description:
        "Export whole zones for a move to another DNS host. Per domain, writes a `zoneExport` with BIND text, canonical records, forwarding targets, and every record left behind (apex NS, SOA, Domain Connect, forwarding, placeholder values) with a reason; plus one `zoneExportIndex`. Read-only.",
      arguments: ExportZonesArgs,
      execute: async (
        args: z.infer<typeof ExportZonesArgs>,
        context: MethodContext,
      ) => {
        const domains = [...new Set(args.domains.map(normalizeDomain))];
        const handles = [];
        const summary = [];
        for (const domain of domains) {
          const { items, truncated } = await listAllRecords(
            context.globalArgs,
            domain,
          );
          const conversion = convertZone(domain, items);
          const forwarding: ForwardingProbe[] = [];
          if (args.probeForwarding) {
            for (const host of conversion.forwardedHosts) {
              forwarding.push(await probeForwarding(host));
            }
          }
          const unportable = conversion.excluded.filter((e) =>
            e.kind === "unportable"
          );
          handles.push(
            await context.writeResource("zoneExport", domainSlug(domain), {
              domain,
              bind: toBind(domain, conversion.records),
              records: conversion.records,
              excluded: conversion.excluded,
              forwardedHosts: conversion.forwardedHosts,
              forwarding,
              unportableCount: unportable.length,
              truncated,
              capturedAt: new Date().toISOString(),
            }),
          );
          summary.push({
            domain,
            exported: conversion.records.length,
            dropped: conversion.excluded.filter((e) => e.kind === "dropped")
              .length,
            forwarded: conversion.forwardedHosts,
            unportable: unportable.length,
            truncated,
          });
          context.logger.info(
            "{domain}: {exported} exported, {forwarded} forwarded host(s){targets}, {unportable} need a decision",
            {
              domain,
              exported: conversion.records.length,
              forwarded: conversion.forwardedHosts.length,
              targets: forwarding.length
                ? ` -> ${
                  [...new Set(forwarding.map((f) => f.location ?? "?"))].join(
                    ", ",
                  )
                }`
                : "",
              unportable: unportable.length,
            },
          );
          for (const u of unportable) {
            context.logger.info(
              "{domain}: {type} {name} not exported: {reason}",
              {
                domain,
                type: u.record.type,
                name: u.record.name,
                reason: u.reason,
              },
            );
          }
          if (truncated) {
            context.logger.info(
              "{domain}: record listing was TRUNCATED; the export is incomplete",
              { domain },
            );
          }
        }
        handles.push(
          await context.writeResource("zoneExportIndex", "all", {
            domains: summary,
            capturedAt: new Date().toISOString(),
          }),
        );
        return { dataHandles: handles };
      },
    },

    addRecords: {
      description:
        "Add DNS records without touching existing ones (PATCH /v1/domains/{domain}/records). Identical existing records are skipped. Apex NS is refused. Dry-run by default.",
      arguments: AddRecordsArgs,
      execute: async (
        args: z.infer<typeof AddRecordsArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const records = args.records.map((r) => ({
          ...r,
          type: normType(r.type) as DnsRecord["type"],
          name: normalizeRecordName(r.name, domain),
        }));
        // addRecords has no override for apex NS: always refused here.
        for (const r of records) {
          if (r.type === "NS" && r.name === "@") {
            throw new Error(
              "addRecords never adds apex NS records (no override); use replaceRecords with allowApexNameservers: true",
            );
          }
          assertWritable(r.type, r.name, false);
        }
        context.logger.info("Planning add of {n} record(s) on {domain}", {
          domain,
          n: records.length,
        });

        const slices = [
          ...new Set(records.map((r) => `${r.type}\u0000${r.name}`)),
        ].map((s) => s.split("\u0000") as [string, string]);
        const before: DnsRecord[] = [];
        const notes: string[] = [];
        for (const [type, name] of slices) {
          const res = await listAllRecords(g, domain, type, name);
          if (res.truncated) {
            notes.push(`Current ${type}/${name} listing was truncated`);
          }
          before.push(...res.items);
        }
        const existing = new Set(before.map(recordKey));
        const toAdd: DnsRecord[] = [];
        for (const r of records) {
          const k = recordKey(r);
          if (existing.has(k)) {
            notes.push(`${r.type} ${r.name} ${r.data} already exists; skipped`);
            continue;
          }
          existing.add(k);
          toAdd.push(r);
        }
        const planned = [...before, ...toAdd];
        const path = recordsPath(domain);
        const request = { method: "PATCH", path, body: toAdd };

        let applied = false;
        let after: DnsRecord[] | null = null;
        if (toAdd.length === 0) {
          notes.push("Every record already exists; nothing to add");
        } else if (args.dryRun === false) {
          context.logger.info("Sending PATCH with {n} record(s) to {domain}", {
            n: toAdd.length,
            domain,
          });
          await godaddyRequest(g, path, { method: "PATCH", body: toAdd });
          applied = true;
          after = await reread(context, domain, slices, notes);
        }
        return {
          dataHandles: [
            await writeChange(
              context,
              domain,
              "add",
              args.dryRun !== false,
              applied,
              {
                request,
                before,
                planned,
                after,
                notes,
              },
            ),
          ],
        };
      },
    },

    replaceRecords: {
      description:
        "Replace all records of a type, or of a type and name (PUT /v1/domains/{domain}/records/{type}[/{name}]). Dry-run by default.",
      arguments: ReplaceRecordsArgs,
      execute: async (
        args: z.infer<typeof ReplaceRecordsArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const type = normType(args.type);
        const name = args.name !== undefined
          ? normalizeRecordName(args.name, domain)
          : undefined;
        // Whole-type NS (name undefined) is treated as an apex change.
        assertWritable(type, name, args.allowApexNameservers);
        const values = args.records.map((r) => ({
          ...r,
          name: r.name !== undefined
            ? normalizeRecordName(r.name, domain)
            : undefined,
        }));
        if (name === undefined) {
          for (const r of values) {
            if (r.name === undefined) {
              throw new Error(
                "Replacing a whole type requires a name on every record",
              );
            }
            assertWritable(type, r.name, args.allowApexNameservers);
          }
        }
        context.logger.info(
          "Planning replace of {type}{slice} on {domain} with {n} record(s)",
          {
            type,
            slice: name ? `/${name}` : " (whole type)",
            domain,
            n: values.length,
          },
        );
        const body = values.map((r) => {
          const { name: recName, ...rest } = r;
          return name !== undefined ? rest : { ...rest, name: recName };
        });
        const notes: string[] = [];
        const current = await listAllRecords(g, domain, type, name);
        if (current.truncated) notes.push("Current listing was truncated");
        const before = current.items;
        const planned: DnsRecord[] = values.map((r) => ({
          ...r,
          type: type as DnsRecord["type"],
          name: (name ?? r.name) as string,
        }));
        const removed = before.filter((b) =>
          !planned.some((p) => recordKey(p) === recordKey(b))
        );
        if (removed.length) {
          notes.push(`${removed.length} existing record(s) will be removed`);
        }
        const path = recordsPath(domain, type, name);
        const request = { method: "PUT", path, body };

        let applied = false;
        let after: DnsRecord[] | null = null;
        if (args.dryRun === false) {
          context.logger.info("Sending PUT {path}", { path });
          await godaddyRequest(g, path, { method: "PUT", body });
          applied = true;
          after = await reread(context, domain, [[type, name]], notes);
        }
        return {
          dataHandles: [
            await writeChange(
              context,
              domain,
              "replace",
              args.dryRun !== false,
              applied,
              { request, before, planned, after, notes },
            ),
          ],
        };
      },
    },

    deleteRecords: {
      description:
        "Delete all records of a type and name (DELETE /v1/domains/{domain}/records/{type}/{name}). Dry-run by default.",
      arguments: DeleteRecordsArgs,
      execute: async (
        args: z.infer<typeof DeleteRecordsArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const type = normType(args.type);
        const name = normalizeRecordName(args.name, domain);
        assertWritable(type, name, args.allowApexNameservers);
        context.logger.info("Planning delete of {type}/{name} on {domain}", {
          type,
          name,
          domain,
        });
        const notes: string[] = [];
        const current = await listAllRecords(g, domain, type, name);
        if (current.truncated) notes.push("Current listing was truncated");
        const before = current.items;
        const path = recordsPath(domain, type, name);
        const request = { method: "DELETE", path };

        let applied = false;
        let after: DnsRecord[] | null = null;
        if (before.length === 0) {
          notes.push("No matching records; nothing to delete");
        } else if (args.dryRun === false) {
          context.logger.info("Sending DELETE {path}", { path });
          await godaddyRequest(g, path, { method: "DELETE" });
          applied = true;
          after = await reread(context, domain, [[type, name]], notes);
        }
        return {
          dataHandles: [
            await writeChange(
              context,
              domain,
              "delete",
              args.dryRun !== false,
              applied,
              { request, before, planned: [], after, notes },
            ),
          ],
        };
      },
    },

    listRecordsV3: {
      description:
        "List DNS records through the v3 API (GET /v3/domains/zones/{zone}/dns-records), optionally filtered by type and/or name. Each record carries its recordId for the v3 write methods. Writes one `recordSetV3` resource. Read-only.",
      arguments: ListRecordsV3Args,
      execute: async (
        args: z.infer<typeof ListRecordsV3Args>,
        context: MethodContext,
      ) => {
        const domain = normalizeDomain(args.domain);
        const type = args.type ? normType(args.type) : undefined;
        const name = args.name !== undefined
          ? normalizeRecordName(args.name, domain)
          : undefined;
        context.logger.info("Listing v3 records for {domain} {filter}", {
          domain,
          filter: type || name
            ? [type, name].filter(Boolean).join("/")
            : "(whole zone)",
        });
        const { items: records, truncated } = await listAllRecordsV3(
          context.globalArgs,
          domain,
          type,
          name,
        );
        const countByType: Record<string, number> = {};
        for (const r of records) {
          countByType[r.type] = (countByType[r.type] ?? 0) + 1;
        }
        const readable = slugify(
          [type, name === "@" ? "apex" : name === "*" ? "wildcard" : name]
            .filter(Boolean).join("-"),
        );
        const instance = type || name
          ? `${domainSlug(domain)}-v3-${readable}-${
            shortHash(`${domain}|${type ?? ""}|${name ?? ""}`)
          }`
          : `${domainSlug(domain)}-v3-zone`;
        const handle = await context.writeResource("recordSetV3", instance, {
          domain,
          type: type ?? null,
          name: name ?? null,
          count: records.length,
          empty: records.length === 0,
          truncated,
          countByType,
          records,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "{domain}: {count} v3 record(s) written to {instance}",
          { domain, count: records.length, instance },
        );
        if (truncated) {
          context.logger.info(
            "v3 record listing for {domain} was TRUNCATED (page cap or repeated page); the set is incomplete",
            { domain },
          );
        }
        return { dataHandles: [handle] };
      },
    },

    createRecord: {
      description:
        "Create one DNS record through the v3 API (POST /v3/domains/zones/{zone}/dns-records). An identical existing record is not created again. SOA and apex NS are refused. Dry-run by default.",
      arguments: CreateRecordArgs,
      execute: async (
        args: z.infer<typeof CreateRecordArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const record = normV3Record(args.record, domain);
        if (record.type === "NS" && record.name === "@") {
          throw new Error(
            "createRecord never creates apex NS records (no override)",
          );
        }
        assertWritable(record.type, record.name, false);
        context.logger.info("Planning v3 create of {type}/{name} on {domain}", {
          type: record.type,
          name: record.name,
          domain,
        });
        const notes: string[] = [];
        const current = await listAllRecordsV3(
          g,
          domain,
          record.type,
          record.name,
        );
        if (current.truncated) notes.push("Current listing was truncated");
        const before = current.items;
        const path = dnsRecordsV3Path(domain);
        const request = { method: "POST", path, body: record };
        const exists = before.some((b) =>
          recordKeyV3(b) === recordKeyV3(record)
        );

        let applied = false;
        let after: DnsRecord[] | null = null;
        if (exists) {
          notes.push(
            `${record.type} ${record.name} ${record.data} already exists; nothing to create`,
          );
        } else if (args.dryRun === false) {
          context.logger.info("Sending POST {path}", { path });
          const created = await godaddyRequest(g, path, {
            method: "POST",
            body: record,
          }) as Record<string, unknown> | null;
          applied = true;
          if (created && typeof created.recordId === "string") {
            notes.push(`Created recordId ${created.recordId}`);
          }
          after = await reread(
            context,
            domain,
            [[record.type, record.name]],
            notes,
            "v3",
          );
        }
        return {
          dataHandles: [
            await writeChange(
              context,
              domain,
              "add",
              args.dryRun !== false,
              applied,
              {
                request,
                before,
                planned: exists ? before : [...before, record],
                after,
                notes,
              },
              "v3",
            ),
          ],
        };
      },
    },

    replaceRecordById: {
      description:
        "Replace one DNS record by its v3 recordId (PUT /v3/domains/zones/{zone}/dns-records/{recordId}); every writable field is replaced. SOA is refused; apex NS (current or new) needs allowApexNameservers. Dry-run by default.",
      arguments: ReplaceRecordByIdArgs,
      execute: async (
        args: z.infer<typeof ReplaceRecordByIdArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const path = dnsRecordsV3Path(domain, args.recordId);
        const record = normV3Record(args.record, domain);
        assertWritable(record.type, record.name, args.allowApexNameservers);
        context.logger.info("Planning v3 replace of record {id} on {domain}", {
          id: args.recordId,
          domain,
        });
        const notes: string[] = [];
        const found = await findRecordV3(context, domain, args.recordId);
        if (!found.record) {
          throw new Error(
            `No record ${args.recordId} in ${domain}${
              found.truncated ? " (the zone listing was truncated)" : ""
            }; nothing to replace`,
          );
        }
        const current = found.record;
        assertWritable(
          String(current.type),
          normalizeRecordName(String(current.name), domain),
          args.allowApexNameservers,
        );
        const before = [current];
        const planned = [{ ...record, recordId: args.recordId }];
        if (recordKeyV3(current) === recordKeyV3(record)) {
          notes.push("The new record matches the current one");
        }
        const request = { method: "PUT", path, body: record };

        let applied = false;
        let after: DnsRecord[] | null = null;
        if (args.dryRun === false) {
          context.logger.info("Sending PUT {path}", { path });
          await godaddyRequest(g, path, { method: "PUT", body: record });
          applied = true;
          after = await reread(
            context,
            domain,
            [[record.type, record.name]],
            notes,
            "v3",
          );
        }
        return {
          dataHandles: [
            await writeChange(
              context,
              domain,
              "replace",
              args.dryRun !== false,
              applied,
              { request, before, planned, after, notes },
              "v3",
            ),
          ],
        };
      },
    },

    deleteRecordById: {
      description:
        "Delete one DNS record by its v3 recordId (DELETE /v3/domains/zones/{zone}/dns-records/{recordId}). SOA is refused; apex NS needs allowApexNameservers. Dry-run by default.",
      arguments: DeleteRecordByIdArgs,
      execute: async (
        args: z.infer<typeof DeleteRecordByIdArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const domain = normalizeDomain(args.domain);
        const path = dnsRecordsV3Path(domain, args.recordId);
        context.logger.info("Planning v3 delete of record {id} on {domain}", {
          id: args.recordId,
          domain,
        });
        const notes: string[] = [];
        const found = await findRecordV3(context, domain, args.recordId);
        const request = { method: "DELETE", path };

        let applied = false;
        let after: DnsRecord[] | null = null;
        const before = found.record ? [found.record] : [];
        if (!found.record) {
          notes.push(
            `No record ${args.recordId}${
              found.truncated ? " (the zone listing was truncated)" : ""
            }; nothing to delete`,
          );
        } else {
          const type = String(found.record.type);
          const name = normalizeRecordName(String(found.record.name), domain);
          assertWritable(type, name, args.allowApexNameservers);
          if (args.dryRun === false) {
            context.logger.info("Sending DELETE {path}", { path });
            await godaddyRequest(g, path, { method: "DELETE" });
            applied = true;
            after = await reread(context, domain, [[type, name]], notes, "v3");
          }
        }
        return {
          dataHandles: [
            await writeChange(
              context,
              domain,
              "delete",
              args.dryRun !== false,
              applied,
              { request, before, planned: [], after, notes },
              "v3",
            ),
          ],
        };
      },
    },
  },
};

/**
 * Persist a `change` resource and log a summary at info level. Dry runs and
 * applied changes use different instance names (`...-dryrun` /
 * `...-applied`), so a later dry run never hides the last applied change; v3
 * changes add `-v3-` so they never overwrite a v1 change record.
 */
async function writeChange(
  context: MethodContext,
  domain: string,
  operation: "add" | "replace" | "delete",
  dryRun: boolean,
  applied: boolean,
  sets: {
    request: { method: string; path: string; body?: unknown };
    before: DnsRecord[];
    planned: DnsRecord[];
    after: DnsRecord[] | null;
    notes: string[];
  },
  api: "v1" | "v3" = "v1",
): Promise<{ name: string }> {
  context.logger.info(
    "{mode} {operation} on {domain}: {before} record(s) before, {planned} planned{after}",
    {
      mode: applied ? "APPLIED" : "DRY RUN / NO-OP",
      operation,
      domain,
      before: sets.before.length,
      planned: sets.planned.length,
      after: sets.after ? `, ${sets.after.length} after` : "",
    },
  );
  for (const n of sets.notes) context.logger.info("Note: {note}", { note: n });
  if (!applied) {
    context.logger.info(
      dryRun
        ? "Nothing was changed. Re-run with dryRun: false to apply."
        : "Nothing was changed: there was nothing to apply.",
    );
  }
  return await context.writeResource(
    "change",
    `${domainSlug(domain)}-${operation}-${api === "v3" ? "v3-" : ""}${
      applied ? "applied" : "dryrun"
    }`,
    {
      domain,
      operation,
      dryRun,
      applied,
      request: sets.request,
      before: sets.before,
      planned: sets.planned,
      after: sets.after,
      notes: sets.notes,
      capturedAt: new Date().toISOString(),
    },
  );
}
