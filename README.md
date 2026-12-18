# @dougschaefer/godaddy

A [Swamp](https://swamp.club) extension for the GoDaddy Domains API. It reads a
domain portfolio and full registration detail, lists DNS records by zone, by
type, or by type and name, checks availability in bulk, returns name suggestions
and the TLD catalogue, and reads the account's own monthly API usage counters.
DNS add, replace, and delete methods exist but are **dry-run by default**: they
plan the change, store the before and planned record sets, and send nothing
mutating unless you pass `dryRun: false`.

For moving domains away from GoDaddy, it also exports whole zones in a form
another DNS host can load, reports what blocks a registrar transfer, changes
nameservers, removes Domains By Proxy privacy, and unlocks a domain for
transfer. Those three writes (`setNameservers`, `removePrivacy` and
`prepareTransfer`) are dry-run by default as well. The extension has no
purchase, renewal, or contact methods, and it never initiates a transfer: the
gaining registrar does that.

## Authentication

The extension uses a GoDaddy **Personal Access Token** (prefix `gd_pat_`), sent
as a Bearer token on every request:

```
Authorization: Bearer gd_pat_...
```

The legacy `Authorization: sso-key KEY:SECRET` scheme is not used. GoDaddy
documents it as deprecated for the Domains API. Create the PAT in the GoDaddy
developer dashboard with the scopes you need:

| Scope                 | Needed for                                                           |
| --------------------- | -------------------------------------------------------------------- |
| `domains.domain:read` | every read method (domains, records, availability, suggestions)      |
| `domains.dns:update`  | `addRecords`, `replaceRecords`, `deleteRecords` with `dryRun: false` |

The v3 OpenAPI spec lists only bearer auth and names no scopes for the v3 DNS
record routes. I verified `listRecordsV3` with the same read token; the v3 write
methods (`createRecord`, `replaceRecordById`, `deleteRecordById`) have not been
run with `dryRun: false`, so their scope needs are unconfirmed.

A read-only token (just `domains.domain:read`) is enough for everything in
dry-run mode, because dry runs only issue GETs.

Store the token in a vault and reference it from the model's global arguments.
Never put it inline:

```bash
swamp vault put godaddy api-token          # prompts for the value
swamp model create @dougschaefer/godaddy-domains my-godaddy-domains \
  --global-arg 'apiToken=${{ vault.get(godaddy, api-token) }}'
swamp model create @dougschaefer/godaddy-dns my-godaddy-dns \
  --global-arg 'apiToken=${{ vault.get(godaddy, api-token) }}'
swamp model create @dougschaefer/godaddy-availability my-godaddy-availability \
  --global-arg 'apiToken=${{ vault.get(godaddy, api-token) }}'
```

### Global arguments

All three models take the same global arguments, and only `apiToken` is
required:

| Argument    | Default                   | Notes                                                                   |
| ----------- | ------------------------- | ----------------------------------------------------------------------- |
| `apiToken`  | (required)                | PAT, marked sensitive. Use a `vault.get` expression.                    |
| `baseUrl`   | `https://api.godaddy.com` | Use `https://api.ote-godaddy.com` for GoDaddy's OTE test environment.   |
| `shopperId` | none                      | Sent as `X-Shopper-Id`. Only resellers acting on a sub-account need it. |
| `timeoutMs` | `30000`                   | Per-request timeout.                                                    |

## Models

The extension ships three models, split along GoDaddy's own API lines:
`godaddy-domains` for the portfolio, registration detail and the transfer-away
steps, `godaddy-dns` for zone records through both the v1 type/name routes and
the v3 record-ID routes, and `godaddy-availability` for availability, name
suggestions and the TLD catalogue.

### `@dougschaefer/godaddy-domains`

This model reads the domain portfolio and registration detail, reports the
account's API usage, and carries the three registrar-side writes a transfer away
needs, each of which is dry-run by default.

| Method              | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Arguments                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `listDomains`       | Lists every domain on the account, following GoDaddy's marker pagination. Writes one `domain` resource per registration (status, expiry, auto-renew, lock and privacy flags, nameservers) and one `domainIndex` resource named `all` with the count, counts by status, the list of names, and `truncated` (true when `maxItems` cut the list short).                                                                                                                                                       | `statuses`, `statusGroups`, `includeNameServers` (default true), `modifiedSince`, `maxItems` |
| `getDomain`         | Reads full registration detail for one domain into a `domainDetail` resource. The transfer `authCode` is **always** removed. Contact blocks (personal data) are removed unless `includeContacts: true`. `redactedFields` lists what was stripped.                                                                                                                                                                                                                                                          | `domain`, `includeContacts` (default false)                                                  |
| `transferReadiness` | For many domains in one run, reports what blocks a registrar transfer: status, transfer lock, GoDaddy Domain Protection (dashboard-only: `PATCH /v1/domains/{domain}` rejects `transferProtected` with 422 INVALID_PROPERTY, and the customers API refuses PATs), DNSSEC (a DS record at the parent, read over DNS-over-HTTPS), `transferAwayEligibleAt`, the ICANN 60-day rule, and how close expiry is. Writes one `transferReadiness` per domain and a `transferReadinessIndex` named `all`. Read-only. | `domains[]`                                                                                  |
| `setNameservers`    | Points a domain at a new nameserver set (`PATCH /v1/domains/{domain}`) and stores a `nameserverChange` with before, planned and after. **Dry-run by default.**                                                                                                                                                                                                                                                                                                                                             | `domain`, `nameServers[]` (2 to 13), `dryRun`                                                |
| `removePrivacy`     | Cancels Domains By Proxy privacy (`DELETE /v1/domains/{domain}/privacy`) and waits for GoDaddy to show it off, writing a `privacyChange`. Required before a transfer away: while privacy is on, the proxy is the registrant of record and GoDaddy NACKs the transfer with "express written objection from the Transfer Contact". GoDaddy's free privacy tier refuses the cancel with a 409; see [Free privacy tier](#free-privacy-tier-and-exposewhois). **Dry-run by default.**                           | `domain`, `allowExposeWhois`, `consentIp`, `dryRun`                                          |
| `prepareTransfer`   | Unlocks a domain, waits for GoDaddy to show it unlocked (GoDaddy applies the change asynchronously), and records in a `transferUnlock` resource whether GoDaddy holds an `authCode`. The code itself is never stored: the gaining registrar's step reads it from GoDaddy at transfer time. Refuses while Domain Protection is on. **Dry-run by default.**                                                                                                                                                  | `domain`, `dryRun`                                                                           |
| `apiUsage`          | Reads GoDaddy's request counts for this credential for one month (`GET /v2/domains/usage/{yyyy-mm}`), with per-path detail. GoDaddy keeps three months.                                                                                                                                                                                                                                                                                                                                                    | `month` (yyyy-mm, default current), `includeDetail` (default true)                           |

#### Free privacy tier and exposeWhois

GoDaddy's free privacy tier cannot be cancelled: `DELETE .../privacy` answers
409 "Free DBP cannot be canceled". The only way to switch it off is
`PATCH /v1/domains/{domain}` with `exposeWhois: true` and an `EXPOSE_WHOIS`
consent, which publishes the registrant's contact data in public WHOIS and
records a legal consent on the domain owner's behalf.

`removePrivacy` takes that path only when called with `allowExposeWhois: true`.
Without it the 409 fails the method with an explanation and nothing changes.
With it, the consent's `agreedBy` is `consentIp` when you pass one; otherwise
the method makes one outbound HTTPS request to Cloudflare's trace page
(`/cdn-cgi/trace` on Cloudflare's public resolver address, the one
`one.one.one.one` resolves to) to learn this machine's public IP and records
that. Pass `consentIp` to avoid that request. The dry run makes neither request;
it reports which path an apply would take, and its `privacyChange` record
carries `freeTierFallback: exposeWhois` or `refuse`. Set
`allowExposeWhois: true` only with the owner's agreement.

### `@dougschaefer/godaddy-dns`

This model reads and writes DNS records in zones hosted on GoDaddy nameservers,
and exports whole zones for loading at another DNS host. The v1 methods below
act on every record of a type and name at once; the v3 methods in the next
section address one record by ID.

| Method           | What it does                                                                                                                                                                                                                                                                                                                                                                                       | Arguments                                                               |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `listRecords`    | Lists DNS records for a zone, or only one type, or one type and name, into a `recordSet` resource with a count, an `empty` flag, a `truncated` flag, and counts by type.                                                                                                                                                                                                                           | `domain`, `type`, `name` (requires `type`; `@` is the apex)             |
| `exportZones`    | For many domains in one run, converts each whole zone for another DNS host and writes a `zoneExport`: `bind` (a BIND zone file), `records` (a canonical list for parity checks at the new host), `excluded` (every record left behind, with a reason), `forwardedHosts`, and `forwarding` (each forwarded host's current redirect target). Also writes a `zoneExportIndex` named `all`. Read-only. | `domains[]`, `probeForwarding` (default true)                           |
| `addRecords`     | Adds records and leaves existing ones in place (`PATCH /v1/domains/{domain}/records`). Records that already exist are left out of the request, and no request is sent if nothing is left. Refuses apex NS outright. **Dry-run by default.**                                                                                                                                                        | `domain`, `records[]` (type, name, data, ttl, priority, ...), `dryRun`  |
| `replaceRecords` | Replaces every record of a type and name (`PUT .../records/{type}/{name}`), or of a whole type when `name` is omitted (`PUT .../records/{type}`). **Dry-run by default.**                                                                                                                                                                                                                          | `domain`, `type`, `name`, `records[]`, `allowApexNameservers`, `dryRun` |
| `deleteRecords`  | Deletes every record of a type and name (`DELETE .../records/{type}/{name}`). **Dry-run by default.**                                                                                                                                                                                                                                                                                              | `domain`, `type`, `name`, `allowApexNameservers`, `dryRun`              |

#### v3 record-ID methods

> **Untested live.** `listRecordsV3` has been run against a real account, but
> none of the v3 writes (`createRecord`, `replaceRecordById`,
> `deleteRecordById`) has been sent to GoDaddy yet. Keep them on their dry-run
> default until you have tried one on a throwaway record.

GoDaddy's v3 Domains API addresses one DNS record by a server-assigned
`recordId` (`/v3/domains/zones/{zone}/dns-records`), where the v1 methods above
act on every record of a type and name at once. These methods use it. The v1
methods stay as they are.

| Method              | What it does                                                                                                                                                                                                                                                                                                            | Arguments                                                        |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| `listRecordsV3`     | Lists records through v3 (`GET .../dns-records`), optionally filtered by type and/or name, into a `recordSetV3` resource. Every record carries its `recordId`. Pages of 100 are followed until a short page or a `links` list with no `rel=next`; a full page with no `links` at all is flagged `truncated`. Read-only. | `domain`, `type`, `name` (`@` is the apex)                       |
| `createRecord`      | Creates one record (`POST .../dns-records`). An identical record already in the zone (CAA `flag` and `tag` included) is not created again. Refuses SOA and apex NS outright. **Dry-run by default.**                                                                                                                    | `domain`, `record` (type, name, data, ttl, ...), `dryRun`        |
| `replaceRecordById` | Replaces one record by ID (`PUT .../dns-records/{recordId}`). v3 replaces every writable field, so pass the complete record. The current record is looked up first; an unknown ID is an error. **Dry-run by default.**                                                                                                  | `domain`, `recordId`, `record`, `allowApexNameservers`, `dryRun` |
| `deleteRecordById`  | Deletes one record by ID (`DELETE .../dns-records/{recordId}`). An unknown ID is recorded as nothing to delete. **Dry-run by default.**                                                                                                                                                                                 | `domain`, `recordId`, `allowApexNameservers`, `dryRun`           |

v3 records need a `ttl` between 600 and 86400 seconds; GoDaddy's v3 spec
requires it on every write. CAA records take `flag` and `tag` as separate
fields. The v3 API has no single-record read, so the ID-based methods list the
whole zone to find the current record. Their `change` resources are named
`<domain-slug>-<operation>-v3-dryrun` or `...-v3-applied`, so they never
overwrite a v1 change record. The same guards apply: SOA is never writable, and
an apex NS record (current or new) needs `allowApexNameservers: true`.

GoDaddy's domains-v3 OpenAPI declares `recordId` only as an opaque
`type: string` path parameter (its example is a base64url string), but IDs from
the live API are not always URL-safe: besides UUIDs, GoDaddy returns IDs such as
`<1234567890>-[1000]-0a1b2c3d-...`. OpenAPI 3 path parameters are
percent-encoded per RFC 3986, so the ID goes into the path with every character
outside `A-Z a-z 0-9 - . _ ~` encoded (`<` becomes `%3C`, `[` becomes `%5B`),
which is what a client generated from the spec would send. IDs containing
whitespace, `/`, `\`, `?`, `#` or `%` are refused, so an ID can never change
which route is called. That GoDaddy routes an encoded ID of the bracketed form
to the right record has not been confirmed live, because no v3 write has been
sent; try `deleteRecordById` or `replaceRecordById` on a throwaway record first.

Each write method stores a `change` resource named
`<domain-slug>-<operation>-dryrun` or `<domain-slug>-<operation>-applied`, so a
later dry run never hides the last applied change from `data.latest`. (A run
with `dryRun: false` that had nothing to do is stored under `-dryrun`, with
`dryRun: false` and `applied: false`.) The resource holds the request it would
send (or did send), the `before` records for the affected slice, the `planned`
result, and, only when applied, the `after` records re-read from GoDaddy.
`dryRun` records what the caller passed; `applied` is `true` only when a
mutating request was actually sent. If the write succeeds but the follow-up read
fails, the change is still stored with `after: null` and a note. Every run logs
at info level whether it was a dry run.

Guard rails:

- SOA records are never writable.
- NS records at the apex (`@`, or the zone name in any form) can only be
  replaced or deleted with `allowApexNameservers: true`, because that can take a
  domain offline. A whole-type NS replace (no top-level `name`) is treated as an
  apex change and needs the same flag, whatever the per-record names are.
- `addRecords` refuses apex NS records outright. It has no override.
- Replacing an entire zone (`PUT /v1/domains/{domain}/records`) is not exposed,
  and no record name can widen a type/name request into a whole-type or
  whole-zone one (see below).

Record names are normalised and validated before any guard runs or any URL is
built:

- surrounding whitespace is trimmed and the name is lower-cased;
- `@` and `@.` mean the apex;
- one trailing dot (FQDN form) is stripped;
- the bare zone name or its FQDN (`example.com`, `example.com.`) maps to `@`,
  and `www.example.com` becomes `www`;
- the empty string, `.`, `..`, empty or dots-only labels (`a..b`), and any
  character other than `a-z 0-9 _ -` are rejected, so `/`, `?`, `#`, `%`, `\`
  and whitespace can never reach a URL path;
- `*` is allowed only as a whole first label (`*`, `*.sub`).
- the zone suffix is stripped exactly once, and a name that still is, or still
  ends in, the zone after that (the doubled form `example.com.example.com`, or
  `www.example.com.example.com`) is rejected as ambiguous rather than being read
  as the apex. Normalisation is idempotent, and the path builder refuses any
  name that is not already normalised, so the name the guards check is exactly
  the name that is sent.

Record types are case-insensitive (`ns` and `NS` are the same type). As a last
check, the client refuses any records path that a URL parser would rewrite.

Preview a change, then apply it once the plan looks right:

```bash
# Plan only (the default): reads current records, writes a `change` resource
swamp model method run my-godaddy-dns addRecords --input '{
  "domain": "example.com",
  "records": [{"type": "TXT", "name": "_verify", "data": "token-value", "ttl": 600}]
}'

# Apply
swamp model method run my-godaddy-dns addRecords --input '{
  "domain": "example.com", "dryRun": false,
  "records": [{"type": "TXT", "name": "_verify", "data": "token-value", "ttl": 600}]
}'
```

Pass a record name of `@` as JSON (`--input '{"name":"@", ...}'`), not as
`--input name=@`, because swamp reads `key=@path` as a file reference.

### `@dougschaefer/godaddy-availability`

This model is read-only and never purchases anything. It checks whether names
are available, suggests alternatives, and lists the TLDs GoDaddy sells.

| Method     | What it does                                                                                                                                                                                                                                 | Arguments                                         |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `check`    | Checks one to 500 names in one request through the read-only bulk endpoint (`POST /v1/domains/available`). Writes one `availability` resource per name. Prices are converted from GoDaddy's micro-units to decimal amounts. Never purchases. | `domains[]`, `checkType` (`FAST` default, `FULL`) |
| `suggest`  | Suggests alternative names for a keyword (`GET /v1/domains/suggest`).                                                                                                                                                                        | `query`, `tlds[]`, `limit`, `waitMs`              |
| `listTlds` | Lists TLDs GoDaddy supports and has enabled for sale, with counts by generic and country-code.                                                                                                                                               | none                                              |

An availability answer with `definitive: false` came from cache. Re-check it
with `checkType: FULL` before anyone acts on it.

## Moving domains away from GoDaddy

`exportZones` sorts a GoDaddy zone into three groups:

- **Exported:** ordinary A, AAAA, CNAME, MX, TXT, SRV, CAA and delegated NS
  records. Names become FQDNs, hostnames are lower-cased, a CNAME to `@` becomes
  a CNAME to the domain, and TXT values are quoted and split at 255 bytes.
- **Dropped as GoDaddy plumbing:** apex NS and SOA (the new host assigns its
  own), and `_domainconnect`.
- **Reported, never copied:** an apex A record pointing at GoDaddy's forwarding
  service, along with every CNAME aimed at that apex, goes in `forwardedHosts`;
  rebuild those hosts as a redirect at the new host. An A record whose "address"
  is a label such as `Parked` or `WebsiteBuilder Site` is marked `unportable`,
  because it is a GoDaddy feature rather than an address.

GoDaddy's forwarding API (`/v2/customers/{id}/domains/forwards`) refuses PATs,
so the forwarding target is read from the forwarding service itself: a plain
HTTP request to each forwarded host, with redirects not followed. A host that
does not answer HTTP is recorded with `location: null`.

The usual order is: `transferReadiness`, `exportZones`, load and verify the zone
at the new host, `setNameservers`, wait for the new host to see the change,
`removePrivacy`, `prepareTransfer`, then start the transfer at the gaining
registrar, reading the `authCode` from GoDaddy at that moment. Do not plan on
storing the code and passing it to a later workflow step: a vault reference that
arrives as data is not evaluated, so the step would receive the reference text,
not the code.

`setNameservers` and `prepareTransfer` poll GoDaddy for up to 90 seconds after
the change, because a read straight after the PATCH still shows the old value.

## Using the data in workflows

The methods write their results as swamp data, so later workflow steps read them
through CEL rather than calling GoDaddy again:

```yaml
# All domain names on the account
${{ data.latest("my-godaddy-domains", "all").attributes.domains }}

# Record count for a whole zone after listRecords
${{ data.latest("my-godaddy-dns", "example-com-zone").attributes.count }}
```

Data instance names are built so that they cannot collide. In a domain, dots
become `-` and literal hyphens become `--`, so `example.com` is `example-com`
and `a-b.example.com` (`a--b-example-com`) never collides with `a.b.example.com`
(`a-b-example-com`). A whole-zone `recordSet` is `<domain-slug>-zone`. A type or
type+name slice is a readable slug plus a short hash of the exact domain, type
and name, such as `example-com-a-wildcard-1a2b3c4d`. `listRecords` logs the
instance name it wrote. Per-domain migration data adds a suffix so specs never
share a name: `zoneExport` is `<domain-slug>`, `transferReadiness` is
`<domain-slug>-readiness`, `transferPlan` is `<domain-slug>-transfer-plan`,
`transferUnlock` is `<domain-slug>-transfer-unlock`, and `nameserverChange` is
`<domain-slug>-dryrun` or `<domain-slug>-applied`.

## Rate limits and access gates

GoDaddy documents a limit of 60 requests per minute per credential on the v1
Domains API, and a newer rate-limit page quotes 600 requests per ~23-minute
window "subject to change", with a warning that limits may move from
per-credential to per-account. A 429 carries `Retry-After`. The client retries
GET requests, and the read-only bulk availability check (a POST to exactly
`/v1/domains/available`), up to three times on 429 or 5xx, honouring
`Retry-After`. Every other POST, and every PUT, PATCH and DELETE, is attempted
exactly once and never replayed. Successful responses do not carry rate-limit
headers, so use `apiUsage` to see how many requests the credential has made this
month.

Access is also gated by the account:

- **Domain management and DNS** require the account to hold at least one domain,
  or a plan that grants management access. Until April 2026 GoDaddy restricted
  the production management and DNS APIs to accounts with 10+ domains or a
  Discount Domain Club plan. GoDaddy's help article still describes the
  availability API as limited to accounts with 50+ domains, although an
  availability check succeeded during testing on a smaller account. If a read
  returns 403 with an account-eligibility message, one of these gates is the
  likely cause.
- **Paid operations** need a billing method on file. This extension has none.
- **Shoppers and certificates APIs** do not accept PATs. Calls to
  `/v1/shoppers/{id}` and `/v2/customers/{id}/certificates` return 401 with a
  PAT, and GoDaddy's PAT scope catalogue has no shopper or certificate scope, so
  this extension does not cover them.
- **Domain Protection** (`transferProtected`) cannot be changed with a PAT. The
  v1 update schema has no such field (`PATCH` returns 422 `INVALID_PROPERTY`,
  verified 2026-10-09), and the customers API refuses PATs. Turning it off takes
  the GoDaddy dashboard and identity verification.
- **Domain forwarding** lives in the customers API, which refuses PATs with 403
  `ACCESS_DENIED`. `exportZones` reads forwarding targets over HTTP instead.
- **DNS methods only work for zones on GoDaddy nameservers.** A domain delegated
  elsewhere has no GoDaddy zone to read or write.

Errors include the status, the verb and path, GoDaddy's error code and message,
the first ten `fields[]` entries of a validation (422) error, and a short hint
about what that status usually means. They never include the token.

Paged listings report `truncated: true` rather than stopping silently: domains
when `maxItems` is reached, records after 200 full pages or when a full page
returns nothing new (which is what an API that ignored the page offset would
do). Either case is also logged at info level. The flag errs on the side of
`true`: a listing that ends exactly at the cap (exactly `maxItems` domains, or
exactly 200 full pages of records) is reported as truncated because the client
cannot tell it from one that was cut off.

## API versions

The extension uses the v1 Domains API for domains and type/name DNS operations,
v2 only for usage counters, and v3 (GoDaddy's "Domain Lifecycle Management" API,
`/v3/domains/...`) for the record-ID DNS methods. The v3 routes and fields
follow GoDaddy's published `domains-v3.json` OpenAPI spec. v3's
quote-then-execute commerce operations are not used.

## License

MIT. See `LICENSE.txt`.
