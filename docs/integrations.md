# Integrations and service assurance

[Documentation index](README.md) · [Project README](../README.md)

## Traefik runtime evidence

Set `YGGFLARE_TRAEFIK_API_URL` to a restricted numeric HTTP(S) LAN or
loopback origin. Do not enable a public or insecure dashboard.

The collector reads paginated HTTP/TCP/UDP routes, services and middleware
every five minutes. HTTPS verifies certificates. No credentials, redirects,
proxies or arbitrary endpoints are supported.

```sh
docker exec yggflare yggflare traefik refresh
docker exec yggflare yggflare traefik status
docker exec yggflare yggflare traefik routes
docker exec yggflare yggflare traefik services
docker exec yggflare yggflare traefik middlewares
```

The Web UI, MCP and metrics read saved evidence. Failed or incomplete
collection retains the last complete snapshot and marks it unverified.
Router host mentions are not proof of rule evaluation or reachability.
See the [Traefik API documentation](https://doc.traefik.io/traefik/reference/install-configuration/api-dashboard/).

## UniFi DNS migration preflight

Configure the local UniFi Network API:

| Variable                      | Purpose                                             |
| ----------------------------- | --------------------------------------------------- |
| `YGGFLARE_UNIFI_API_URL`      | Numeric HTTPS LAN origin                            |
| `YGGFLARE_UNIFI_SITE_ID`      | Site UUID if multiple sites are visible             |
| `YGGFLARE_UNIFI_TLS_NAME`     | Verified certificate name, if different from the IP |
| `YGGFLARE_UNIFI_API_KEY_FILE` | `/run/secrets/unifi_api_key`                        |

Mount the key as a read-only Docker secret, or use a private
`/config/unifi-api-key.txt` (mode 0600) for collection/preview only.
TLS verification is mandatory; install a trusted CA at `/config/unifi-ca.pem`
if required. No redirects, insecure TLS or legacy login.

```sh
docker exec yggflare yggflare unifi plan --json
```

The read-only comparison uses the Cloudflare zone selected by
`YGGFLARE_INTERNAL_DOMAIN`. It reports DNS-only RFC1918 A records, LAN
membership, existing policies and conflicts. Public, special-use,
wildcard and invalid names cannot authorize creation.

A single eligible name defines the expected PTR. For shared IPs, tag
exactly one eligible Cloudflare A record `yggflare:canonical`.
Unresolved aliases, multiple addresses, AAAA/CNAME, forwarding policies
and local conflicts require review. Existing matching policies are not claimed.

See the [UniFi DNS policy API](https://altered-tech.github.io/unifi-openapi-specs/network/v10.3.58/openapi.html#tag/DNS-Policies).

## Review shared-address PTR names

```sh
docker exec yggflare yggflare unifi canonical-review --json
```

For each shared RFC1918 address, the report lists Cloudflare names, the
explicit canonical tag (if present), exact Compose/static-inventory
declarations, local policy conflicts and direct gateway A/PTR observations.
A single unambiguous declared name is a candidate for the
`yggflare:canonical` tag; conflicting tags, ineligible aliases and
out-of-LAN groups require review. The report never selects a name based
on an existing PTR alone.

Review the reported DNS answers before tagging the chosen Cloudflare
record. A suggestion is not a DNS write plan. This command makes no
changes; shared-address creates remain excluded from automatic and
manual apply pending validation of gateway behaviour.

For one active static entry with declared aliases or companion addresses:

```sh
docker exec yggflare yggflare unifi alias-companion-review HOSTNAME --json
```

The review compares the gateway A answer with the declared primary and all
companions, checks each declared alias with a direct CNAME query, and checks
PTR for each address. It reports shared-address declarations independently
of current replies. The gateway may source those replies from multiple
backends, so the review leaves policy and ownership unchanged.

## Verify gateway DNS replies

```sh
docker exec yggflare yggflare unifi verify --json
docker exec yggflare yggflare unifi verify HOSTNAME --json
```

Queries port 53 on the configured gateway directly, using UDP and TCP
fallback. Compares A and PTR replies with Cloudflare expectations, with
no CNAME chasing. The hostname-specific form still considers aliases.

Up to 512 queries per invocation. Exit status: `0` matched, `1` review,
`2` verification unavailable. IPv6 AAAA/PTR assessment uses the separate command below; IPv6 writes are not supported.

## Preview UniFi DNS creates

```sh
docker exec yggflare yggflare unifi reconcile-plan --json
```

A create requires a unique in-LAN Cloudflare A record, no existing UniFi
policy, a matching or absent A reply and an absent PTR reply.

Shared addresses (even tagged canonical aliases), conflicts, timeouts
and out-of-LAN addresses remain excluded. Already matching A/PTR pairs
need no create. The fingerprint binds live inputs and DNS replies.
This command never writes or claims ownership.

## Review client-associated DNS

```sh
docker exec yggflare yggflare unifi client-dns-review --json
docker exec yggflare yggflare unifi client-dns-review host.internal.example.net --json
```

This read-only migration assessment compares the private static inventory,
Cloudflare A records, UniFi policies, connected client IP/MAC identities,
and configured clients from the legacy site-scoped client GET endpoint.
The existing API key and verified TLS connection are reused; the site
reference is obtained from the selected Integration API site.
For unique, exact reservation matches it queries the gateway for A and PTR.
Offline configured clients can be reviewed. Retired entries, shared
identities, aliases, conflicting reservations and client DNS names remain
excluded. The report does not disclose MAC addresses or raw client records.

The report distinguishes configured reservations and Local DNS settings
from DNS replies. Matching A/PTR does not establish their source.
Rows excluded from DNS eligibility still show reservation and client DNS
configuration evidence when their declared identity is unique. Alias and
companion counts and `excluded_configuration_counts` help assess those
exclusions without relaxing the migration safeguards.
A disabled Local DNS setting with a matching reservation is a candidate,
not write authorization; existing policies must remain intact pending a
guarded migration. API failure or invalid configuration fails the review
rather than treating missing data as absence. No policies, reservations,
ownership entries or settings are changed. Existing automatic policy
reconciliation is unaffected. No new credentials or variables are required
on gateways that accept the existing API key for the legacy GET.

See [UniFi DNS records and local hostnames](https://help.ui.com/hc/en-us/articles/15179064940439-UniFi-DNS-Records-and-Local-Hostnames).

## Hybrid DNS backend assessment

```sh
docker exec yggflare yggflare unifi hybrid-dns-plan --json
```

This read-only assessment combines live client configuration, exact
Compose/static declarations, Cloudflare A records, gateway A/PTR replies,
live policies and the validated policy ownership journal. It prefers
verified client DNS for eligible physical devices and preserves Policy
Engine coverage for other eligible endpoints. Unknown, conflicting or
undeclared evidence remains review-only.

Potential savings count only exact unchanged automatically owned policies
with a connected, uniquely declared client, matching reservation and
A/PTR, and no pending policy operation. Manual, legacy and unmanaged
policies are protected. A matching reply does not identify its source.
Potential savings are not permission to delete or proof of quota behavior.
When the matching connected client is the missing prerequisite, the plan
identifies whether enablement or migration is waiting for that evidence.
An unobserved client may still be online. These rows remain in review and
are excluded from potential savings.
Each successful explicit assessment saves aggregate counts. Read the
same saved evidence with `unifi status --json`, the Web UI **UniFi**
status, or MCP `get_unifi_status`. The assessment is fresh for 15 minutes
from collection start. A failed assessment leaves the previous counts
and timestamp intact. Prometheus exposes aggregate counts with
availability and freshness gauges and omits counts when evidence is unavailable.

The UniFi status also shows the current migration enablement journal
state independently of the assessment timestamp. An acknowledged PUT
can await readback, an unresolved intent requires operator review, and
verified enablement retains the existing policy.

## Client DNS migration preflight

After the compatibility and enablement pilots are verified, inspect one
connected candidate with an exact automatically owned policy:

```sh
docker exec yggflare yggflare unifi client-dns-migration-plan HOSTNAME --json
```

The preflight requires linked same-target verified pilot journals,
unique declarations, reservation and A/PTR matches, an unchanged
automatically owned policy with no metadata or exactly the documented
`{"origin": "USER_DEFINED"}` response metadata, and no pending policy
operation. A disabled DNS name must be empty or already match the desired
hostname. It binds the existing policy and client settings, expected enabled
settings, declarations and ownership to an evidence fingerprint. The preview reports whether the
original disabled DNS name is omitted, null, empty or retained. Use that
shape to plan restoration. Verify exact restoration with the policy present
before approving any withdrawal. Generate a separate approval with the
enablement preview.

## Client DNS migration enablement

The first migration stage enables client DNS while retaining the exact
automatically owned policy. Review a separate approval:

```sh
docker exec yggflare yggflare unifi client-dns-migration-enable-plan HOSTNAME --json
docker exec yggflare yggflare unifi client-dns-migration-enable-apply HOSTNAME FINGERPRINT
```

Pause concurrent client configuration edits. The explicit apply requires
the mounted secret, shared writer lock, fresh exact evidence and a durable
private `/data/unifi-client-dns-migration-enable.json` journal. It sends
only the two DNS fields, verifies the expected client configuration and
unchanged ownership/policy with A/PTR, and retains the existing policy.
If readback fails after the journal records an acknowledgement, recheck
with the same hostname:

```sh
docker exec yggflare yggflare unifi client-dns-migration-enable-verify HOSTNAME
```

Verification repeats the fresh reads under the shared lock. It requires the
same client, declaration, pilot, policy and ownership evidence bound at apply
time. It only updates the local journal on success. A changed input, an
intent-only journal, or an older acknowledgement lacking the recovery
binding requires operator review. Preserve the journal and existing policy.
An unverified PUT preserves its intent and records a fixed failure stage for a
transport failure, gateway HTTP status or unusable acknowledgement. Inspect the
private journal and repeat the read-only migration preflight to compare the
original client settings and retained policy. An unchanged readback does not
authorize retrying a one-shot PUT.

Review an intent-only migration under the shared writer lock:

```sh
docker exec yggflare yggflare unifi client-dns-migration-intent-review HOSTNAME --json
docker exec yggflare yggflare unifi client-dns-migration-intent-release HOSTNAME FINGERPRINT
```

A fresh review binds the original journal bytes, exact client, reservation,
owned policy and gateway A/PTR. The current settings can match the original
disabled state or the intended enabled state. Either can coexist with an
uncertain prior request outcome. Release is allowed only when the application
durably recorded a terminal failure during read-only preparation, before any
PUT dispatch, and fresh checks still match the original settings. Older
intents, transport failures, HTTP errors and unusable acknowledgements stay
blocked. Every release preserves the original bytes in a private receipt,
leaves the policy available and requires a separate fresh enablement approval
before any new attempt.

A verified `enabled_policy_retained` stage keeps both DNS backends active.
Review rollback evidence and policy dependencies while the policy is present:

```sh
docker exec yggflare yggflare unifi client-dns-migration-rollback-review HOSTNAME --json
docker exec yggflare yggflare unifi client-dns-migration-removal-review HOSTNAME --json
```

Both reviews require the journal's verification binding and fresh matching
client, policy, ownership and A/PTR evidence. The rollback review uses the
original settings digest to distinguish an omitted, null, empty or retained
DNS name with the original disabled flag. It leaves the policy and journal
in place. Exact restoration needs a separately verified gateway write workflow.

After an explicitly approved operator restoration, verify the readback
while the owned policy is still present:

```sh
docker exec yggflare yggflare unifi client-dns-migration-rollback-verify HOSTNAME --json
```

Verification requires a previously bound, verified enablement journal. It
confirms the original client settings digest, original DNS field shape,
retained policy, ownership and current A/PTR. The command only reads live
state and leaves the enablement journal intact. It cannot verify the
method used to restore the prior settings.

The removal review checks private inventory, Cloudflare, UniFi policies,
Compose and Docker for aliases and dependencies. It includes the policy
digest, configured policy TTL, and observed gateway A and PTR TTLs.
Independent client DNS verification needs evidence after policy absence
and cache expiry.

### Cloudflare desired-source cutover review

```sh
docker exec yggflare yggflare unifi cloudflare-cutover-review HOSTNAME --json
```

This simulates omitting one exact unproxied internal A record from UniFi
planning. Review the current declaration, internal record and retained DNS
references, and any change to the expected canonical PTR. Current gateway
replies are collected with all records still in place. Resolver independence,
replacement of Cloudflare as a desired source, and retirement authorization
remain separate prerequisites.

Use the broader declaration source comparison to find exact static and
Compose primary IPv4 declarations missing from Cloudflare, conflicting
records, and scoped Cloudflare A records without an exact primary
declaration.

```sh
docker exec yggflare yggflare unifi declaration-source-review --json
```

Declared aliases, companion addresses, retained DNS and conflicting PTR
expectations remain visible for review. The comparison uses the current
policy configuration and makes no live DNS queries.

## Client DNS API compatibility pilot

The legacy client configuration endpoint has been observed to accept a
GUI PUT with DNS settings and other client settings. API-key write
authorization and a minimal two-field PUT still require live verification.

Choose a connected client already configured manually with its exact
inventory hostname, matching reservation and gateway A/PTR, and no
matching Policy Engine record or ownership entry. Pause concurrent
client setting edits. Review the plan before approving a same-value PUT:

```sh
docker exec yggflare yggflare unifi client-dns-pilot-plan HOSTNAME --json
docker exec yggflare yggflare unifi client-dns-pilot-apply HOSTNAME FINGERPRINT
docker exec yggflare yggflare unifi client-dns-review HOSTNAME --json
```

The mounted UniFi secret is required for apply. The plan binds the live
target, declarations, policy evidence and known client settings. Apply
uses the shared UniFi writer lock, checks pending and owned policy
operations, journals intent in `/data/unifi-client-dns-pilot.json`,
and submits only the two existing DNS values. It requires a matching
acknowledgement and fresh configuration and DNS evidence. A failed or
ambiguous attempt remains pending and blocks another client pilot; do
not replay it or remove the journal without reviewing the client state.
The CLI reports the failing stage and, for rejected PUT requests, the
numeric HTTP status only. The journal's optional stage is `intent`,
`acknowledged` or `verified`; older pending journals lack this detail.
Intent alone cannot establish that the HTTP request was sent. No
response body, credential, or raw client record is logged.
For HTTP 200 with a valid success envelope, the pilot distinguishes
full, partial and empty acknowledgement data. Multiple rows or any
explicit conflicting identity, reservation or DNS value are rejected.
Sparse acknowledgements require the same fresh full configuration and
A/PTR checks as full acknowledgements. The acknowledgement category is
recorded in the journal. A same-value request accepted with unchanged
settings does not prove that the API can modify client settings; a
separate guarded state-changing test is required before migration.

This is a compatibility test, not a migration or ownership claim.
No changes are intended, but minimal PUT behavior is not established
until tested. Known configuration fields are checked after the request;
this is not proof that every unreported setting was preserved. No
policy deletion, new client DNS enablement or scheduler change is
authorized by this pilot.

## Client DNS state-changing enablement pilot

After a verified same-client compatibility pilot, use the GUI to disable
Local DNS Record on that same client while retaining its exact hostname
and reservation. Confirm the A/PTR replies still match. No policy or
policy ownership may exist for that name or address.

```sh
docker exec yggflare yggflare unifi client-dns-enable-plan HOSTNAME --json
docker exec yggflare yggflare unifi client-dns-enable-apply HOSTNAME FINGERPRINT
docker exec yggflare yggflare unifi client-dns-review HOSTNAME --json
```

This separate one-shot manual operation requires a verified same-target,
same-host compatibility journal. The plan binds the disabled state and
the expected enabled settings digest. Apply checks the fresh fingerprint
under the shared writer lock, persists intent in
`/data/unifi-client-dns-enable.json`, and sends only the DNS fields.
Even an empty acknowledgement requires a fresh GET proving the flag
changed from false to true, exactly matching known settings and A/PTR.
Any existing enablement journal blocks another attempt; preserve both
journals. If the operation fails, inspect the live state and do not retry
or delete evidence. No automatic enables, policy changes, reservations
or ownership claims are authorized. Do not edit the client concurrently.

## Guarded UniFi DNS pilot

Keep automatic creation disabled for the first pilot. The mounted
`/run/secrets/unifi_api_key` must have read/create permission for the site.

```sh
docker exec yggflare yggflare unifi reconcile-plan HOSTNAME --json
docker exec yggflare yggflare unifi apply HOSTNAME FINGERPRINT
docker exec yggflare yggflare unifi verify HOSTNAME --json
```

Approve one exact hostname and its fresh fingerprint. Pause concurrent
DNS policy edits during the pilot; the API lacks a conditional create.
Yggflare revalidates Cloudflare, UniFi and gateway replies before one POST
with a 300-second TTL. Ownership requires the acknowledged policy ID,
matching live policy and matching A/PTR replies.

### Pending operations

The private `/data/unifi-ownership.json` journal records intent before POST.
After acknowledgement, verification has a ten-minute persisted deadline.
Each invocation checks up to three times, five seconds apart. Pending
verification is retried after 30 seconds; actual failures back off for
at least five minutes.

| Outcome | Behaviour |
| --- | --- |
| Matching policy; A or PTR absent | `pending_dns_verification` (exit 3) |
| Acknowledged write; timeout, transport error or SERVFAIL | Retry verification within the original deadline |
| Matching policy and A/PTR | Record ownership; eligible for notification |
| Conflicting answer or policy, REFUSED, protocol error, failed API read or expired deadline | Fail; retain journal for review |
| Missing create acknowledgement | Block further writes; operator review required |

An unresolved entry blocks new creates. Within the deadline, rerun the
same manual apply invocation to verify the existing policy without another
POST. Manual create cannot recover another hostname or a pending repair or
retirement. Recovery rechecks the current zone and LAN scope before accepting
DNS evidence. DNS replies with an unexpected answer owner, class or type,
a mismatched question/ID or unresolved truncation never prove verification.
Older acknowledged entries receive a deadline on first verification.
Never infer ownership from a matching policy alone or discard the journal.
A create or recreate acknowledgement that reuses an existing policy ID
leaves the intent unacknowledged and blocks further writes.
Transient DNS failures log the query type (A or PTR) and failure category,
without raw replies or exception text. A conflicting reply still blocks
verification even when the other query fails transiently. Pre-write checks
remain fail-closed. Acknowledged retirement also retries transient DNS
failures within its original deadline, without another DELETE.

Pending status appears in Operations jobs, `system jobs` and MCP
`get_job_status`. Prometheus sets
`yggflare_job_unifi_apply_pending_dns_verification` and omits the latest
attempt success metric while pending.

## Opt-in scheduled UniFi creates

After a verified manual pilot, enable:

```yaml
YGGFLARE_UNIFI_APPLY_INTERVAL_SECONDS: "60"
YGGFLARE_UNIFI_AUTO_APPLY: "true"
YGGFLARE_UNIFI_CREATE_BATCH_SIZE: "1"
YGGFLARE_UNIFI_DISCORD_NOTIFY: "true"
YGGFLARE_UNIFI_INDEPENDENT_WORKER: "false"
```

Automatic scope is the intersection of Cloudflare A records and exact
Compose/static-inventory hostname/IPv4 declarations. Ambiguous,
runtime-only and Cloudflare-only names are excluded. Addressless short
container hostnames in other stacks are not LAN A declarations; explicit
DNS names, conflicting static addresses and invalid address declarations
still block eligibility. The declarations are rechecked before creation.
Manual approval remains available.

The `unifi_apply` job creates at most one policy per invocation by default.
Set `YGGFLARE_UNIFI_CREATE_BATCH_SIZE` to 1–5 to change this bound; each POST
requires fresh declarations, gateway DNS, Cloudflare and policy evidence under
the same writer lock. Stop the batch at any pending verification, error or
no-op. A recovery or retirement never starts a create batch. Manual apply is
still limited to one approved hostname. The interval defaults to 60 seconds
(30–3600 configurable). Pending verification
uses a 30-second retry interval. Consecutive successful cycles with no work
and no diagnostics log the first result and repeat it at most every 15 minutes.
Job status still records every run. Pending verification, warnings and failures
are logged immediately.
An unresolved journal entry blocks further writes. Owned policy repair
requires manual approval; retirement requires a separate opt-in.

Discord notifications are optional and sent only after policy and A/PTR
verification. Attempts are journaled; unconfirmed deliveries are not
retried. Disable automatic creation to stop the writer or before rolling
back to an image that does not support the current journal.

### Diagnose automatic eligibility and latency

```sh
docker exec yggflare yggflare unifi create-status --json
docker exec yggflare yggflare unifi create-status HOSTNAME --json
```

This private local command reads bounded saved evidence; it does not query
the gateway or apply changes. Keep its hostname/address output private.
The automatic planner reports exact declaration exclusions, missing source
records, ownership conflicts, matching policy configuration, already-resolving
A/PTR of unknown origin, and forward/reverse review or proposed create.
An owned policy matches only when its saved ID and recorded policy fields
agree with the live policy. Replaced or changed policies require review.
A matching configured policy is not proof of current DNS resolution.

First-seen and continuously eligible timestamps begin with the first
observed evidence, not the declaration's actual creation time. Failed,
pending, stale or incomplete observations break continuity. A verified
create removes only that candidate from the last observed backlog without
refreshing unrelated evidence. The latest eight transitions per current
identity and bounded per-policy acknowledgement, verification and webhook
submission milestones are persisted privately in `/data`. Older policies or
interrupted observations may lack timestamps. A webhook acceptance is not
proof of recipient receipt. Matching dynamic DNS, including DHCP-derived
answers, can suppress an automatic create; offline status and DHCP expiry
are not directly inferred.

Prometheus exposes only fixed aggregate
`yggflare_unifi_create_*_count` metrics, complete/fresh status, observation
timestamp, oldest continuously eligible/unfulfilled timestamps and scheduler
intent/age threshold. Stale or unavailable observations omit backlog counts
rather than inventing zero. Use the oldest eligible timestamp (not the
unfulfilled timestamp) for backlog alerting.

`YGGFLARE_UNIFI_INDEPENDENT_WORKER=true` optionally runs the automatic
writer independently of scans and read-only collectors. It still shares a
gate with scheduled Cloudflare mutations and backup creation, preserves
the existing shared writer lock for manual commands, and terminates the
active child process group at shutdown. Both independent scheduling and
larger batches are opt-in; validate the default deployment before enabling
either. Do not run multiple controllers against the same state.

## Repair owned UniFi DNS policies

```sh
docker exec yggflare yggflare unifi repair-plan HOSTNAME --json
docker exec yggflare yggflare unifi repair-apply HOSTNAME FINGERPRINT
```

The preview requires a verified ownership entry, one unique in-LAN
Cloudflare A record and an exact Compose/static-inventory declaration.
An unchanged owned policy can be updated to a new address using its
existing ID. A missing owned policy can be recreated if no replacement
or conflicting policy exists. Repair accepts the gateway's exact
`USER_DEFINED` origin metadata when the policy matches the journal.
Unknown metadata, extra fields and externally modified policies require
review.

Pause concurrent policy edits. The writer rechecks the fingerprint,
live policy list and declaration, then journals intent before one
PUT or POST. Ownership changes only after acknowledgement and matching
A/PTR replies. The previous ownership entry stays intact until verification.
A cached previous forward address is pending, not proof of success.
Unknown outcomes block writes; do not retry mutations manually.

Scheduled reconciliation can recover acknowledged repairs. A manual
repair can also be resumed using the same hostname and fingerprint.
Repairs use the same lock and deadline as creation. Automatic repair
is not enabled. Verify the old reverse address separately.
Older images may reject repair journal entries or repair notification
metadata. Disable the writer before rollback and retain the journal.

## Retire obsolete owned policies

```sh
docker exec yggflare yggflare unifi retirement-plan --json
```

The preview is read-only. To observe and retire eligible policies, enable
both automatic apply and the separate cleanup opt-in:

```yaml
YGGFLARE_UNIFI_AUTO_APPLY: "true"
YGGFLARE_UNIFI_AUTO_CLEANUP: "true"
YGGFLARE_UNIFI_ORPHAN_GRACE_HOURS: "24"
```

Grace is 24–720 hours. Previously verified automatically created policies
and explicitly adopted legacy retirement policies qualify; manual pilots
and unclaimed policies are protected.
The hostname and address must be absent from complete Cloudflare DNS
and private Compose/static/retained declarations. The live policy must
match the saved ID and recorded fields. The gateway's exact
`USER_DEFINED` origin metadata is supported; other nonempty metadata
or extra fields require review. Existing aliases, wildcards, modified
policies and local conflicts block retirement.

The writer persists observed orphan age in `/data/unifi-retirement.json`.
Reappearance, changed ownership, invalid evidence or an observation gap
over two hours resets eligibility. This is observed absence, not continuous
proof. Disabling cleanup resets observations on the next automatic cycle.

At most one exact-ID DELETE is issued per invocation after fresh checks.
The shared ownership journal retains the old entry until the API confirms
deletion and both A/PTR queries return absence. Cached old answers remain
pending within the existing deadline. Lost acknowledgement blocks writes;
never repeat a DELETE manually. Retirement notices are best-effort once
after durable verification; an interrupted notice is not replayed.

Keep both private state files. Older images cannot recover pending
retirements; disable the writer before rollback. No cleanup is enabled
by default. Verify the first retirement on the target gateway.

### Explicit adoption of a retired legacy UniFi policy

After the external and internal Cloudflare records are retired, review the
remaining local policy:

```sh
docker exec yggflare yggflare unifi legacy-claim-plan host.internal.example.net
docker exec yggflare yggflare unifi legacy-claim-apply host.internal.example.net APPROVAL_FINGERPRINT
```

This supports one unique enabled IPv4 A policy with the standard 300-second
TTL, only supported origin metadata, and exact matching direct gateway A
and PTR replies.
A verified same-target manual pilot must already exist. The policy's name,
address and exact row hash are bound to the gateway/site/Cloudflare target and
fresh approval. Any ownership overlap, pending write, local conflict,
Cloudflare declaration, Compose/runtime reference or private inventory
dependency blocks adoption. Both configured Cloudflare zones are checked.

Apply writes only the private ownership ledger, with distinct legacy
provenance, and resets any previous grace observation for the selected policy.
It never calls UniFi POST/PUT/DELETE or establishes a manual pilot. The normal
automatic cleanup opt-ins, observed grace period, fresh policy/dependency
checks, journaled DELETE and A/PTR absence verification govern retirement.
Legacy ownership cannot authorize repair. No new environment variables are
required. Review external consumers and compatibility resolvers independently
before approval; local Docker inspection does not cover other hosts.

## IPv6 DNS and resolver assessment

```sh
docker exec yggflare yggflare unifi ipv6-review --json
```

The report compares DNS-only Cloudflare AAAA records against UniFi AAAA
policies and direct gateway AAAA/PTR replies. Only addresses in the
explicit `YGGFLARE_DISCOVERY_IPV6_CIDRS` prefixes are queried.
Dual-stack names are supported; shared addresses use a unique
`yggflare:canonical` tag or remain ambiguous. DNS queries use the
configured gateway origin, not necessarily IPv6 transport.

Network detail GET requests expose configured SLAAC, DHCPv6, RA priority
and IPv6 DNS overrides where the API supports them. Automatic resolver
selection does not identify actual advertised servers. An absent field or
failed detail request is unknown, not evidence that IPv6 is disabled.

With `YGGFLARE_DISCOVERY_RA: "true"`, the command also solicits one
bounded RA sample per configured discovery interface. RDNSS addresses,
lifetimes and M/O flags are reported separately from API configuration.
Link-local and external advertised resolvers are observations only,
never new probe targets. No response does not establish absence.

DHCPv6 DNS option 23 is not observed by this command. Before cutover,
inspect DHCPv6 Reply/Information-request exchanges on each representative
client network (UDP ports 546/547) and compare the client's effective
resolver list with RA RDNSS and the intended DNS configuration. For
example, on a Linux client use `resolvectl status` and an authorized
interface-scoped packet capture. Do not renew leases merely to collect
evidence. RA M/O flags do not prove DHCPv6 DNS delivery.

### Periodic IPv6 assurance

Set `YGGFLARE_UNIFI_IPV6_ASSURANCE_ENABLED=true` to run the bounded
assessment at startup and then hourly. It requires explicit IPv6 discovery
prefixes and the existing UniFi and Cloudflare credentials. Router
solicitation also requires the separate RA opt-in and configured interfaces.

```sh
docker exec yggflare yggflare unifi ipv6-status --json
```

The CLI, UniFi Web view, and MCP `get_unifi_ipv6_status` read the same saved
counts. The MCP tool requires the inventory, Cloudflare and UniFi groups.
The `yggflare_unifi_ipv6_*` gauges expose aggregate counts and timestamps.
An assessment is fresh for two hours. Failed collections preserve the
previous saved assessment, and returned partial evidence is marked incomplete.
Unavailable assessments omit evidence counts. Assessments with no observed
RA omit RDNSS counts. The separate `unifi_ipv6` job records collection
success or failure.

Use the live review command for host and interface details. Periodic
assurance reports gateway DNS replies and sampled advertisements. Client
resolver selection and DHCPv6 DNS delivery remain unverified.

The assessment never changes DNS, DHCPv6 or RA configuration and does
not authorize IPv6 policy creation, updates or retirement.

## Technitium migration procedure

1. Export Technitium zones, reverse records and forwarding settings privately.
   Record DHCPv4/IPv6 DNS advertisements and keep Technitium running.
2. Review UniFi plans, shared IPs, conflicts and out-of-LAN records.
3. Verify A, PTR, AAAA, IPv6 reverse, forwarding and external lookups from
   representative clients against both resolvers.
4. Move a test network or client cohort to UniFi; renew leases and verify
   application resolution before expanding.
5. On failure, restore the original resolver advertisements and verify
   clients again. Retain Technitium and its backup until cutover is accepted.

## UniFi Network evidence

Set `YGGFLARE_UNIFI_COLLECT_ENABLED=true` to refresh every five minutes
using the configured origin, site and key.

```sh
docker exec yggflare yggflare unifi refresh
docker exec yggflare yggflare unifi status --json
docker exec yggflare yggflare unifi devices
docker exec yggflare yggflare unifi clients
docker exec yggflare yggflare unifi networks
docker exec yggflare yggflare unifi dns --json --all
```

CLI, Web UI, MCP and metrics share the saved projection: adopted devices,
connected clients, networks/VLANs and DNS policies. Doctor checks
configuration and freshness. A snapshot expires after 15 minutes; failed
refreshes retain the last complete snapshot.

The collector requests detail for up to 32 adopted devices, resolving
reported parent IDs to visible parent devices. Detail collection stops
starting requests after 60 seconds. Missing, invalid, unavailable and
unchecked uplinks remain distinct. This is controller topology evidence,
not proof of physical cabling, switch ports or client attachment.

DHCP leases and actual DNS replies are outside the collection.
See the [UniFi Network API](https://developer.ui.com/network/v11.0.97).

## Komodo and Uptime Kuma

Both optional collectors run every five minutes when configured and keep
the last complete snapshot on failure. They accept numeric LAN/loopback
origins only. HTTPS verifies certificates; LAN HTTP requires an explicit
`YGGFLARE_KOMODO_ALLOW_HTTP=true` or `YGGFLARE_KUMA_ALLOW_HTTP=true`
opt-in (credentials would traverse the LAN in plaintext). Prefer a restricted
TLS endpoint and do not use an administrator credential.

| Adapter | Origin setting            | Docker secret file setting and fixed path                        |
| ------- | ------------------------- | ---------------------------------------------------------------- |
| Komodo  | `YGGFLARE_KOMODO_API_URL` | `YGGFLARE_KOMODO_API_KEY_FILE=/run/secrets/komodo_api_key`       |
| Komodo  |                           | `YGGFLARE_KOMODO_API_SECRET_FILE=/run/secrets/komodo_api_secret` |
| Kuma    | `YGGFLARE_KUMA_API_URL`   | `YGGFLARE_KUMA_API_KEY_FILE=/run/secrets/kuma_api_key`           |

Create a Komodo service user with read permission only on intended servers,
stacks and deployments. Use a dedicated Kuma Prometheus API key. Never
commit credentials to this repository or pass values on the command line.
Prefer Docker Compose secrets mounted at the fixed paths above. The
explicit file settings accept only their corresponding paths. Docker
file-backed secrets are read-only bind mounts; Git/Compose may expose
source mode 0644 rather than 0600. Yggflare accepts these modes only for
explicit Docker secrets on read-only mounts, and rejects nonregular files,
symlinks, group/world writable files, and invalid or oversized contents.

For the standalone Compose example, add a local override granting the
desired secrets, for example:

```yaml
services:
  yggflare:
    environment:
      YGGFLARE_KOMODO_API_KEY_FILE: "/run/secrets/komodo_api_key"
      YGGFLARE_KOMODO_API_SECRET_FILE: "/run/secrets/komodo_api_secret"
      YGGFLARE_KUMA_API_KEY_FILE: "/run/secrets/kuma_api_key"
    secrets:
      - komodo_api_key
      - komodo_api_secret
      - kuma_api_key
secrets:
  komodo_api_key:
    file: ./private/komodo_api_key
  komodo_api_secret:
    file: ./private/komodo_api_secret
  kuma_api_key:
    file: ./private/kuma_api_key
```

Keep the source files private on the host. Compose file-backed secrets
are not encrypted at rest and do not enforce uid/gid/mode overrides.
Recreate the container after updating a file-backed secret, especially
when the host file was replaced atomically.

If a file setting is unset, the previous private `/config/komodo-api-key.txt`,
`/config/komodo-api-secret.txt` or `/config/kuma-api-key.txt` file remains
supported and must be inaccessible to group/other users (e.g. mode 0600).
An explicitly configured missing or invalid Docker secret never falls
back to a config file.
The only Komodo calls are documented read RPCs ListServers, ListStacks and
ListDeployments; Kuma uses GET /metrics. No redirects, proxy environment,
raw configuration, URLs with credentials, logs or mutation API calls.
See [Komodo API](https://komo.do/docs/ecosystem/api) and
[Kuma Prometheus API keys](https://github.com/louislam/uptime-kuma/wiki/Prometheus-API-Keys).
The available resources are limited by credential permissions and the
exporter; no exact host match does not prove absence of monitoring.
Kuma's endpoint does not prove notification configuration or receipt.

The Komodo and Monitoring Web UI tabs, MCP queries and aggregate metrics
consume saved snapshots. Explicit operator refresh is separate.

```sh
docker exec yggflare yggflare komodo refresh
docker exec yggflare yggflare komodo status
docker exec yggflare yggflare komodo servers
docker exec yggflare yggflare komodo stacks
docker exec yggflare yggflare komodo services
docker exec yggflare yggflare komodo deployments
docker exec yggflare yggflare kuma refresh
docker exec yggflare yggflare kuma status
docker exec yggflare yggflare kuma monitors
docker exec yggflare yggflare kuma coverage --project PROJECT
```

## Independent connectivity evidence

Enable `YGGFLARE_PROBES_ENABLED=true` only after creating the private
`/config/probes.json` allowlist or a read-only Docker Compose config mounted
at `/yggflare-probes.json` with `YGGFLARE_PROBES_CONFIG_FILE=/yggflare-probes.json`.
Prefer the latter for GitOps: it avoids copying into the private config directory.
An explicitly configured missing, writable or invalid mount fails closed;
no fallback to the legacy file. Recreate the container after replacing the
source file. Example schema (illustrative addresses only):

```json
{
  "version": 1,
  "targets": [
    {
      "name": "internal-web",
      "hostname": "demo.example.invalid",
      "address": "192.168.1.20",
      "port": 443,
      "scheme": "https",
      "checks": ["dns", "tcp", "tls", "http"],
      "expected_statuses": [200, 302]
    }
  ]
}
```

At most 16 explicit targets and four checks per target are supported.
Numeric addresses must belong to the configured LAN/IPv6 CIDRs or loopback.
DNS uses the host resolver; TCP/TLS/HTTP connect directly to the numeric
address and do not follow DNS answers. TLS uses the normal trust store and
hostname validation. HTTP defaults to HEAD /; an explicitly configured `http_method: "GET"` is supported for servers that reject HEAD. Only HEAD and GET are allowed. Both read response headers only, with no credentials, redirects,
body reads or arbitrary path. The five-minute collector has a 120-second
overall deadline and bounded socket timeouts. Failure preserves the last
complete snapshot. An HTTP response (including 302/401) is not proof of
Access enforcement or external reachability.

With the separate `YGGFLARE_PROBES_INVENTORY_TARGETS=true` opt-in, an
explicit target can omit `address` to follow one exact primary hostname
in `/config/static-hosts.json`. Its selected port must be declared there
with `"protocol": "tcp"`. Retired entries, aliases, shared primary or
companion addresses, and out-of-scope targets are rejected. The collector
revalidates the declarations before each refresh. An existing explicit
numeric probe takes precedence when both select the same endpoint.
Observed DNS replies and discovery results never generate targets.

```sh
docker exec yggflare yggflare probes refresh
docker exec yggflare yggflare probes status
docker exec yggflare yggflare probes results
```

The Web UI Probes tab, aggregate metrics and MCP read saved evidence only.

## Cross-source assurance

Use the Services → Cross-source ingress evidence view or:

```sh
docker exec yggflare yggflare services assurance HOSTNAME --json
docker exec yggflare yggflare kuma devices --all --json
docker exec yggflare yggflare probes status --json
```

The views correlate saved evidence by exact hostnames, aliases, project/service
identities and explicit addresses. Shared addresses remain ambiguous.
No DNS lookups, live probes or inferred host-mode addresses are used.

### Komodo tracked stack inputs

`tracked_stack_inputs` reports `same_reported_revision`, `matched`,
`changed` or `unknown`. When both revisions exist locally, Komodo refresh
compares tracked stack declarations, directories, linked repositories and
explicit config files. No fetch or checkout occurs.

Revision mismatch alone is not stack drift. Missing history, ambiguous
declarations and unsupported layouts remain unknown.

### Kuma monitoring and probe coverage

- Match basis identifies exact hostname/address or weaker Docker friendly-name
  candidates. Docker, group and push monitors do not imply network endpoints.
- Device coverage uses saved numeric non-container addresses only.
- `target_port_selected` describes the primary IPv4 scan port set.
  `target_port_observed` requires positive open-port evidence.
- `port_selection_summary` compares distinct numeric IPv4 TCP monitor
  endpoints with that global port set, not actual per-device scan coverage.
- `probe_coverage` separates configured checks, observations and expected
  outcomes. HTTP passes only when an explicit expected status matches.

No automatic scan targets or reconciliation inputs are added.

### Evidence limits

All sources have independent timestamps, permissions and collection
limits. Exact matches do not establish ownership, reachability or
authentication. The observation window is informational.

Invalid, partial or duplicate snapshots remain unavailable; failed
refreshes retain the last successful data. Known credential reflections
are rejected before publication. This does not detect every possible
secret or make observed text trustworthy.
