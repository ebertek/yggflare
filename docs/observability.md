# Web UI, CLI and Prometheus

[Documentation index](README.md) · [Project README](../README.md)

Enable these values in the service's `environment:`:

```yaml
YGGFLARE_WEB_ENABLED: "true"
YGGFLARE_METRICS_ENABLED: "true"
YGGFLARE_WEB_BIND: "127.0.0.1"
YGGFLARE_WEB_PORT: "8787"
```

The read-only UI is available at `http://127.0.0.1:8787/` on the Docker host.
`YGGFLARE_WEB_BIND` also accepts an explicit local IPv4 or IPv6 address, for example
`10.4.21.1` on a host-side interface. An unassigned address fails at startup;
hostnames are rejected. Keep loopback as the default.

An interface-specific bind reduces accidental exposure on other host addresses,
but does not authenticate peers. Restrict its reachability with firewall rules
or require mutual TLS from the reverse proxy. Confirm proxy and Prometheus
reachability before changing a production listener.

The interface includes:

| Route                                        | View                                                          |
| -------------------------------------------- | ------------------------------------------------------------- |
| `/inventory`                                 | Declared and observed devices, filters and export links       |
| `/discovery`                                 | Source evidence, identity confidence and unresolved conflicts |
| `/ports`                                     | Observed services and DNS-SD announcements                    |
| `/diff`                                      | Declared-versus-observed differences                          |
| `/drift`                                     | Active findings, pending confirmations and timelines          |
| `/reserved` / `/retired`                     | Display-only catalogs                                         |
| `/cloudflare`                                | Managed, orphaned and unmanaged resource status               |
| `/api/inventory.json` / `/api/inventory.csv` | Inventory exports                                             |

`/metrics` exposes aggregate Prometheus gauges, scan timestamps and Cloudflare
snapshot health. It includes no device labels or credentials and triggers no scans. A
basic scrape configuration:

```yaml
- job_name: yggflare
  scrape_interval: 30s
  static_configs:
    - targets: ["YOUR_HOST_IP:8787"]
```

See the [Grafana dashboard](../dashboards/yggflare.json) for an optional import.

## Browser sign-in

For a proxied HTTPS installation, enable native password authentication and
list every exact public or private HTTPS origin that serves Yggflare. Use
lowercase hostnames, omit the default port and trailing slash, and place the
preferred origin first. The proxy must preserve the client-facing `Host`
header. Yggflare uses its configured origin and rejects cross-origin form
submissions.

```yaml
YGGFLARE_METRICS_BIND: "127.0.0.1"
YGGFLARE_METRICS_PORT: "8789"
YGGFLARE_WEB_AUTH_ENABLED: "true"
YGGFLARE_WEB_AUTH_ORIGINS: "https://inventory.example.test"
```

Generate a strong password and retain it in private credential storage. Mount
only the Argon2id PHC hash at `/run/secrets/web_password_hash` as a regular
file with mode 0400 or 0600. The expected parameters are Argon2id version 19,
64 MiB memory, three iterations, one lane, a 16-byte random salt and a
32-byte hash. To create a hash without typing the password into shell history,
use the installed project environment:

```sh
umask 077
python -c 'from getpass import getpass; from web_auth import HASHER; print(HASHER.hash(getpass()))' > web_password_hash
```

Every browser data route and export requires a session. Cookies are secure,
HTTP-only and host-specific. Sessions expire after eight hours and are invalidated
on sign-out, application restart or password rotation followed by restart.
The server stores opaque sessions in memory and needs no session-signing key.
Login is limited globally and by the direct network peer. Clients behind the
same proxy share its peer limit. Missing or invalid authentication settings
prevent the listeners from starting.

With authentication enabled, scrape the separate metrics-only listener.
Select a numeric loopback or monitoring-only bind address and restrict the
port to the Prometheus source. Update the scrape target before removing the
previous metrics endpoint. Keep the Web backend restricted to the TLS proxy,
leave external Access in place when configured, and verify both proxy paths,
Prometheus and MCP during rollout. To recover, restore the previous reviewed
configuration and immutable image together with the previous scraper target.

## Mutual TLS for the Web origin

Set `YGGFLARE_WEB_ORIGIN_MTLS_ENABLED=true` to require a verified client
certificate on the Web listener before it accepts an HTTP request. This
setting also requires native browser authentication.

Mount the server certificate chain, server key and dedicated trust bundle
for the proxy client certificate at these fixed paths with mode 0400 or 0600:

- `/run/secrets/web_origin_tls_cert`
- `/run/secrets/web_origin_tls_key`
- `/run/secrets/web_origin_client_ca`

Configure the proxy to connect over HTTPS, verify the origin's certificate
and host identity, and present its own client certificate and key. Scope
the trust bundle to the intended proxy. Keep Cloudflare Access and normal
browser sign-in on the client-facing route. The metrics listener has its
own credentials and transport. Verify direct connections without a client
certificate fail and the proxy still serves browser sign-in before removing
an existing origin firewall rule. Rotate the origin and proxy credentials
through the reviewed deployment procedure before they expire.

## Authenticated Prometheus scraping

Set `YGGFLARE_METRICS_AUTH_ENABLED=true` to require a bearer credential
over TLS on the dedicated metrics listener. Mount the bearer token, server
certificate chain and private key at the following fixed paths. The files
in the Yggflare container require mode 0400 or 0600.

- `/run/secrets/metrics_bearer_token`
- `/run/secrets/metrics_tls_cert`
- `/run/secrets/metrics_tls_key`

Keep the certificate key and token private. The server certificate must
cover the scrape hostname or numeric address in its subject alternative
names. Use the trusted CA or pinned self-signed certificate on Prometheus.
Mount only the bearer token and trust file into Prometheus.

```yaml
- job_name: yggflare
  authorization:
    credentials_file: /run/secrets/yggflare-metrics-token
  metrics_path: /metrics
  scheme: https
  static_configs:
    - targets: ["192.0.2.10:8789"]
  tls_config:
    ca_file: /run/secrets/yggflare-metrics-ca
```

With this option, requests to the Web listener's metrics route receive 404.
The metrics listener serves only `/metrics` and requires TLS 1.2 or newer.
Confirm a successful scrape with certificate verification and verify that
unauthenticated requests receive 401 before changing network restrictions.

### Operator views

The Web UI includes **Docker services**, **Topology**, **Cloudflare audit** and
**Operations** tabs. These expose the same bounded, sanitized query results as
MCP, including ingress correlation, job history, backup and notification
evidence. Filter the current page or follow its pagination links; observed
service names and other evidence are untrusted text.

Equivalent container CLI commands (append `--json` for structured output):

```sh
docker exec yggflare yggflare services list
docker exec yggflare yggflare services show SERVICE --project PROJECT
docker exec yggflare yggflare services drift
docker exec yggflare yggflare services dependencies SERVICE
docker exec yggflare yggflare services ingress HOSTNAME
docker exec yggflare yggflare network topology
docker exec yggflare yggflare cloudflare status
docker exec yggflare yggflare cloudflare dns HOSTNAME
docker exec yggflare yggflare cloudflare access HOSTNAME
docker exec yggflare yggflare cloudflare tunnel HOSTNAME
docker exec yggflare yggflare system status
docker exec yggflare yggflare system jobs
docker exec yggflare yggflare system history
docker exec yggflare yggflare backup status
docker exec yggflare yggflare network notifications
```

List views return at most 50 records; use `--offset` with the returned
`next_offset`. These commands read evidence only; the existing
`cloudflare audit`, `network run`, and explicit backup verification commands
retain their separate behavior. Protect direct Web UI access with network
firewall restrictions or mutual TLS for the reverse-proxy connection.

## Finding lifecycle and evidence quality

The Findings tab and CLI expose stable finding IDs and bounded history
(1,024 findings, 256 transitions). Truncation is reported; missing
observations do not prove repair. These views never control alerts.

Operations → Source evidence quality distinguishes availability, freshness,
last collection verification and completeness. A fresh snapshot is not
proof that every source or check succeeded.

```sh
docker exec yggflare yggflare network findings --json
docker exec yggflare yggflare network transitions --json
docker exec yggflare yggflare system evidence --json
```

Use source timestamps and the observation window when comparing evidence.
The window is not an atomic multi-source snapshot.

## Coverage and pagination

CLI list views support `--limit 1..50`, `--offset`, `--snapshot-id` and
`--all`. All-pages output is bounded to 10,000 rows/16 MiB and rejects
changed result sets; nested ingress layers are not aggregated.

Prometheus uses fixed, aggregate metrics for:

- Network TCP selection and supplemental discovery execution.
- Collector availability, freshness and scheduler outcomes.
- Komodo tracked inputs, Kuma monitor port selection and probe coverage.

Unavailable outcomes are omitted, not zero-filled. Missing Cloudflare
lifecycle and network evidence does not produce healthy zero counts.
Cloudflare refresh verification requires the completion marker to match
the available snapshot timestamp; future or incomplete snapshots are
unavailable. The Web UI, MCP lifecycle and Prometheus share this check.
Scrapes read saved state and the local probe allowlist; they never start
live collection.
See [integrations](integrations.md) for interpretation.

## Assurance dashboard

Import the [Grafana dashboard](../dashboards/yggflare.json) using the existing
Prometheus datasource and preserve its UID. The UniFi section shows collection
health, resource counts, uplink evidence, observation age and writer outcomes.
Pending verification and unknown completion are separate from failure.
The reconciliation panels show source freshness, eligible backlog,
selected review reasons, oldest eligible and unfulfilled ages, and the
interval since the last attempt and success. Missing observations leave
gaps. Only continuously eligible age counts toward the backlog alert.
The dashboard does not install alert rules.

Neutral colours represent raw counts, age and duration; amber indicates
review candidates; red indicates stale/unavailable evidence or failed
checks. Unknown and inconclusive results are not failures.

## Exports

JSON preserves projected values. Web/CLI text escapes nonprintable
characters and HTML markup. CSV also neutralizes formula-like cells.
Treat all observed names and values as untrusted data.
