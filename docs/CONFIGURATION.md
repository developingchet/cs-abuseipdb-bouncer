# Configuration Reference
Complete reference for all configuration options in the CrowdSec AbuseIPDB Bouncer.

## Table of Contents

- [Environment Variables](#environment-variables)
  - [Required](#required-variables)
    - [LAPI Authentication (API Key OR mTLS)](#lapi-authentication-api-key-or-mtls)
  - [Optional — AbuseIPDB](#optional--abuseipdb)
  - [Optional — Storage & Metrics](#optional--storage--metrics)
    - [Usage Metrics Telemetry](#usage-metrics-telemetry)
  - [Optional — Networking & Logging](#optional--networking--logging)
    - [LAPI_TIMEOUT](#lapi_timeout)
    - [HTTPS_PROXY and NO_PROXY](#https_proxy-and-no_proxy)
  - [Optional — Concurrency](#optional--concurrency)
    - [RETRY_CHECK_INTERVAL](#retry_check_interval)
- [Scenario Category Mapping](#scenario-category-mapping)
- [Advanced Configuration](#advanced-configuration)

---

## Environment Variables

All configuration is via environment variables (or an optional YAML file set by `CONFIG_FILE`). Set these in `.env` or pass them directly in the container's `environment` block.

---

### Required Variables

#### CROWDSEC_LAPI_URL

**Type:** String (URL)
**Required:** Yes
**Examples:** `http://crowdsec:8080`, `https://crowdsec.local:8443`

URL of the CrowdSec Local API. Use the Docker service name when CrowdSec is on the same Docker network; use a hostname or IP for a remote LAPI.

TLS is supported natively. For a self-signed certificate or a private CA, set `CROWDSEC_LAPI_TLS_CA_CERT_PATH` to the certificate or CA bundle, which keeps verification on. It works with an API key as well as with mTLS.

#### LAPI Authentication (API Key OR mTLS)

The bouncer supports two mutually exclusive authentication modes for LAPI connectivity:
- API key mode (`CROWDSEC_LAPI_KEY` or `CROWDSEC_LAPI_KEY_FILE`)
- mTLS mode (`CROWDSEC_LAPI_TLS_CERT_PATH` + `CROWDSEC_LAPI_TLS_KEY_PATH`, optional custom CA)

| Variable | Required | Default | Description |
|---|---|---|---|
| `CROWDSEC_LAPI_KEY` | Yes (API key mode) | _(unset)_ | LAPI API key generated with `cscli bouncers add abuseipdb-bouncer`. |
| `CROWDSEC_LAPI_KEY_FILE` | No | _(unset)_ | File-based alternative to `CROWDSEC_LAPI_KEY`; ignored when direct key is set. |
| `CROWDSEC_LAPI_TLS_CERT_PATH` | Yes (mTLS mode) | _(unset)_ | Client certificate path for mTLS auth to LAPI. |
| `CROWDSEC_LAPI_TLS_KEY_PATH` | Yes (mTLS mode) | _(unset)_ | Client private key path for mTLS auth to LAPI. |
| `CROWDSEC_LAPI_TLS_CA_CERT_PATH` | No | _(unset)_ | Path of a custom CA bundle, or of a self-signed certificate, for validating the LAPI server certificate. Works in both modes. |
| `TLS_SKIP_VERIFY` | No | `false` | Disables TLS certificate verification. Security-sensitive; for a self-signed certificate, prefer `CROWDSEC_LAPI_TLS_CA_CERT_PATH`. |

Validation rules:
- Configure exactly one LAPI auth mode: API key **or** mTLS.
- In mTLS mode, cert and key must both be set.
- API key and mTLS credentials cannot be used simultaneously.

**Generate API key (API key mode):**
```bash
docker exec crowdsec cscli bouncers add abuseipdb-bouncer
```

The key is shown once and grants read access to decisions; treat it as a sensitive credential. API keys and Bearer tokens are redacted from logs by `RedactWriter`.

#### ABUSEIPDB_API_KEY

**Type:** String
**Required:** Yes
**Format:** 80-character hex v2 API key

The AbuseIPDB v2 API key for the `/report` and `/check` endpoints.

**Obtain:** https://www.abuseipdb.com/account/api

The value is automatically redacted from log output by the built-in `RedactWriter`.

**Docker secrets / file alternative:** Set `ABUSEIPDB_API_KEY_FILE` to the path of a
file containing the key (e.g. a Docker Swarm secret mounted at
`/run/secrets/abuseipdb_api_key`). The direct env var takes precedence if both are set.

**Subscription tiers:**

| Tier | Reports/day | Checks/day |
|------|-------------|------------|
| Free | 1000 | 1000 |
| Webmaster | 3000 | 3000 |
| Premium | 50000 | 50000 |

---

### Optional — AbuseIPDB

#### ABUSEIPDB_DAILY_LIMIT

**Type:** Integer
**Default:** `1000`
**Range:** 1–50000

Maximum reports to send per UTC calendar day. The counter resets at 00:00:00 UTC automatically.

Once the limit is reached, all subsequent decisions are dropped with a `quota` skip reason. No reports are sent until the counter resets. Set this to match your AbuseIPDB subscription tier.

#### ABUSEIPDB_PRECHECK

**Type:** Boolean
**Default:** `false`
**Options:** `true`/`false`, `1`/`0`, `t`/`f` (also `TRUE`/`True`, `FALSE`/`False`, `T`, `F`); `yes`/`no` are rejected

When `true`, each IP is queried via `/check` before calling `/report`. If AbuseIPDB marks the IP as `isWhitelisted: true`, the report is skipped. The worker returns the daily quota unit it charged when it admitted the decision, so a whitelisted IP costs no report quota; the IP keeps its cooldown, so it is not checked again until that expires. The skip is counted under `cs_abuseipdb_decisions_skipped_total{filter="abuseipdb_whitelisted"}`, not as a sent report.

**Trade-offs:**
- Saves AbuseIPDB report quota on whitelisted IPs (CDNs, search engines, trusted infrastructure)
- Each precheck consumes one call from the separate `/check` daily quota (1,000/day on the free tier, 3,000 Webmaster, 5,000 Supporter, 10,000 Basic, 50,000 Premium). If `/check` fails or is rate-limited, a warning is logged and the report proceeds without the precheck.
- Adds approximately 100–300 ms latency per decision (one additional round trip)

Recommended for tiers where check quota comfortably exceeds your report volume.

#### ABUSEIPDB_MIN_DURATION

**Type:** Duration string (`"5m"`, `"1h"`) or plain integer (seconds, e.g. `300`)
**Default:** `0` (disabled)

Plain integer seconds are accepted only in the environment variable. In a `CONFIG_FILE`, set `abuseipdb_min_duration` as a duration string (`5m`); a bare number there is read as nanoseconds.

Skip decisions shorter than this duration. The decision's `duration` field is parsed and compared before enqueueing.

CrowdSec's LAPI sends the time a decision has left, not its original length, so a 4-hour ban already reads `3h59m50s` when the next poll picks it up. To keep bans of exactly the configured length, a decision passes when it is short of the minimum by at most `POLL_INTERVAL` + `LAPI_TIMEOUT` (20 seconds with the defaults, 40 seconds with the bundled `docker-compose.yml`), and never by more than half of the minimum. Choose a value between the ban lengths you want to skip and those you want to report: `10m`, not `5m`, skips 5-minute bans.

A decision that arrives later than that, for example after the bouncer or the LAPI was down for a while, is still judged by the time it has left. A ban that was long enough when it was issued can then be skipped.

| Value | Effect |
|-------|--------|
| `0` | Disabled — report all decisions regardless of duration |
| `600` or `10m` | Skip bans shorter than 10 minutes, such as 5-minute test bans |
| `3600` or `1h` | Report only bans of 1 hour or longer |
| `86400` or `24h` | Report only bans of 24 hours or longer |

Invalid or negative values are rejected at startup with a configuration error.

#### REPORT_DECISION_TYPES

**Type:** String (comma-separated decision types)
**Default:** _(unset, reports every type)_

The decision types to report. CrowdSec issues `ban` decisions by default;
custom profiles and `cscli decisions add -t` can also issue `captcha`,
`throttle` or any other type. Captcha and throttle are softer remediations,
often chosen when a scenario is less certain, so reporting them publishes an
abuse report for an address you did not decide to block and spends daily
quota on it.

| Value | Effect |
|-------|--------|
| _(unset)_, empty or `*` | Report every decision type |
| `ban` | Report bans only |
| `ban,captcha` | Report bans and captchas |

Entries are trimmed and compared case-insensitively. Empty entries
(`ban,,captcha`, a trailing comma), entries containing spaces (`ban captcha`)
and `*` combined with other types are rejected at startup with a
configuration error. Decisions of other types are dropped before the cooldown
and quota checks and counted in the
`cs_abuseipdb_decisions_skipped_total{filter="decision_type"}` Prometheus
metric. The startup log line shows the active value as
`report_decision_types`.

```env
REPORT_DECISION_TYPES=ban
```

In a `CONFIG_FILE`, set `report_decision_types` to the same comma-separated
string (`report_decision_types: ban,captcha`), not a YAML list.

#### IP_WHITELIST

**Type:** String (comma-separated IPs / CIDRs)
**Default:** _(unset — no whitelist)_

IPs and ranges that should never be reported to AbuseIPDB, even when CrowdSec
issues a ban decision for them. Useful for your own infrastructure, monitoring
probes, or trusted partner ranges.

Accepted formats (mix freely):
- Single IPv4: `203.0.113.42`
- IPv4 CIDR: `203.0.113.0/24`
- Single IPv6: `2001:db8::1`
- IPv6 CIDR: `2001:db8::/32`
- IPv4-mapped IPv6: `::ffff:203.0.113.42` and `::ffff:203.0.113.0/120` are read as `203.0.113.42` and `203.0.113.0/24`; a mapped prefix shorter than `/96` is invalid

Host bits are silently masked (`192.0.2.5/24` → `192.0.2.0/24`).
Whitespace around commas is ignored.

```env
IP_WHITELIST=203.0.113.0/24,198.51.100.42,2001:db8::/32
```

Matching decisions are counted in the
`cs_abuseipdb_decisions_skipped_total{filter="whitelist"}` Prometheus metric.
After a restart the list also applies to reports already waiting in the retry
queue.

Invalid entries cause a startup validation error listing the bad values.

---

### Optional — Storage & Metrics

#### DATA_DIR

**Type:** String (path)
**Default:** `/data`

Directory where `state.db` (the bbolt embedded database) is stored. The directory must be writable by the container user (UID 65532).

**Always mount a named Docker volume here:**

```yaml
volumes:
  - bouncer-state:/data
```

Using ephemeral container storage means the daily quota counter, the per-IP cooldowns and the record of handled decisions reset on every restart. A mid-day restart would start a fresh quota count, which can lead to over-reporting if the previous count was close to the limit, and every decision that is still active would be reported again.

The bouncer also accepts the legacy `STATE_DIR` environment variable if `DATA_DIR` is not set, for backwards-compatibility with v1.x deployments.

#### METRICS_ENABLED

**Type:** Boolean
**Default:** `true`
**Options:** `true`/`false`, `1`/`0`, `t`/`f` (also `TRUE`/`True`, `FALSE`/`False`, `T`, `F`); `yes`/`no` are rejected

Set to `false` to disable the built-in HTTP server entirely. No port is opened and the
`/metrics`, `/healthz`, and `/readyz` endpoints are unavailable. This takes precedence
over `METRICS_ADDR` — even if an address is configured, the server will not start.

The image's Docker `HEALTHCHECK` (`bouncer healthcheck`) queries `/healthz`, so with the
server disabled it always reports unhealthy. Disable the check in that case
(`healthcheck: { disable: true }` in Compose, or `--no-healthcheck` with `docker run`).

#### METRICS_ADDR

**Type:** String (host:port)
**Default:** `127.0.0.1:9090` (the Docker image sets `:9090`)

Address on which the built-in HTTP server listens for Prometheus metrics and Kubernetes health probes. Ignored when `METRICS_ENABLED=false`.

The binary listens on loopback only unless told otherwise. The Docker image sets `METRICS_ADDR=:9090` so that a published port and other containers can reach the server; because environment variables take precedence over `CONFIG_FILE`, change the address in the container through `METRICS_ADDR` rather than `metrics_addr` in YAML. To scrape a native install from another host, set an explicit address such as `0.0.0.0:9090` or a private interface IP.

| Endpoint | Description |
|----------|-------------|
| `GET /metrics` | Prometheus metrics in text exposition format |
| `GET /healthz` | Liveness — 200 while the last successful LAPI pull is within `max(5 × POLL_INTERVAL, 2m)` and fewer than 5 consecutive AbuseIPDB calls have failed (network errors, 5xx, 401); 503 otherwise. The same `max(5 × POLL_INTERVAL, 2m)` applies as a startup grace before the first pull. |
| `GET /readyz` | Readiness — as `/healthz`, and 503 until the first successful LAPI pull |

Both health endpoints answer from in-process state with a JSON body, for example:

```json
{"status":"ok","last_lapi_pull":"2026-09-23T12:00:04Z","last_abuseipdb_ok":"2026-09-23T11:58:31Z","consecutive_abuseipdb_failures":0}
```

They never open `state.db` (the running bouncer holds an exclusive bbolt lock on it) and never call AbuseIPDB, so probing them costs no API quota. AbuseIPDB rate limits (429) and duplicate-report rejections do not count as failures: they prove the API is reachable and the key is accepted.

Set to an empty string (`METRICS_ADDR=`) to disable the HTTP server entirely (no port is opened). The `bouncer healthcheck` subcommand derives its probe URL from this value (`:9090` / `0.0.0.0:9090` → `http://127.0.0.1:9090/healthz`).

With the bundled `docker-compose.yml`, an empty `METRICS_ADDR` in `.env` becomes `:9090` (Compose's `${METRICS_ADDR:-:9090}` substitutes empty values), so set `METRICS_ENABLED=false` there instead.

**Security note:** The endpoints are unauthenticated. The bouncer logs a warning at startup when `METRICS_ADDR` is not a loopback address. In Docker, `:9090` listens on all interfaces inside the container; publish it only to `127.0.0.1` (as the bundled `docker-compose.yml` does) or a private network. For a native install bound to a non-loopback address, restrict the port with a firewall or put an authenticating reverse proxy in front of it.

#### Usage Metrics Telemetry

Periodic usage telemetry is pushed to the CrowdSec LAPI endpoint `POST /v1/usage-metrics`.
The payload reports processed decisions (successful AbuseIPDB submissions) and component metadata.

| Variable | Required | Default | Description |
|---|---|---|---|
| `USAGE_METRICS_ENABLED` | No | `true` | Enables/disables periodic LAPI telemetry push worker. |
| `USAGE_METRICS_INTERVAL` | No | `30m` | Push interval for `/v1/usage-metrics`. Minimum accepted value: `10m`. |

Operational notes:
- Telemetry counters are in-memory and windowed per push interval.
- Failed pushes are retried on the next interval without discarding the failed window count.
- Payload contains component/runtime metadata and aggregate processed counts only (no request bodies, API keys, or sensitive user data).

#### CONFIG_FILE

**Type:** String (path)
**Default:** _(none)_

Optional path to a YAML configuration file. Values in the file are overridden by environment variables, including empty ones. Useful for managing configuration in version control without duplicating all env vars.

The bundled `docker-compose.yml` passes every setting as an environment variable, often empty, so a file value only takes effect for keys removed from its `environment` list.

**Example `config.yaml`:**
```yaml
abuseipdb_daily_limit: 3000
cooldown_duration: 15m
worker_count: 8
log_level: info
```

---

### Optional — Networking & Logging

#### COOLDOWN_DURATION

**Type:** Duration string
**Default:** `15m`
**Minimum:** `1m`
**Examples:** `15m`, `30m`, `1h`

Per-IP suppression window. After a report is sent for an IP, subsequent decisions for that IP are silently dropped until this window expires.

The default matches AbuseIPDB's server-side deduplication window (15 minutes). AbuseIPDB rejects a second report of the same IP within that window with HTTP 429 ("You can only report the same IP address … once in 15 minutes"); the bouncer recognises this as a duplicate and drops it without retrying (`cs_abuseipdb_decisions_skipped_total{filter="duplicate"}`). Values below 15m therefore only produce extra rejected calls. Cooldown state is stored atomically in bbolt (`Admit` checks the cooldown and the quota in a single serialised transaction) — concurrent workers cannot double-report the same IP.

Expired entries are pruned from `state.db` by the background janitor (see `JANITOR_INTERVAL`).

#### POLL_INTERVAL

**Type:** Duration string
**Default:** `10s` (matches the CrowdSec specification's recommended pull period)
**Minimum:** `2s`

How often the bouncer polls the LAPI stream endpoint for new decisions. Values below 2 s are rejected at startup. Use `2s` when you want near-real-time reporting; the default of 10 s cuts default LAPI traffic by 80%. The bundled `docker-compose.yml` sets `30s`.

#### LOG_LEVEL

**Type:** String
**Default:** `info`
**Options:** `trace`, `debug`, `info`, `warn`, `error`

Controls log verbosity.

| Level | Logged events |
|-------|--------------|
| `error` | Fatal errors only |
| `warn` | Errors + warnings (rate limits, retries) |
| `info` | Warnings + startup banner, successful reports |
| `debug` | Info + every decision received and filtered |
| `trace` | Debug + internal state (not recommended in production) |

#### LOG_FORMAT

**Type:** String
**Default:** `json`
**Options:** `json`, `text`

Output format for log messages.

`json` produces structured key-value output compatible with Loki, Splunk, Elasticsearch, and similar tools:
```json
{"level":"info","ip":"203.0.113.42","sink":"abuseipdb","time":1739836530,"message":"reported"}
```

`text` produces human-readable output suitable for direct inspection:
```text
12:15PM INF reported ip=203.0.113.42 sink=abuseipdb
```

In both formats, AbuseIPDB API keys, Bearer tokens and `X-Api-Key` header values are automatically redacted from all log lines by the built-in `RedactWriter`.

Log lines from the CrowdSec client library (LAPI connection and poll errors) are forwarded into the same stream with `"component":"lapi-client"`. They are capped at `info` regardless of `LOG_LEVEL`, because the library's debug/trace output dumps full HTTP requests including the LAPI key.

#### TLS_SKIP_VERIFY

**Type:** Boolean
**Default:** `false`

When `true`, the bouncer skips TLS certificate verification when connecting to the LAPI. For a self-signed certificate, set `CROWDSEC_LAPI_TLS_CA_CERT_PATH` instead. Use this setting only when that is not possible, for example when the certificate does not name the host in `CROWDSEC_LAPI_URL`.

Do not enable this in production unless your LAPI is on a trusted private network. Enabling it removes protection against man-in-the-middle attacks on the LAPI connection.

#### LAPI_TIMEOUT

**Type:** Duration string
**Default:** `10s`
**Minimum:** `200ms`

HTTP client timeout for all LAPI requests (both the decision stream poll and the usage-metrics push). Values below 200 ms are rejected at startup.

The default of 10 s is appropriate for all deployments. Increase this value only if your LAPI is on a high-latency remote connection.

#### HTTPS_PROXY and NO_PROXY

**Type:** String (URL) and string (comma-separated hosts, domains and CIDRs)
**Default:** _(unset, direct connection)_

On a host that reaches the internet only through a proxy, set `HTTPS_PROXY` (for example `http://proxy.example.com:3128`) to send the AbuseIPDB requests through it. AbuseIPDB is always contacted over HTTPS, so `HTTP_PROXY` does not affect the reports. `HTTPS_PROXY` does not affect the LAPI connection. Go also applies `HTTP_PROXY` to a plain `http://` LAPI; if that variable is set, list the LAPI host in `NO_PROXY`.

These are the standard proxy variables, read from the environment only, not from `CONFIG_FILE`. The bundled `docker-compose.yml` has them as commented lines; uncomment them to pass the values on.

---

### Optional — Concurrency

These settings control the worker pool introduced in v2.0. All have sensible defaults and require no changes for existing deployments.

#### WORKER_COUNT

**Type:** Integer
**Default:** `4`
**Range:** 1–64

Number of goroutines that concurrently send reports to AbuseIPDB. Each worker handles one report independently (up to about 60 s: three 15 s attempts with 5 s and 10 s backoffs between them; about 70 s with the 10 s `/check` call of `ABUSEIPDB_PRECHECK`), so multiple ban decisions are dispatched in parallel rather than sequentially.

Increasing this value helps during high-frequency ban waves (e.g. a DDoS generating hundreds of decisions per minute). For most deployments, the default of 4 is sufficient — AbuseIPDB API latency, not throughput, is the limiting factor.

#### WORKER_BUFFER

**Type:** Integer
**Default:** `256`
**Range:** 1–10000

Size of the in-memory job queue between the event loop and the worker pool. If new decisions arrive faster than workers can dispatch them, the queue absorbs the burst. All decisions one poll brings for the same IP share one slot. When the queue is full, excess decisions are dropped immediately and counted in the `cs_abuseipdb_decisions_skipped_total{filter="buffer_full"}` metric. A due retry that finds the queue full stays in the retry queue and is submitted at a later check (see `RETRY_CHECK_INTERVAL`).

Increase this value if you observe frequent `buffer_full` drops during burst traffic and cannot increase `WORKER_COUNT` further (e.g. due to AbuseIPDB rate limits).

#### JANITOR_INTERVAL

**Type:** Duration string
**Default:** `5m`
**Minimum:** `30s`

How often the background janitor goroutine runs. On each tick the janitor:

1. Calls `CooldownPrune()` to delete expired cooldown entries from `state.db`, bounding database growth
2. Calls `DecisionPrune()` to forget handled decisions that have ended
3. Calls `RetryPrune()` to delete retry-queue entries that became due more than 24 hours ago
4. Updates the `cs_abuseipdb_bbolt_db_size_bytes`, `cs_abuseipdb_retry_queue_size` and `cs_abuseipdb_quota_remaining` gauges

Values below 30 s are rejected at startup. The default of 5 minutes is appropriate for all deployments.

#### RETRY_CHECK_INTERVAL

**Type:** Duration string
**Default:** `30s`
**Minimum:** `10s`

How often the background retry worker checks the persistent retry queue (in `state.db`) for decisions that are due. A decision is queued when:

| Outcome | Retry delay |
|---------|-------------|
| HTTP 429 rate limit | `Retry-After` header (seconds); otherwise until `X-RateLimit-Reset`; otherwise an "in N seconds" hint in the response body; otherwise 60 s (at least 1 s, capped at 24 h) |
| Network error, timeout, 5xx or any other unexpected status after the client's 3 in-line attempts; 401 | 1 m, doubling per attempt, capped at 30 m |
| Interrupted by shutdown | 10 s after the next start |

Each decision is attempted at most 6 times in total, then dropped (`cs_abuseipdb_decisions_skipped_total{filter="retry_exhausted"}`). Duplicate-report 429s and 422 validation errors are never retried. Each check submits at most 50 due entries. An entry stays in the queue until its report is done, so a full worker queue or a crash does not lose it. Entries that became due more than 24 hours ago are deleted, at startup before the first check and then by the janitor.

- **Filters:** `IP_WHITELIST`, `REPORT_DECISION_TYPES` and the private-range check apply again before a queued decision is sent. One that no longer passes is removed from the queue and counted under the filter's name. Entries queued by v2.6.0 or earlier have no decision type and are not checked against `REPORT_DECISION_TYPES`.
- **Daily quota:** a retry on the same UTC day uses the quota unit charged on the first attempt. A retry on a later day is charged to that day. When `ABUSEIPDB_DAILY_LIMIT` is already used up, the entry waits for the next UTC midnight, which does not count as an attempt.
- **Report time:** a queued report is sent with the time the decision was first received, so AbuseIPDB does not date it with the time of the retry.
- **Newer decisions:** a queued entry is removed when a newer decision for the same IP is reported first.
- **Cooldown:** a retry that AbuseIPDB accepts, or refuses as a duplicate, starts the `COOLDOWN_DURATION` of its IP again.
- **State volume:** each attempt is recorded in `state.db` before the report is sent. While the file cannot be written, for example because the volume is full, nothing is sent: queued reports stay in the queue (`could not record a retry attempt` in the log), and new decisions are dropped (`admission error`).

Values below 10 s are rejected at startup. The default of 30 s is appropriate for all deployments.

---

## Scenario Category Mapping

CrowdSec scenario names are mapped to AbuseIPDB category IDs by an ordered list of keyword rules. Before matching, the scenario name is lowercased and the author prefix (everything up to and including the last `/`) is stripped.

**Matching logic:**
1. Lowercase the full scenario name
2. Strip the author prefix: `crowdsecurity/ssh-bf` → `ssh-bf`
3. Test each rule in priority order. A pattern matches anywhere in the name; a whole word matches only when it stands alone between characters other than letters and digits
4. The first match wins
5. If no rule matches, category 15 (Hacking) is used as the fallback

For a manual decision from `cscli decisions add`, the scenario is the reason given with `-R`/`--reason`, so the same patterns apply to it: a reason such as `ssh brute force` maps to SSH and Brute-Force. Without a reason, cscli records `manual '<type>' from '<machine login>'`; the bouncer replaces that with `manual decision`, which matches no pattern and is reported with category 15. See [Data Sent to AbuseIPDB](../README.md#data-sent-to-abuseipdb).

### Complete Mapping Table

| Priority | Pattern(s) | Whole word(s) | Categories | Names |
|----------|-----------|---------------|------------|-------|
| 1 | `ssh` | | 22, 18 | SSH, Brute-Force |
| 2 | `ftp` | | 5, 18 | FTP Brute-Force, Brute-Force |
| 3 | `sql-inj`, `sql_inj`, `sqlinj` | `sqli` | 16, 21 | SQL Injection, Web App Attack |
| 4 | `xss` | | 21 | Web App Attack |
| 5 | `wordpress`, `wp-login`, `wp_login`, `drupal`, `joomla`, `magento`, `prestashop` | | 18, 21 | Brute-Force, Web App Attack |
| 6 | `icmp` | `ping` | 6 | Ping of Death |
| 7 | `http-dos`, `http-flood`, `ddos`, `flood`, `-dos` | | 4 | DDoS Attack |
| 8 | `open-proxy`, `open_proxy`, `proxy` | `tor` | 9 | Open Proxy |
| 9 | `crawl`, `bad-user-agent`, `bad_user_agent`, `robot`, `scraper`, `scraping`, `spider`, `w00tw00t` | | 19 | Bad Web Bot |
| 10 | `nmap`, `masscan`, `zmap`, `iptables` | | 14 | Port Scan |
| 11 | `appsec`, `vpatch` | | 21 | Web App Attack |
| 12 | `bruteforce`, `brute-force`, `brute_force`, `brute force`, `vpn-bf`, `vpn_bf` | | 18 | Brute-Force |
| 13 | `backdoor`, `exploit`, `traversal`, `path-trav`, `log4`, `spring4`, `sensitive` | `rce`, `lfi`, `rfi` | 21, 20 | Web App Attack, Exploited Host |
| 14 | `cve` | | 21, 20 | Web App Attack, Exploited Host |
| 15 | `probing`, `scan`, `enum` | | 14, 21 | Port Scan, Web App Attack |
| 16 | `mirai`, `telnet` | `iot` | 23, 20 | IoT Targeted, Exploited Host |
| 17 | `smtp`, `email-spam`, `email_spam`, `imap`, `pop3` | | 11, 18 | Email Spam, Brute-Force |
| 18 | `http-spam`, `web-spam`, `comment-spam`, `blog-spam`, `comment_spam` | | 10, 12 | Web Spam, Blog Spam |
| 19 | `phish` | | 7 | Phishing |
| 20 | `spoof` | | 17 | Spoofing |
| 21 | | `vpn` | 13 | VPN IP |
| 22 | `dns` | | 1 | DNS Compromise |
| 23 | `voip` | | 8 | Fraud VoIP |
| 24 | `fraud` | `card`, `cards`, `carding`, `creditcard` | 3 | Fraud Orders |
| 25 | `authelia` | | 18 | Brute-Force |
| 26 | | `port`, `ports` | 14 | Port Scan |
| 27 | `http`, `web`, `nginx`, `apache`, `iis` | | 21 | Web App Attack |
| 28 | `brute`, `-bf`, `_bf`, `vnc` | `rdp`, `xrdp`, `sip`, `pjsip`, `sipvicious` | 18 | Brute-Force |
| 29 | (fallback) | | 15 | Hacking |

**Ordering rationale for non-obvious priorities:**
- `ping`/`icmp` (6) precedes `flood`/`ddos` (7) so that `ping-flood` matches Ping of Death rather than DDoS Attack.
- Specific scanner tools `nmap`/`masscan`/`zmap`/`iptables` (10) precede generic `scan` (15) so that `iptables-scan-multi_ports` maps only to Port Scan.
- Named brute force (12) precedes the exploit, VPN and web rules so that `fortinet-vpn-bruteforce`, `openvpn-bf` and `web-bruteforce` match Brute-Force. An address that attacks a VPN server is not a VPN exit.
- `traversal`/`rce`/`exploit` (13) precede `probing`/`scan` (15) so that `path-traversal-probing` matches Exploited Host rather than Port Scan.
- `http-spam`/`web-spam` (18) precede `http`/`web` (27) so that `http-spam` matches Web Spam rather than Web App Attack.
- `http`/`nginx`/`apache` (27) precede `brute`/`-bf` (28) so that `nginx-bf` matches Web App Attack rather than Brute-Force.

Note: Patterns use substring search (`strings.Contains`), so a scenario containing `ssh` anywhere matches priority 1 before priority 28 (`brute`, `-bf`). Keywords that also occur inside unrelated words are matched as whole words: `rce` matches `netgear_rce` but not `resource`, `tor` matches `tor-exit-node` but not `qbittorrent`, and `port` matches `port_forwarding` but not `teleport`.

### AbuseIPDB Category Reference

| ID | Name | Description |
|----|------|-------------|
| 1 | DNS Compromise | Altering DNS records resulting in improper redirection |
| 2 | DNS Poisoning | Forcing DNS to return incorrect IP addresses |
| 3 | Fraud Orders | Fraudulent orders |
| 4 | DDoS Attack | Participating in distributed denial-of-service |
| 5 | FTP Brute-Force | FTP login attempts |
| 6 | Ping of Death | Oversized ICMP packets |
| 7 | Phishing | Phishing websites and/or email |
| 8 | Fraud VoIP | VoIP fraud |
| 9 | Open Proxy | Open proxy, open relay, or Tor exit node |
| 10 | Web Spam | Comment/forum spam, HTTP referer spam |
| 11 | Email Spam | Spam email content, infected attachments |
| 12 | Blog Spam | CMS blog spam |
| 13 | VPN IP | IP from VPN provider |
| 14 | Port Scan | Scanning for open ports and vulnerable services |
| 15 | Hacking | Generic hacking attempts |
| 16 | SQL Injection | Attempts at SQL injection |
| 17 | Spoofing | Email sender spoofing |
| 18 | Brute-Force | Credential brute-force attacks |
| 19 | Bad Web Bot | Malicious web bots, scrapers |
| 20 | Exploited Host | Host is likely infected or compromised |
| 21 | Web App Attack | Attempt to exploit a vulnerability in a web application |
| 22 | SSH | Secure Shell (SSH) abuse |
| 23 | IoT Targeted | Targeting Internet of Things devices |

Source: https://www.abuseipdb.com/categories

Category 2 (DNS Poisoning) is defined but not emitted by any current pattern. The `*dns*` pattern maps to category 1 (DNS Compromise) only.

---

## Advanced Configuration

### Applying the Seccomp Profile

The repository ships `security/seccomp-bouncer.json`, a minimal OCI seccomp allowlist that blocks all syscalls not required by the bouncer binary.

> **Important:** The seccomp profile is read from the **host filesystem** at `docker compose up` / `docker run` time. It is not embedded in the Docker image. If the file does not exist at the path specified, Docker will refuse to start the container with an error like `no such file or directory`.

**If you cloned the repository** the file is already present under `security/` and the default compose file path (`./security/seccomp-bouncer.json`) works without any extra steps.

**If you pulled the image directly** (`docker pull`) without a local clone, download the file first:

```bash
mkdir -p security
curl -fsSL \
  https://raw.githubusercontent.com/developingchet/cs-abuseipdb-bouncer/main/security/seccomp-bouncer.json \
  -o security/seccomp-bouncer.json
```

Then run compose or `docker run` from the same directory.

**If you prefer not to use the seccomp profile**, remove that line from `security_opt` — the container is still hardened by `cap_drop: ALL`, `read_only: true`, `no-new-privileges`, and the distroless nonroot base image:

```yaml
security_opt:
  - no-new-privileges:true
  # seccomp line omitted — acceptable without a local copy of the profile
```

**docker-compose.yml (with profile):**
```yaml
security_opt:
  - no-new-privileges:true
  - "seccomp:./security/seccomp-bouncer.json"
```

**docker run (with profile):**
```bash
docker run \
  --security-opt no-new-privileges \
  --security-opt "seccomp=$(pwd)/security/seccomp-bouncer.json" \
  --env-file .env \
  --volume bouncer-state:/data \
  --read-only \
  --cap-drop ALL \
  developingchet/cs-abuseipdb-bouncer:latest
```

The seccomp profile is enforced on all modern Linux kernels (4.8+). Docker Desktop for macOS and Windows runs containers in a Linux VM and applies the profile there too. On every platform Docker fails to start the container if the file path does not exist — download the file or remove the line.

#### If the container fails to start with "operation not permitted"

If the container crash-loops immediately, the seccomp profile on your host may be
outdated. Error patterns to look for:

    error closing exec fds: readdirent fsmount:fscontext:proc/thread-self/fd/: operation not permitted
    OCI runtime start failed [...] reopen exec fifo [...] operation not permitted

See [Seccomp profile blocks container startup](TROUBLESHOOTING.md#seccomp-profile-blocks-container-startup)
for diagnosis steps and the fix.

### Docker Network Isolation

To restrict the bouncer's network access to only the LAPI and AbuseIPDB:

```yaml
services:
  abuseipdb-bouncer:
    networks:
      - crowdsec-lapi
      - egress

networks:
  crowdsec-lapi:
    external: true
  egress:
    driver: bridge
```

Configure firewall rules on the host to allow outbound HTTPS from the `egress` network only to `api.abuseipdb.com` and your LAPI hostname.

### Log Aggregation

The JSON log format is suitable for parsing with standard tools.

**Loki / promtail:**

```yaml
scrape_configs:
  - job_name: abuseipdb-bouncer
    docker_sd_configs:
      - host: unix:///var/run/docker.sock
    relabel_configs:
      - source_labels: [__meta_docker_container_name]
        regex: abuseipdb-bouncer
        action: keep
    pipeline_stages:
      - json:
          expressions:
            level: level
            msg: message
      - labels:
          level:
```

**Splunk:**

```ini
[monitor:///var/lib/docker/containers/*abuseipdb-bouncer*.log]
disabled = false
index = security
sourcetype = _json
```

### Running Tests

```bash
# All unit tests with race detector (recommended before any pull request)
go test -race ./... -count=1 -timeout=120s

# Coverage report
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

Tests run without Docker or a live LAPI — all external dependencies are mocked with `httptest.NewServer`.
