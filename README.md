# temsdns User Manual

**Version 2.0.0** \| **Philippe TEMESI** \| [**https://www.tems.be**](https://www.tems.be/)

> Full French user manual covering every parameter and configuration file: [MANUAL.md](MANUAL.md)

## Table of Contents

1.  Introduction

2.  Quick Start

3.  temsdns-query (*temsdns-query*)

4.  temsdns (*temsdns*)

    -   Configuration File (INI Format)
    -   Command-Line Options
    -   Zone Configuration

5.  Source Types

6.  DNS Record Support

7.  Access Control

8.  Logging

9.  Auto-Reload

10. Real-Time DNSBL Forwarding

11. Test Queries

12. Examples

13. Replication of Static Zones

## Introduction

The temsdns is a complete toolkit for running DNS-based Blocklists (DNSBL). It provides:

-   **temsdns** (*temsdns*): A full-featured DNS server that responds to blocklist queries
-   **temsdns-query** (*temsdns-query*): A client tool to test if an IP address is listed

Key features:

-   Multi-zone support (run multiple DNSBL domains on a single server)
-   HTTP/HTTPS and local file blocklist sources
-   Real-time DNSBL forwarding with recursive NS discovery
-   NS, SOA, MX, and TXT record support for your DNSBL domains
-   UDP and TCP DNS transport with EDNS0 and truncation handling
-   Optional forwarding of external domains to upstream resolvers with a local cache
-   Per-client rate limiting with CIDR policies, smoothing and REFUSED
-   Rate limiting and IP-based access control
-   Query logging and DBL saving
-   Auto-reload of blocklists

## Quick Start

### Basic Server with One Zone


temsdns -D dnsbl.example.com -r 127.0.0.2 -s 192.168.1.100 -f /path/to/blocklist.txt

### Query an IP Address


temsdns-query -d dnsbl.example.com 192.168.1.100

### Using a Configuration File


temsdns \--config /etc/temsdns/temsdns.conf

## temsdns-query (*temsdns-query*)

The query tool checks whether an IP address is listed in a DNSBL.

### Usage


temsdns-query \[OPTIONS\] -d DOMAIN IP_ADDRESS

### Options

  -------------------------- -----------------------------------------------
  *-d, \--domain DOMAIN*     DNSBL domain to query (e.g., *dnsbl.tems.be*)
  *-s, \--server SERVER*     DNS server to use (default: *127.0.0.1:53*)
  *-t, \--timeout SECONDS*   DNS query timeout (default: 5 seconds)
  *-v, \--verbose*           Enable verbose output
  *-q, \--quiet*             Quiet mode - output only the result
  *-h, \--help*              Show help information
  -------------------------- -----------------------------------------------

### Output Formats

**Normal mode** (default):

-   *✅ IP x.x.x.x is CLEAN* - IP not listed
-   *✅ IP x.x.x.x is BLOCKED* - IP is listed, with response IP and reason

**Quiet mode** (*-q*):

-   *CLEAN* - IP not listed
-   *BLOCKED:x.x.x.x* - IP is blocked (x.x.x.x is the response IP)
-   *ERROR:message* - An error occurred

### Examples


\# Query using system DNS

temsdns-query -d dnsbl.tems.be 192.168.1.100

\# Query using Google DNS

temsdns-query -d dnsbl.tems.be -s 8.8.8.8 192.168.1.100

\# Query with custom port and verbose output

temsdns-query -d dnsbl.tems.be -s 127.0.0.1:5453 -v 192.168.1.100

\# Quiet mode for scripting

temsdns-query -d dnsbl.tems.be -q 192.168.1.100

### Response Code Interpretation

When verbose mode is enabled, the tool interprets common DNSBL response codes:

  ----------- ----------------------
  127.0.0.2   General spam source
  127.0.0.3   High confidence spam
  127.0.0.4   Open proxy
  127.0.0.5   Open relay
  127.0.0.6   Hacked/Compromised
  127.0.0.7   Dynamic IP
  127.0.0.8   Dialup IP
  127.0.0.9   Blacklisted
  ----------- ----------------------

## temsdns (*temsdns*)

The server listens for DNS queries and responds based on configured blocklists.

### Configuration Methods

The server can be configured in two ways:

1.  **Configuration file (INI format)** - Recommended for complex setups
2.  **Command-line arguments** - Simple setups or legacy compatibility

### Configuration File (INI Format)

The configuration file uses INI format with a *\[global\]* section, zero or more *\[domain \"\...\"\]* DNSBL sections, and optionally *\[zone \"\...\"\]* static authoritative zone sections. A configuration with only *\[global\]* (no local zones) runs as a recursive/caching resolver.

#### Global Section


\[global\]

interface = 0.0.0.0:53

max-requests = 60

no-request-limit = 192.168.1.0/24,10.0.0.5

no-request-limit-file = /etc/temsdns/exempt.txt

deny-file = /etc/temsdns/deny.txt

whitelist = /etc/temsdns/whitelist.txt,https://example.org/whitelist.txt

stats-interval = 60

query-log = /var/log/temsdns/queries.log

dbl-save = /var/lib/temsdns/blocked_ips.txt

reload = 30

daemon = true

verbose = false

log = /var/log/temsdns/server.log

# Rotate/compress logs when thresholds are reached
log-rotate-lines = 100000
log-rotate-days = 7
log-rotate-keep = 12
# Optional archive directory (default: same directory as each log)
log-rotate-archive-dir = /var/log/temsdns/archives

# Blocked domains (global by default, or scoped to specific clients)
blocked-domains-file = /etc/temsdns/blocked-domains.txt
blocked-domains-clients = 192.168.1.0/24, 203.0.113.10
blocked-domains-clients-file = /etc/temsdns/blocked-clients.txt
blocked-domains-exceptions = 127.0.0.1, 10.0.0.0/8
blocked-domains-exceptions-file = /etc/temsdns/blocked-exceptions.txt

#### Global Options

  ------------------------- -----------------------------------------------------
  *interface*               Network interface to bind (IP:port)
  *max-requests*            Max requests per minute per IP (0 = unlimited)
  *no-request-limit*        Comma-separated IPs/CIDRs exempt from rate limiting
  *no-request-limit-file*   File with exempt IPs/CIDRs (one per line)
  *deny-file*               File with IPs/CIDRs denied access (one per line)
  *blocked-domains-file*    Domain blocklist file (one domain per line)
  *blocked-domains-clients* Clients targeted by the domain blocklist (IP/CIDR)
  *blocked-domains-clients-file* File with clients targeted by the domain blocklist
  *blocked-domains-exceptions*   Clients exempt from the domain blocklist
  *blocked-domains-exceptions-file* File with clients exempt from the domain blocklist
  *whitelist*                Global IP/CIDR sources (files or HTTP(S), comma-separated)
  *allow-any*                Allow external ANY queries (default false = refused)
  *stats-interval*          Interval for rate limiting stats logging (seconds)
  *query-log*               File path for DNS query logs
  *dbl-save*                File path to save IPs found in remote DNSBLs
  *reload*                  Auto-reload interval (minutes, 0 = disabled)
  *daemon*                  Run as daemon (true/false)
  *verbose*                 Enable verbose logging (true/false)
  *log*                     Server log file path
  *log-rotate-lines*        Rotate when the current file reaches N lines (0 = disabled)
  *log-rotate-days*         Rotate when the current file reaches N days (0 = disabled)
  *log-rotate-keep*         Number of `.bz2` archives to keep per log (0 = unlimited)
  *log-rotate-archive-dir*  Directory for `.bz2` archives (default: same directory as each log)
  ------------------------- -----------------------------------------------------

#### Zone Section

Each zone is defined with *\[domain \"your.domain.com\"\]*:


\[domain \"dnsbl.example.com\"\]

response = 127.0.0.2

self = 192.168.1.100

txt = \"Spam source - see https://example.com/remove\"

mx = mail.example.com,10

source = /var/lib/temsdns/blocklist.txt

source = https://example.com/blocklist.txt

source = dnsbl://other-dnsbl.example.com

source-file = /etc/temsdns/sources.txt

#### Zone Options

  --------------- ------------------------------------------------------------------
  *response*      IP address returned for blocked queries
  *self*          IP address returned for queries to the domain itself
  *txt*           TXT record (supports *@*, *\@dotted*, *\@replaced* placeholders)
  *mx*            MX record (format: *server,priority*)
  *source*        Blocklist source (file, http://, https://, or dnsbl://domain)
  *source-file*   File containing one source per line
  --------------- ------------------------------------------------------------------

### Command-Line Options

When not using a config file, command-line options are available:

#### Server Options

  ------------------------------ ---------------------------------------------
  *-i, \--interface INTERFACE*   Listening interface (default: *0.0.0.0:53*)
  *-v, \--verbose*               Enable verbose mode
  *-d, \--daemon*                Run as daemon
  *\--no-daemon*                 Do not run as daemon (override config)
  *-l, \--log LOG_FILE*          Server log file
  *-R, \--reload MINUTES*        Auto-reload interval (minutes)
  *\--config FILE*               Use configuration file
  ------------------------------ ---------------------------------------------

#### Access Control Options

  ------------------------------------- -------------------------------------
  *\--max-requests COUNT*               Max requests per minute per IP
  *\--no-request-limit IP,RANGE,\...*   IPs/CIDRs exempt from rate limiting
  *\--no-request-limit-file FILE*       File with exempt IPs/CIDRs
  *\--deny-file FILE*                   File with denied IPs/CIDRs
  *\--whitelist SOURCE*                 Global whitelist source (file or HTTP(S), repeatable)
  *\--stats-interval SECONDS*           Stats logging interval
  ------------------------------------- -------------------------------------

#### Logging Options

  --------------------- --------------------------
  *\--query-log FILE*   Log DNS queries to file
  *\--dbl-save FILE*    Save blocked IPs to file
  --------------------- --------------------------

#### Zone Options (per zone, repeatable)

  ------------------------- --------------------------------------
  *-D, \--domain DOMAIN*    DNSBL domain name
  *-r, \--response IP*      Response IP for blocked queries
  *-s, \--self-ip IP*       IP for self-domain queries
  *-f, \--file SOURCE*      Blocklist source (file/URL/dnsbl://)
  *-F, \--file-list FILE*   File containing sources
  *\--txt TEXT*             TXT record for the domain
  *\--mx SERVER,PRIORITY*   MX record for the domain
  ------------------------- --------------------------------------

> **Note**: When using multiple zones with command-line options, the number of *-D*, *-r*, and *-s* options must match. Sources are distributed evenly across zones.

## Source Types

The server supports three types of blocklist sources:

### 1. Local File


source = /path/to/blocklist.txt

File format: one IP address or CIDR range per line. Lines starting with *\#* are ignored.

Example blocklist file:


\# My blocklist

192.168.1.100

10.0.0.0/24

203.0.113.50

### 2. HTTP/HTTPS URL


source = https://example.com/blocklist.txt

The server downloads the file from the URL. The same format as local files is expected.

### 3. DNSBL Forwarder


source = dnsbl://other-dnsbl.example.com

The server forwards queries to another DNSBL in real-time. The queried IP is checked against the remote DNSBL before returning a result.

## DNS Record Support

The server provides full DNS record support for your DNSBL domains.

### A Records (Type 1)

-   **Queries for ***x.x.x.x.zone.domain*****: Returns *response* IP if the IP is blocked
-   **Queries for ***zone.domain*****: Returns *self* IP

### NS Records (Type 2)

Returns NS records for the domain, pointing to the *self* IP address.

### SOA Records (Type 6)

Returns Start of Authority record for the domain.

### MX Records (Type 15)

Returns configured MX record for the domain.

### TXT Records (Type 16)

Returns TXT information. Supports IP substitution placeholders:

  ------------------- -------------------------------------
  *@* or *\@dotted*   Dotted IP format: *192.168.1.100*
  *\@reversed*        Reversed IP format: *100.1.168.192*
  ------------------- -------------------------------------

Example TXT with substitution:


txt = \"IP @ is listed in our blocklist. See https://example.com/remove?ip=@dotted\"

For an IP *192.168.1.100*, this becomes:


\"IP 192.168.1.100 is listed in our blocklist. See https://example.com/remove?ip=192.168.1.100\"

## Access Control

The server implements three layers of access control:

### 1. Deny List

IPs or CIDR ranges in the deny list are completely blocked from querying the server. No response is sent.


deny-file = /etc/temsdns/deny.txt

### 2. Exempt List (No Rate Limit)

IPs or CIDR ranges in the exempt list bypass rate limiting.


no-request-limit = 192.168.1.0/24,10.0.0.5

no-request-limit-file = /etc/temsdns/exempt.txt

### 3. Rate Limiting

Limits the number of queries per minute from a single IP address.


max-requests = 60

When the limit is exceeded, the server returns a REFUSED response for the duration of the current minute.

### Order of Evaluation

1.  **Deny list** - If matched, query is rejected immediately
2.  **Exempt list** - If matched, rate limiting is bypassed
3.  **Rate limit check** - Applied only if not exempt

## Blocked Domains

A text file lists domains to block, one per line:

```text
# comments and blank lines are ignored
domain.tld
www.domain.tld
*.domain.tld
```

- `domain.tld` and `www.domain.tld` match exactly (case-insensitive, trailing dot
  ignored).
- `*.domain.tld` matches any subdomain (`www.domain.tld`, `a.b.domain.tld`) but
  not `domain.tld` itself.
- For a blocked domain:
  - an `A` query (type 1) returns `NOERROR` with `127.0.0.66`;
  - any other query type returns `REFUSED`.
- Blocking is checked after rate limiting and before local zones/forwarding.
  Query log lines use `[source:blocked-domain]`.

Configuration:

```ini
[global]
blocked-domains-file = /etc/temsdns/blocked-domains.txt

# Optional: restrict blocking to specific clients
blocked-domains-clients = 192.168.1.0/24, 203.0.113.10
blocked-domains-clients-file = /etc/temsdns/blocked-clients.txt

# Optional: exempt clients (useful for global blocking)
blocked-domains-exceptions = 127.0.0.1, 10.0.0.0/8
blocked-domains-exceptions-file = /etc/temsdns/blocked-exceptions.txt
```

If no client list is configured, blocking is global for all clients except
listed exceptions. If a client list is configured, only those clients are
blocked. Exceptions always take precedence. Client and exception files contain
one IP/CIDR per line. All three file types are reloaded by `SIGHUP` and `reload`.

## Static Authoritative Zones

Simple authoritative zones can be declared with repeated `[zone "apex"]`
sections. Each section is a complete zone view; sections with the same apex
provide client-specific views.

```ini
[zone "example.com"]
file = /etc/temsdns/zones/example.com.default.zone
ttl = 300
allow-any = false

[zone "example.com"]
view = "internal"
clients = 10.0.0.0/8, 192.168.1.0/24
clients-file = /etc/temsdns/zones/example.com.clients.txt
file = /etc/temsdns/zones/example.com.internal.zone
ttl = 600
allow-any = true
```

Zone file: one record per line, fields separated by spaces or tabs; comments
start with `#` or `;`.

```text
# owner  [ttl]  TYPE  rdata
@        300    A     192.0.2.10
www             A     192.0.2.20
www      600    AAAA  2001:db8::20
@               MX    10 mail.example.com.
@               TXT   "v=spf1 mx -all"
blog            CNAME www
partner         CNAME target.example.org.
_ldap._tcp      SRV   10 5 389 ldap.example.com.
reverse         PTR   www.example.com.
*               A     192.0.2.99
```

- Supported types: `A`, `AAAA`, `MX`, `TXT`, `CNAME`, `PTR`, `SRV`; `SOA`
  and `NS` are synthesized for the apex.
- Simple wildcard owners are supported: `*` (or `*.sub`) in a **static zone**
  only. It answers names under the zone that have no explicit record, with the
  queried name as owner. Explicitly declared names stay authoritative; a more
  specific `*.sub` wins over `*`. Wildcards are only allowed as the complete
  leftmost owner label, and not in targets.
- `SRV` rdata is `priority weight port target`; a target of `.` marks the
  service as unavailable (root target). `PTR` and `SRV` targets follow the same
  relative/absolute naming rules as `CNAME`/`MX`.
- `@` is the apex; relative names are under the apex; a trailing dot marks an
  absolute target.
- Every zone requires exactly one default declaration (no `clients` /
  `clients-file`). Other declarations are client views; the longest matching
  client prefix wins, otherwise the default view is used.
- A client network cannot be declared twice in the same zone.
- A static zone cannot share its apex with a local DNSBL zone.
- `ANY` returns `REFUSED` unless `allow-any = true` on the selected view; when
  allowed it returns all records at the name in that view.
- Missing name → `NXDOMAIN` + `SOA`; existing name without requested type →
  `NODATA` + `SOA`.
- `CNAME` cannot coexist with other records or sit at the apex. Local targets
  are followed in the same client view; external targets are returned as
  `CNAME` only, with no external resolution attempt.
- Static zone answers do not use the forwarding cache and do not require
  `allow-forward`.
- Query log source is `[source:static]` or `[source:static:<view>]`.

## Forwarding and Local Cache

For domains that are not under a locally configured DNSBL zone, the server can
act as a caching forwarder. Forwarding is disabled by default and restricted to
clients listed in `allow-forward` / `allow-forward-file`.

```ini
[global]
allow-forward = 127.0.0.1, 192.168.1.0/24
allow-forward-file = /etc/temsdns/allow-forward.conf
; ANY is refused for external domains unless explicitly enabled
allow-any = false
forwarders = 1.1.1.1:53, 9.9.9.9:53
forward-timeout-ms = 2000
forward-attempts = 2
forward-max-concurrent = 256
cache = true
cache-max-entries = 10000
cache-min-ttl = 0
cache-max-ttl = 86400
cache-negative-ttl = 60

; Resolve recursively from the root servers when no forwarder is configured
recursion = true
recursive-fallback = false
; Internal recursor cache for NS delegations and NS addresses
recursor-cache = true
recursor-cache-ttl = 3600
recursor-cache-max-entries = 10000
; Optional explicit root servers (defaults to built-in IPv4 root hints)
; root-servers = 198.41.0.4, 170.247.170.2, 192.33.4.12
```

Rules:

-   A local DNSBL zone always takes precedence; names below a local zone are
    answered authoritatively and never forwarded.
-   A client not listed in `allow-forward` requesting an external domain gets
    `REFUSED`.
-   `ANY` queries for external domains are disabled by default and get
    `REFUSED`; set `allow-any = true` in `[global]` to allow them. Local
    static zones keep their per-view `allow-any` setting.
-   `deny-file` always takes precedence.
-   `RD=0` queries can be answered from cache, otherwise they get `REFUSED`.
-   Upstream responses are cached with decremented TTLs. Negative responses
    (`NXDOMAIN` / `NODATA`) use RFC 2308 SOA timing.
-   Upstream UDP responses with `TC=1` are retried over TCP.
-   If `forwarders` is empty and `recursion = true` (default), external names
    are resolved recursively starting from the built-in root hints (overridable
    with `root-servers`). If `recursive-fallback = true`, root recursion is also
    attempted when all configured forwarders fail.
-   The recursor caches NS delegations and NS addresses in memory with an
    adjustable TTL cap (`recursor-cache-ttl`, default 3600 s; `0` disables it)
    and a bounded entry count (`recursor-cache-max-entries`). Effective entry
    lifetime is `min(record TTL, recursor-cache-ttl)`.
-   The server listens on both UDP and TCP on the configured `interface`.

## Per-Client Rate Limiting

The optional token-bucket limiter applies per client IP (`/32` for IPv4,
configurable `/64` by default for IPv6). A CIDR rule defines a policy that is
applied **individually to every client IP in the range**, never globally to the
whole range. The most specific matching rule wins.

```ini
[rate-limit]
enabled = true
rate = 10              ; requests per second per client IP
burst = 20             ; immediate burst per client IP
max-delay-ms = 300     ; smooth excess queries up to this delay
cooldown = 10          ; refusal duration after repeated abuse
ipv6-prefix = 64
max-buckets = 100000
rule = 192.168.1.0/24, rate=20, burst=40, max-delay-ms=200
rule = 192.168.1.50, rate=50, burst=100
rule = 10.0.0.0/8, unlimited
```

-   Requests over the burst are delayed asynchronously up to `max-delay-ms`.
-   If the required delay is higher, the client receives `REFUSED` and enters
    cooldown.
-   `no-request-limit` clients are exempt from the limiter.
-   The legacy `max-requests` option remains supported as a per-minute hard
    ceiling when no explicit rate-limiter settings are provided.
-   Rate limiting is applied before cache/forwarding and also covers local
    DNSBL queries.

## Load Testing and Statistics

A simple UDP load generator is available in `scripts/bench/`:

```bash
scripts/bench/run_loadtest.sh 127.0.0.1 53 example.test 10 16
python3 scripts/bench/loadtest.py --domain remote.test --random-subdomains --duration 10 --concurrency 16
```

`run_loadtest.sh` uses `dnsperf` when installed and falls back to the bundled
Python script otherwise. When `stats-interval` is configured, the server logs
periodic counters (`queries`, `local`, `forwarded`, `cache_hits`,
`cache_misses`, `refused`, `rate_limited`, `forward_denied`, `delayed`,
`servfail`, `form_err`, `malformed`, `cache_entries`, `rate_buckets`,
`domain_blocked`).
A final statistics line is also logged on graceful shutdown.

## Logging

### Server Log

Logs server events including startup, errors, and reload operations.


temsdns \--log /var/log/temsdns/server.log \--verbose

### Query Log

Logs all DNS queries received by the server.


temsdns \--query-log /var/log/temsdns/queries.log

Query log format:


\[2026-01-15 10:30:45\] 192.168.1.100 dnsbl.example.com A NXDOMAIN

\[2026-01-15 10:30:46\] 10.0.0.50 dnsbl.example.com A A_RESPONSE 127.0.0.2 \[source:local\]

\[2026-01-15 10:30:47\] 192.168.1.101 dnsbl.example.com TXT TXT_RESPONSE \"IP 192.168.1.100 is blocked\"

Fields:

-   Timestamp
-   Client IP address
-   Query domain
-   Query type (A, TXT, NS, MX, etc.)
-   Status/Response (NXDOMAIN, A_RESPONSE IP, TXT_RESPONSE, etc.)
-   Source (local, test, dnsbl:domain, ACTION:EXEMPT, etc.)

### DBL Save File

Saves IP addresses that were found to be blocked by remote DNSBL forwarders.


temsdns \--dbl-save /var/lib/temsdns/blocked_ips.txt

Each blocked IP appears on a separate line, deduplicated automatically.

## Log Rotation and Cleanup

All configured output files are managed: `log` (server log), `query-log`, and
`dbl-save`. Rotation is enabled as soon as `log-rotate-lines` or
`log-rotate-days` is greater than `0`. If both are configured, the first
threshold reached triggers rotation.

```ini
[global]
log-rotate-lines = 100000
log-rotate-days = 7
log-rotate-keep = 12
# Optional: defaults to each active log's own directory
log-rotate-archive-dir = /var/log/temsdns/archives
```

On rotation:

1. The active file is finalized and renamed to a temporary staging name.
2. A fresh empty file is opened immediately at the original path, so logging
   continues without restarting the server.
3. The previous file is compressed asynchronously in the background using
   bzip2 level 9 (`Compression::best()`).
4. Archive names are `<original-name>.<YYYYMMDD-HHMMSS>-<sequence>.bz2`. By
   default they are written next to each active file (for example
   `queries.log.20261217-160000-000000.bz2`); `log-rotate-archive-dir` can
   redirect all archives to a dedicated directory.
5. Archives are retained per active file according to `log-rotate-keep`; the
   oldest archives are deleted first. `0` or `unlimited` keeps every archive.

Notes:

- Rotation is checked right after writes for the line threshold and every 60
  seconds for the age threshold.
- Empty files are not archived: the age counter simply restarts when content
  is written.
- Rotation messages are written to the server log (`Log rotated: ...`).
- With `log-rotate-keep` > 0, retention applies to files matching
  `<active-file-name>.*.bz2` in the archive directory (the configured archive
  directory, or each active file's directory by default).

## Auto-Reload

The server can automatically reload blocklists at regular intervals.


temsdns -R 30 \... \# Reload every 30 minutes

During reload:

1.  The server re-downloads HTTP/HTTPS sources
2.  Re-reads local file sources
3.  Updates the in-memory blocklist without restarting
4.  Existing queries continue to be served using the old data until reload completes

Sending `SIGHUP` triggers an immediate reload of the DNSBL zones, static zone
files, the global whitelist, `allow-forward-file` and the blocked-domain files.
`SIGTERM` / `SIGINT` stop the server cleanly.
Query logging is written asynchronously by a dedicated writer thread; if the
bounded log queue is full, new log lines are dropped instead of blocking query
processing.

> **Note**: DNSBL forwarder sources are not reloaded via this mechanism as they operate in real-time.

## Real-Time DNSBL Forwarding

When using *dnsbl://* sources, the server performs real-time DNSBL forwarding:

### How It Works

1.  A query for *x.x.x.x.your-zone.com* is received

2.  The server extracts the IP address from the query

3.  For each DNSBL forwarder source (*dnsbl://other-dnsbl.com*):

    -   The server queries *x.x.x.x.other-dnsbl.com* (note: IP octets are reversed for DNSBL format)
    -   If the remote DNSBL returns an A record, the IP is considered blocked
    -   Results are cached for 5 minutes to reduce network traffic

### NS Discovery

The server automatically discovers NS servers for remote DNSBL domains:

1.  Performs recursive NS record lookup
2.  Resolves NS names to IP addresses
3.  Caches NS servers for 1 hour
4.  Uses round-robin selection among discovered servers

### Fallback

If NS discovery fails, fallback DNS servers (8.8.8.8, 1.1.1.1, 9.9.9.9) are used.

### Example


\[domain \"my-dnsbl.com\"\]

response = 127.0.0.2

self = 192.168.1.100

source = dnsbl://spamhaus.example.com

source = dnsbl://other-blocklist.net

Now queries to *my-dnsbl.com* will also check *spamhaus.example.com* and *other-blocklist.net* in real-time.

## Test Queries

The server supports test queries using the IP *127.0.0.2* in reversed format.

### Test Format

Query domain: *2.0.0.127.\** - the *2.0.0.127* part matches the test pattern.

### Example


\# This query will always return a positive (blocked) response

dig 2.0.0.127.dnsbl.example.com

This is useful for:

-   Testing server functionality
-   Verifying DNS configuration
-   Monitoring server health

## Examples

### Example 1: Simple Single-Zone Server


\# Create a blocklist file

echo \"192.168.1.100\" \> /tmp/blocklist.txt

echo \"10.0.0.0/24\" \>\> /tmp/blocklist.txt

\# Start the server

temsdns \\

-D my-dnsbl.com \\

-r 127.0.0.2 \\

-s 192.168.1.100 \\

-f /tmp/blocklist.txt \\

-v

### Example 2: Multi-Zone with Configuration File

**/etc/temsdns/temsdns.conf:**


\[global\]

interface = 0.0.0.0:53

max-requests = 120

no-request-limit = 127.0.0.1

query-log = /var/log/temsdns/queries.log

reload = 60

daemon = true

log = /var/log/temsdns/server.log

\[domain \"spam.example.com\"\]

response = 127.0.0.2

self = 10.0.0.1

txt = \"This IP is a spam source\"

source = https://example.com/spam-list.txt

source = dnsbl://other-spam-list.net

\[domain \"malware.example.com\"\]

response = 127.0.0.3

self = 10.0.0.1

txt = \"Malware detected on IP @\"

source = /var/lib/temsdns/malware.txt

source = https://malware-domains.com/dnsbl.txt

mx = mail.example.com,10

**Start the server:**


temsdns \--config /etc/temsdns/temsdns.conf

### Example 3: DNSBL Forwarding Only


\# Forward all queries to another DNSBL without local blocklist

temsdns \\

-D forwarder.com \\

-r 127.0.0.2 \\

-s 192.168.1.100 \\

-f dnsbl://upstream-dnsbl.org

### Example 4: Testing with Query Tool


\# Setup: Start server in one terminal

temsdns -D test.com -r 127.0.0.2 -s 127.0.0.1 -f /tmp/blocklist.txt

\# In another terminal, test queries

temsdns-query -d test.com 192.168.1.100 -v

temsdns-query -d test.com 192.168.1.200 -v -q

temsdns-query -d test.com 2.0.0.127 -s 127.0.0.1:53

### Example 5: Production Setup with systemd

**/etc/systemd/system/temsdns.service:**


\[Unit\]

Description=temsdns DNS server

After=local-fs.target network-pre.target

Before=network.target network-online.target nss-lookup.target

Wants=network-pre.target nss-lookup.target

\[Service\]

Type=forking

PIDFile=/tmp/temsdns.pid

ExecStart=/usr/local/bin/temsdns \--config /etc/temsdns/temsdns.conf \--daemon

ExecReload=/bin/kill -HUP $MAINPID

Restart=on-failure

RestartSec=5

\[Install\]

WantedBy=multi-user.target

The complete unit is provided in `scripts/systemd/temsdns.service`. Les
chemins des journaux et des données sont définis uniquement dans
`/etc/temsdns/temsdns.conf`.

### Example 6: Windows Service

`temsdns.exe` integrates natively with the Windows Service Control Manager
(Windows 10/11 and Windows Server). Default locations are
`%ProgramData%\temsdns\temsdns.conf` (loaded automatically when present),
`%ProgramData%\temsdns\logs\temsdns.log` and `%ProgramData%\temsdns\data\`.

```powershell
temsdns service install --config C:\ProgramData\temsdns\temsdns.conf
temsdns service start
temsdns service status
temsdns service reload     # SCM custom control 128 (SIGHUP equivalent)
temsdns service uninstall
```

The service runs as `LocalSystem` by default (`--account LocalService`,
`NetworkService` or a custom account with `--password` are also supported),
depends on `Tcpip`, restarts on failure (5 s, 30 s, 60 s) and mirrors logs to
the Windows Application Event Log by default (`event-log = true|false` in
`[global]`, or `--event-log` / `--no-event-log`). PowerShell scripts are
provided in `scripts/windows/` (`install-service.ps1`, `uninstall-service.ps1`,
`temsdns.conf.example`). See `MANUAL.md` section 9.1 for details.

## Troubleshooting

### Server Won\'t Start

**Problem**: *Permission denied* on port 53

**Solution**: Run as root or use *CAP_NET_BIND_SERVICE*:


sudo setcap \'cap_net_bind_service=+ep\' /usr/local/bin/temsdns

### 

### 

### 

### DNSBL Forwarding Not Working

**Problem**: Remote DNSBL queries consistently fail

**Solutions**:

1.  Check network connectivity to remote DNS servers
2.  Verify the remote DNSBL domain is correct
3.  Increase query timeout in configuration
4.  Check DNS resolution of remote NS records

### High Memory Usage

**Solution**: Reduce blocklist size or increase reload interval:


reload = 120 \# Reload less frequently

### Rate Limiting Too Aggressive

**Solutions**:

1.  Increase *max-requests* value
2.  Add trusted IPs to *no-request-limit*
3.  Use *no-request-limit-file* for larger exempt lists

## Replication of Static Zones

temsdns includes a proprietary master → slave replication system for **static
zones only** (DNSBL zones, logs and all other settings remain local to each
server). It runs over **TCP port 53** using the normal DNS listener with a
private QNAME `_temsdns-repl.invalid.`, QTYPE `65280` and EDNS option `65080`
carrying `TMR1` frames. The full wire specification is in
[`SPEC_REPLICATION.md`](SPEC_REPLICATION.md); the French reference is in
[`MANUAL.md`](MANUAL.md) §15.

- The master publishes a complete, canonical static-zone snapshot with a
  SHA-256 digest, a sequential version and a timestamp. It transfers the
  snapshot only when the digest differs, immediately at startup, on changes
  after `propagate-delay-minutes`, and periodically every `verify-minutes`
  minutes (for catch-up/retry).
- The slave always follows the master: removed zones are removed, and an older
  master configuration is applied as the new authoritative state. Snapshots
  are staged, checked (size, SHA-256, canonical format), persisted atomically
  (`static-snapshot.tmr`) and swapped atomically in memory; on any failure the
  previous valid snapshot stays active.
- Authentication/encryption modes: `security = ip` (allowlist only),
  `security = key` (mutual HMAC-SHA256 challenge/response, optional
  AES-256-GCM encryption) or `security = both` (HMAC + allowlist). For
  Internet deployments use `key` or `both` with `encrypt = true` and a random
  shared key of at least 32 bytes.
- Master configuration uses `[replication]` (`role = master`) plus repeatable
  `[replication-slave "name"]` sections (`address`, `port`, `security`,
  `encrypt`, `key-id`, `key`/`key-file`). Slave configuration uses
  `[replication]` (`role = slave`, `security`, `allowed-masters`,
  `storage-dir`, `max-snapshot-bytes`, ...). Local `[zone "..."]` declarations
  are rejected on a replication slave; only the master manages static zones.
- The `temsdns-keygen` helper binary generates shared keys in `0600` files
  (32 random bytes via OpenSSL) and prints SHA-256 fingerprints plus
  ready-to-paste master/slave snippets without printing the key itself:
  `temsdns-keygen generate -o /etc/temsdns/replication-secondary-1.key --peer secondary-1`.
  `temsdns-keygen verify FILE1 FILE2 ...` checks that several key files hold
  the same effective key and reports short keys or permissive modes.
- Example sections are provided in `temsdns.conf.example` (commented out).
  Open TCP/53 on slaves and make sure no middlebox strips private QTYPE/EDNS
  options.

```ini
# Master
[replication]
enabled = true
role = master
verify-minutes = 5
propagate-delay-minutes = 1
master-id = "master.example.net"

[replication-slave "secondary-1"]
address = 203.0.113.20
security = both
encrypt = true
key-id = "2026-01"
key-file = /etc/temsdns/replication-secondary-1.key

# Slave
[replication]
enabled = true
role = slave
slave-id = "secondary-1"
security = both
encrypt = true
key-id = "2026-01"
key-file = /etc/temsdns/replication-master.key
allowed-masters = 203.0.113.10, 2001:db8::10
```

Reloading the master's static zones (`reload` interval or `SIGHUP`) triggers
change detection and propagation. The slave's state and logs report loading,
applied versions and replication errors.

## License

This software is released under the GNU General Public License.

Copyright (c) 2026, Philippe TEMESI - [https://www.tems.be](https://www.tems.be/)
