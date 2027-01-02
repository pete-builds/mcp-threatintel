# Changelog

Notable changes to mcp-threatintel. Versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the version
is 0.x, a minor bump can carry a breaking change, and this file says so first.

## Unreleased

### Fixed

- MalwareBazaar is read from its 48-hour export, not from its latest 100 samples,
  so no sample is missed between polls or in an outage of up to about 47 hours. A
  longer outage makes the feed `partial` for 30 days. An export that is cut short
  or unreadable is a failed sync, and the next whole one makes up for it.

### Changed

- The latest 100 samples are still asked from the API after each export, for what
  the export lacks: tags, file size and `last_seen`. Samples in the cache keep
  these fields. If more than 100 samples come in one hour, the others have no tags.
  If this request fails, that is in the poller's log only.
- A file name that breaks its row costs the fields after the hashes, not the
  sample. A row with an unreadable date or hash makes the feed `partial` until a
  later export has it whole. If it leaves the export unread, that is a gap.
- `last_success` of MalwareBazaar is the date of the newest sample that was read.
- The abuse.ch key is in the export's URL. It stays out of logs, error text,
  cached records and tool answers, as it does for URLhaus.

### Known limits

- An unreadable row in the very first read makes the feed `partial` while the
  export lists it. If it leaves the export unread, no gap is recorded.

## 0.6.0 (2027-01-02)

Upgrade both containers together: `docker compose pull && docker compose up -d`.

### Fixed

- URLhaus is read from its 30-day export, not from its latest 1,000 records, so
  no URL is missed between polls or in an outage of up to about 29 days. An
  export that is cut short, out of date or unreadable is a failed sync: cached
  records stay, and the next whole export makes up for it.
- When URLhaus lists one URL twice, the newer record stays.

### Changed

- Each hourly poll downloads the whole URLhaus export: about 58 MB in December
  2026, or 1.4 GB a day. abuse.ch allows one download every 5 minutes, and the
  poller never goes above that, restarts included.
- A row of the export that cannot be read makes the feed `partial`, until a later
  export settles it: the row is whole, unreadable a second time, or withdrawn. If
  it may have left the export unread, the feed stays `partial` for 30 days. An
  export with more than 2,000 such rows, or more than 1%, is a failed sync.
- `last_attempt` of URLhaus is the start of a download until that download ends.
  `last_success` is the date of the newest URL in the last whole export.
- The URLhaus records that `get_evidence` returns no longer have `host`,
  `blacklists` and `larted`. The export does not contain them.
- The first poll after this upgrade reads URLhaus from the start, so the feed is
  not `current` for a minute or two. An earlier `partial` state is then cleared.

### Security

- The export's URL contains the abuse.ch key. The key stays out of logs, error
  text, cached records and tool answers, and redirects are not followed.

## 0.5.0 (2026-12-24)

Upgrade both containers together: `docker compose pull && docker compose up -d`.
The poller prepares older rows for `get_evidence` on its first run.

### Changed

- **Breaking:** `lookup_ioc` returns the evidence contract (`docs/decisions/0001-evidence-contract.md`).
  It says whether an indicator is listed, stale, not known, or could not be
  checked, with the reasons and the state of every feed.

  | Before | Now |
  |---|---|
  | `indicator` | `query.value`, `query.normalized` |
  | `match_count` | `status`, `observations_total` |
  | `matches`, `otx_pulses` | `observations` |
  | `urls_on_host`, `urls_on_host_truncated` | `related`, `related_truncated` |
  | `tags`, `malware_family`, `threat_type` | the same names under `untrusted_text` |

- **Breaking:** every other tool answers in the same form: `status`, `reasons`,
  `observations`, `coverage` and `limitations`.

  | Tool | Before | Now |
  |---|---|---|
  | `search_threats` | `iocs`, `pulses`, `vulnerabilities` | one `observations` list, told apart by `type` |
  | `get_recent_threats` | `iocs`, `summary` | `observations`, `indicator_counts` |
  | `lookup_cve` | `found` | `status` |
  | `search_pulses` | `pulses` | `observations` |
  | `get_feed_status` | `feeds`, `database_stats` | `coverage`, `cache`, `search_index` |
  | `check_breach`, `check_domain_breaches` | `results`, `found` | `observations`, `observations_total` |
  | `check_email_breaches` | `breaches`, `breach_count` | `observations`, `observations_total` |
  | all breach tools | `available: false`, `error` | `status: provider_unavailable`, `reasons` |

- `search_threats` applies `days` and `source` to pulses and CVEs too, and
  `older_matches` says when the window hides something. Searches return at most
  25 records of each kind.
- `get_recent_threats` includes OTX pulses and new KEV entries.
- `days` must be 1 to 3650 and `hours` 1 to 168. Other values are refused.
- An `ip:port` lookup also finds a listing of the bare IP, and `http://host`
  finds `http://host/`.
- Upstream records are stored as JSON. The poller converts older rows on its
  first run.

### Removed

- **Breaking:** `search_darkweb`. Ahmia blocks automated searches, so the tool
  could only report that it had not searched.

### Fixed

- URLhaus and MalwareBazaar return only their latest records. When more were
  published since the last sync, some were lost without a word. The feed is now
  `partial`, and stays so for 30 days, because later syncs do not bring them back.
- Calls that arrived together could break an API's rate limit.
- `search_pulses` applied `tags` after its limit, so it missed matching pulses.
- An empty or malformed reply from LeakCheck or HIBP is a failed lookup, not a
  clean result.

### Added

- The poller container has a healthcheck: unhealthy when no feed has synced for
  24 hours. Copy the `healthcheck` block from `docker-compose.yml`.
- `get_evidence` returns the full record behind an `evidence_id`.
- A labelled evaluation set in `tests/fixtures/evaluation.json`, run in CI.

## 0.4.2 (2026-12-24)

### Fixed

- Most OTX pulses were never cached. The feed sends ATT&CK IDs as text, and the
  code expected objects, so any pulse with an ATT&CK ID failed. In a sample of
  150 live pulses that was 111. Before 0.4.0 one such pulse stopped the whole
  OTX poll. The first poll after this upgrade reads all of them again.
- ThreatFox SHA-1 hashes are typed `hash_sha1`, like the other hashes.
- An OTX read in which most pulses cannot be read is now an error. The readable
  ones are still cached.

## 0.4.1 (2026-12-24)

### Fixed

- 0.4.0 could fail to start on a large cache. The server converted every cached
  row before it opened its port, which took minutes on a million rows, so the
  health check failed. The poller now does this on its first run, and the server
  starts at once. Until that run ends, a few older rows can still be missed on
  letter case.
- The Compose file names the released image. The release step that did this was
  blocked by branch protection, so the file still named 0.3.0. The release now
  stops before publishing if any version disagrees.

Upgrade both containers together: `docker compose pull && docker compose up -d`.

## 0.4.0 (2026-12-24)

### Breaking

- **The server now refuses to start over HTTP without a bearer token.** Up to
  0.3.0 a server with no token ran anyway and answered every request on its
  port, authenticated or not. From 0.4.0, with no token set, the server
  container exits at startup with `Bearer token required for client
  'threatintel' but not provided` and never opens the port.

  What you must do before starting 0.4.0:

  1. Generate a token:
     `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`
  2. Put it in `.env` on the host as `MCP_AUTH_TOKEN=<token>` and run
     `chmod 600 .env`. Do not put it in `docker-compose.yml` or in git.
  3. Add `Authorization: Bearer <token>` to every MCP client that connects.

  If step 2 is skipped, the server container restarts in a loop and the tools
  are unavailable until the token is set. If step 3 is skipped, the server runs
  and that client gets `401 Unauthorized`.

  There is no setting that turns this off for HTTP. `MCP_AUTH_REQUIRED=false`
  does not open the port: the server then exits with `Refusing to start
  streamable-http with no auth provider`.

- **`check_password_breach` is removed.** It took the plaintext password as a
  tool argument, so the password went through the model and the conversation
  history before it was hashed. Use the `mcp-threatintel-check-password`
  command in a terminal. If you ever used the tool with a real password, change
  that password.
- **Compose publishes the port on `127.0.0.1` only.** To keep serving other
  machines, set `MCP_BIND_ADDR` in `.env` to the host's LAN address before you
  upgrade. A setup that uses host networking is not affected.
- **`check_breach` and `check_domain_breaches` no longer return `email`,
  `username`, `password` or `hash`.** Records carry a masked `account`, plus
  `password_exposed`, `hash_exposed` and `exposed_fields`. The old redaction
  showed four characters of a five-character password and returned hashes
  whole. At most 50 records are returned, with `truncated` set when there are
  more.
- `check_email_breaches` reports `"status": "no_known_match"`, not `"clean"`.

### Fixed

- `lookup_ioc` missed ThreatFox C2 servers when given a bare IP, because they
  are cached as `ip:port`. It also missed on letter case, surrounding spaces and
  defanged input such as `evil[.]example`. All of these now match.
  Indicators already in the cache are normalised once.
- `lookup_ioc` on a domain or IP now also returns listed URLs on that host, in
  `urls_on_host`. Before, a host serving URLhaus malware came back empty.
- After an outage, ThreatFox is asked for up to 7 missed days, not only 1.
- A LeakCheck refusal sent as HTTP 200 was reported as nothing found.
- The poller container no longer shows as unhealthy. It inherited a healthcheck
  for a port it does not serve.
- A feed that refused the query with HTTP 200, for example over a rejected
  abuse.ch key, was recorded as a good sync with no records. It is now an error.
- After one failed OTX poll, pulses published since the last good poll were
  skipped for good. The poller now resumes where the last good read stopped.
  It also reads every page, not only the first 50 pulses, and one malformed
  pulse no longer stops the feed.
- The first OTX poll after the upgrade reads the whole subscription again, to
  fill gaps that older versions left. Revised pulses are updated in full.
- KEV entries are updated in full. Before, a CVE later linked to ransomware kept
  its first `known_ransomware` value. CVEs withdrawn from the catalog are now
  removed.
- `get_feed_status` adds `last_success`, and `records_total` is no longer always
  0 for `otx` and `cisa_kev`.
- `check_email_breaches` could report a failed lookup as clean. It searched the
  error text for "404", and the text includes the address, so a rate-limited
  lookup of `bob404@example.com` came back clean.
- The address is now escaped in the HIBP URL. Before, a crafted value could
  reach a different HIBP endpoint.
- Failed HIBP and LeakCheck lookups return `"available": false` and a reason.
  The old errors repeated the full URL, address included.
- Emails, usernames and search terms are no longer written to the server log.

### Changed

- The poller container gets only the two feed keys it uses, not all of `.env`.
- Both containers run with a read-only root filesystem, no capabilities and
  `no-new-privileges`.
- `MCP_AUTH_TOKEN` is now the documented name for the token.
  `MCP_THREATINTEL_AUTH_TOKEN` is still accepted and still wins when both are
  set, exactly as before.
- `.env.example` ships `MCP_AUTH_TOKEN=` blank instead of a commented
  placeholder, so a copied example refuses to start rather than run with a
  token that is published in this repository.
- pete-mcp-core moves from commit `60cc81e` to `18f2261`, which is where the
  refusal comes from. It also carries session reaping fixes.

### Not affected

- **stdio.** `MCP_TRANSPORT=stdio` needs no token and nothing else new.
- **The poller container.** It needs no token and never reads the variable.
- **The container healthcheck.** It probes a path outside `/mcp` with no token
  and stays healthy with auth on.

### Also in this release

Already on `main` since 0.3.0 and first published in this version:

- Migrated to FastMCP 4 and MCP SDK 2 (#37).
- All tools declare read-only annotations, and whether they call an
  external service (#29).
- `search_threats` and the other full-text tools run safe FTS5 queries, and
  time-window filtering is consistent across tools (#45).
- `search_darkweb` reports Ahmia being unavailable explicitly instead of
  returning an empty result (#44).
- The image patches base-image OS packages at build time (#27).
- Routine dependency and lockfile refreshes.

## 0.3.0 and earlier

See the git tags (`v0.3.0`, `v0.2.1`, `v0.2.0`) and the commit history.
