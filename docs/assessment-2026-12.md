# Assessment, 2026-12-24

Baseline: commit `291c097`. 93 tests passed, 1 skipped, 54% line coverage, lint clean, `pip-audit` clean on `requirements.lock` (it cannot check `pete-mcp-core`, which is pinned to a commit). The poller had no tests.

## Architecture

Two processes share one SQLite file. The poller writes six feeds every hour: URLhaus, MalwareBazaar, ThreatFox, Feodo, OTX and CISA KEV. The MCP server reads that file, and calls LeakCheck, HIBP and Ahmia live. An indexed lookup averaged 0.04 ms on a synthetic cache of 1.1 million indicators, so nothing here justifies leaving SQLite.

The split is sound. The weak part is the answer: a response cannot say whether "no match" means the feeds are current and silent, or the feeds are broken.

## Findings

Severity is a judgment about this project, not a CVSS score. "Reproduced" means shown with a mocked upstream before the fix.

| # | Severity | Finding | Evidence | State |
|---|---|---|---|---|
| 1 | High | A plaintext password was a tool argument, so it reached the model | `check_password_breach(password)` | Fixed, #61 |
| 2 | High | A failed HIBP lookup came back `clean` when the address contained "404" | Reproduced with HTTP 429 | Fixed, #61 |
| 3 | High | A bare IP missed ThreatFox C2 servers, cached as `ip:port` | Reproduced | Fixed, #62 |
| 4 | High | A feed refusal sent as HTTP 200 was recorded as a good sync | Reproduced | Fixed, #62 |
| 5 | High | One failed OTX poll skipped its window for good; only page 1 was read | Reproduced | Fixed, #62 |
| 6 | High | The Compose file runs 0.3.0, which starts without a token, while the README says a token is mandatory | 0.4.0 was never tagged | Fixed in 0.4.0. The release step that updates this tag had been blocked by branch protection |
| 7 | Medium | Breach results returned hashes whole and part of each password | Reproduced; 4 of 5 characters of a short password | Fixed, #61 |
| 8 | Medium | Looked-up addresses were logged, by this code and by `httpx` | Reproduced | Fixed, #61 |
| 9 | Medium | Compose published on every interface; the poller held every secret | `docker-compose.yml` | Fixed, #61 |
| 10 | Medium | KEV revisions and withdrawals never reached the cache | Reproduced; a populated cache held 3 more CVEs than the catalog | Fixed, #62 |
| 11 | Medium | A crafted address could reach a different HIBP endpoint, with the API key | Reproduced | Fixed, #61; the `..` case in #64 |
| 12 | Medium | An old indicator is not marked stale; nothing expires. The caller must read `last_seen` | `lookup_ioc` | Open, evidence contract |
| 13 | Medium | Feed text reaches the model unmarked | Pulse names, descriptions, tags | Partly: server instructions, #61. Rest in the contract |
| 14 | Medium | `search_darkweb` cannot work: Ahmia needs a form token, and its `robots.txt` disallows `/search/`. `get_feed_status` still says `ahmia_available: true` | `clients/ahmia.py` | Open, remove the tool |
| 15 | Low | `search_threats` applies `days` and `source` to indicators but not to pulses or CVEs | `server.py` | Open |
| 16 | Low | No upper or lower bounds on `days`, `hours` or `max_results`; no inbound rate limit | `server.py` | Open |
| 17 | Low | The client rate limiter has no lock, so parallel calls can exceed a provider's limit | `clients/base.py` | Open |
| 18 | Low | One shared token: no per-client identity, scopes or audit trail | `build_auth_provider` | Accepted for a single operator |
| 19 | Low | The container reports healthy when every feed is failing | `healthcheck.py` | Open |
| 20 | Low | `raw_json` for abuse.ch and KEV holds a Python `repr`, not JSON | `str(record)` | Open |
| 21 | Low | The release workflow publishes an image but no GitHub Release, so the page showed v0.2.0 as latest | `release.yml` | Fixed after 0.4.0 |
| 22 | High | A domain or IP serving a listed URL came back empty | Reproduced | Fixed, #64 |
| 23 | Medium | A LeakCheck refusal sent as HTTP 200 read as nothing found | Reproduced | Fixed, #64 |
| 24 | Medium | Feeds are read in fixed windows: 1,000 URLs, 100 samples, 1 day. Overflow or an outage left a gap marked `ok` | `poller.py` | ThreatFox fixed, #64. URLhaus fixed, #76. MalwareBazaar fixed after 0.6.0 |
| 25 | Low | The poller container always showed as unhealthy | It inherited the server's healthcheck | Fixed, #64 |
| 26 | High | Most OTX pulses were never cached: ATT&CK IDs arrive as text, not objects | 111 of 150 live pulses failed | Fixed in 0.4.2 |

Finding 26 appeared only against live data, after the release. Mocked tests had copied the code's own wrong assumption. Findings 22 to 25 came from an independent review of this document.

### Corrections to earlier assumptions

- **The Compose tag is not a stale reference.** 0.3.0 was the newest image that existed, so the fix was to release. That release then showed a second fault: `release.yml` could no longer push the new tag to `main`. The release PR now sets it, and the workflow refuses to publish if any version disagrees.
- **The README was wrong, not the Compose file.** It claimed host networking. Compose uses a bridge network.
- **Hashing outside the server but still passing the hash to a tool would not be enough.** A full SHA-1 of a weak password can be cracked offline. The check is now a terminal command.

## Prior art

Star counts and dates were read from GitHub on 2026-12-24. Feature claims come from project descriptions. None of this code was run or audited.

| Project | What it is | What it means here |
|---|---|---|
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) (10,678 stars) | Full intelligence platform with a knowledge graph | Do not rebuild it. Possible source later |
| [MISP/misp-mcp](https://github.com/MISP/misp-mcp) (18) | The MISP project's own MCP server | Anyone with MISP should use it |
| [escoffier-labs/misp-mcp](https://github.com/escoffier-labs/misp-mcp) (2) | Community MISP server with warninglists and gated writes | Warninglists are worth borrowing: they catch false positives |
| [4R9UN/fastmcp-threatintel](https://github.com/4R9UN/fastmcp-threatintel) (40) | Multi-provider IOC lookups; last push July 2025 | The crowded category |
| [Vinaysati/Darknet-Mcp](https://github.com/Vinaysati/Darknet-Mcp) (3) | 68 tools, "explicit coverage" | The nearest claim to ours, by breadth |

**Where this project can differ:** it needs no platform, it answers from a local cache, and it can be the one that says exactly how much a "no match" is worth. No project above describes itself that way, but that is a reading of descriptions, not a survey.

## Providers

| Provider | Terms, from its own pages | Decision |
|---|---|---|
| [EPSS](https://www.first.org/epss/data) | "Freely and openly accessible". API is "for lookup, not bulk"; use one daily CSV | **Add first.** One file a day, no key |
| [NVD](https://www.nist.gov/itl/nvd) | API terms not confirmed: the developer pages refused automated reads. Since June 2026 it carries SSVC | **Add second**, fetched per CVE and cached. Read the terms by hand first |
| [OSV](https://google.github.io/osv.dev/api/) | "Currently there are no limits on the API". Licence varies by source database | Add when package lookups are needed. Record the source licence |
| [ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | Free, commercial use included, with the MITRE notice | Add for names of technique IDs already in OTX pulses |
| [RDAP](https://about.rdap.org/) | IANA publishes the server list. `rdap.org` allows 10 requests in 10 seconds | Add for domain age. Return no registrant data |
| [GreyNoise](https://docs.greynoise.io/docs/using-the-greynoise-community-api) | 50 lookups a week, and no key for free email accounts | Defer: too few lookups for batch work |
| [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api) | 500 a day; not for commercial products, nor business workflows that contribute no files | Defer: the terms do not fit many users |
| MISP, OpenCTI | Need a running platform | Defer until someone runs one. Both have MCP servers |

## Risks that remain

- Upstream feeds can be wrong or poisoned. Corroboration helps only if sources are independent, and abuse.ch feeds share an operator.
- `pete-mcp-core` is a commit pin outside PyPI, so vulnerability scanners cannot see it.
- No labelled data exists yet, so no accuracy, false positive or false negative rate is claimed.
