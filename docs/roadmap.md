# Roadmap

Build for trust, not tool count. Each step ships alone, and none starts until the one before it meets its criteria. Evidence for every item is in the [assessment](assessment-2026-12.md).

## 0.4.0: safe by default

Pull requests #61, #62 and #64, then a release.

- No tool accepts a password, and no response contains an exposed value.
- A failed live lookup never reads as clean, and a failed feed is never recorded as a good sync. `lookup_ioc` itself does not report feed state until 0.5.0.
- `docker compose up` serves loopback only and refuses to start without a token.
- The published Compose tag matches the image that has these properties.

## 0.5.0: evidence contract

[Decision 0001](decisions/0001-evidence-contract.md), applied to the tools that exist now.

- Every indicator lookup returns the envelope, and every other tool its shared fields, checked by one schema test over the live tool list.
- Each status has a test that produces it, including one feed failed while the rest are current.
- The same cache, query and clock give the same bytes.
- `get_evidence` returns the record behind an `evidence_id`.
- `search_darkweb` is removed, because it cannot work.
- Bounds on every numeric argument, a lock in the client rate limiter, and `days` and `source` applied to every part of `search_threats`.
- `raw_json` is JSON.
- URLhaus and MalwareBazaar report `partial` when a full window means records may be missing.
- The poller container turns unhealthy when no feed has synced for 24 hours. The first plan put this on the server, but then a dead poller would roll back every server upgrade, including the one that repairs it.

The evaluation set starts here, not at the end. It holds synthetic labelled fixtures for known, unknown, stale, conflicting and injected records, and runs in CI. Results are reported as counts on those fixtures, never as real-world accuracy.

## 0.6.0: vulnerability evidence

EPSS first, then NVD.

- EPSS loads from the daily CSV into SQLite and stores the model version and score date.
- `lookup_cve` returns KEV, EPSS and CVSS as separate observations. One missing source does not hide the others.
- `prioritize_vulnerabilities` takes a list of CVEs and optional asset context. It sorts by a documented rule: KEV first, then EPSS, then CVSS. Each position comes with its reason. There is no blended score.
- "Not in KEV" is never worded as "not exploited".

## 0.7.0: investigation

- `enrich_indicators` takes up to 100 indicators in one call and reports a failure per item.
- `correlate_indicators` returns only links present in the data: a shared pulse, malware family or host. Each link cites its `evidence_id`.
- RDAP adds domain age and ATT&CK adds technique names, each only if an evaluation case needs it to reach the right answer.
- A single `investigate_ioc` tool is not planned. The calling agent composes these, and the server stays predictable.

## Later: other servers

`mcp-unifi` and `claude-research-agent` connect through the agent, not through code. The output of one is the input of another: a list of remote IPs goes into `enrich_indicators`. No server imports or calls another. The first example is a documented workflow with a synthetic traffic log.

## Not planned

A SIEM, an EDR, a scanner, automatic remediation, a built-in model, a database other than SQLite, or providers added for the count.

## Decisions that need the owner

1. Approve the contract in 0001 before 0.5.0, because it breaks every response shape.
2. Read NVD's API terms by hand. Its developer pages refused automated reads.
3. Paid keys for GreyNoise or VirusTotal: not recommended now.
