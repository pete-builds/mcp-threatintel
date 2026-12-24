# 0001: One evidence contract for every tool

Status: proposed, 2026-12-24

## Problem

Tools return whatever shape their source has. An empty list can mean "current feeds do not list this", "the feeds are three days stale" or "the feed key was rejected". A model reads all three as safe.

## Decision

Every tool returns one envelope, version 1:

```json
{
  "schema": "threatintel/1",
  "query": {"value": "evil[.]example", "normalized": "evil.example", "type": "domain"},
  "status": "listed",
  "reasons": ["Listed by threatfox, last seen 2 days ago"],
  "observations": [
    {
      "evidence_id": "threatfox:6f1c9a0b2d3e4f50",
      "source": "threatfox",
      "reference": "https://threatfox.abuse.ch/ioc/41/",
      "first_seen": "2026-12-20T00:00:00+00:00",
      "last_seen": "2026-12-22T00:00:00+00:00",
      "retrieved_at": "2026-12-24T05:55:30+00:00",
      "stale": false,
      "source_confidence": 50,
      "untrusted_text": {"tags": ["asyncrat"]}
    }
  ],
  "coverage": [
    {"source": "threatfox", "state": "current", "last_success": "2026-12-24T05:55:30+00:00"},
    {"source": "otx", "state": "failed", "last_success": null}
  ],
  "limitations": ["Feeds list known threats. Absence is not evidence of safety."]
}
```

### Status

The first rule that applies wins. Code decides, never a model.

| Status | Rule |
|---|---|
| `query_failed` | The input is not a valid indicator, or the local cache could not be read |
| `confirmed_malicious` | Current listings from two or more independent operators |
| `listed` | A current listing from one operator. This is the "suspicious" case |
| `stale` | Listed, but every listing is older than the limit for its type |
| `provider_unavailable` | No listing, and no relevant source could be read |
| `insufficient_evidence` | No listing, and at least one relevant source is failed or out of date |
| `no_known_match` | No listing, and every relevant source is current |

- **Independent** means a different operator. URLhaus, MalwareBazaar, ThreatFox and Feodo are all abuse.ch and count once. An OTX pulse that cites abuse.ch does not corroborate it.
- **Contradiction** is reported in `reasons`. It never lowers a status silently.
- **No combined confidence number.** `source_confidence` is the source's own value, unchanged. A combined score would imply a calibration nobody has done.

### Evidence identifier

The source name, then the first 16 hex characters of the SHA-256 of source, normalized indicator and the source's record id. The same record keeps the same id across restarts, rebuilds and machines.

### Untrusted text

Text written by a third party appears only under `untrusted_text`, with length limits and control characters removed. This makes injected text recognisable. It does not make a model immune to it.

### Stale limits

Proposed starting values: IP 30 days, URL 30 days, domain 90 days, hash never. These are judgments, not measurements. They live in one table in code and appear in the documentation.

## STIX 2.1

Not used inside the server. STIX has no way to say "this provider was down" or "no match, but one feed is stale", which is the point of this contract, and its bundles cost many more tokens. The fields map cleanly onto `indicator` and `sighting` objects, so an export can be added if someone needs one.

## Compatibility

This breaks the response shape of every tool, so it ships as 0.5.0 with a migration table. The tool names and arguments stay the same.
