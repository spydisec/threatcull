---
title: ThreatCull
description: What ThreatCull is, how it turns public blocklists into feeds, and what it doesn't do.
sidebar:
  order: 1
---

ThreatCull is a self-hosted threat-feed compiler. It downloads public blocklists, drops duplicates,
private ranges and your own infrastructure, scores each indicator by how many independent sources list
it, and serves the result to your firewalls, DNS servers and SIEM.

It's for anyone who runs a firewall, DNS filter or SIEM and wants one curated blocklist instead of many
raw ones. ThreatCull ships no threat data and doesn't block traffic itself: your devices fetch its
lists.

```text
sources ──> drop duplicates, private ranges, your allowlist ──> score by source agreement ──> feed URLs
```

![Dashboard with indicator counts, confidence tiers and domain categories](../images/dashboard-light.webp)

## How it works

1. **Fetch.** ThreatCull downloads each enabled Source on its own schedule, from the
   [Catalog](sources.md) of public feeds or from your own URLs and files.
2. **Clean.** It drops duplicates, private ranges and anything on your allowlist, including the
   built-in CDN allowlists and your own network.
3. **Score.** Each indicator gets a score, the number of independent Sources that list it, and a
   confidence tier: high, medium or low. [Scoring](scoring.md) explains the rules.
4. **Serve.** A Compile writes each Output, such as `ip-high`, in the format your device reads.
   Devices fetch it from a feed URL protected by a Feed Token. See [Outputs](outputs.md).

The Outputs update every hour, and the web UI has a dashboard, lookup, run history and a built-in
scheduler. ThreatCull works without internet access, and without a domain name or TLS certificate.

## Threat data and terms

ThreatCull ships no threat data. Each install downloads its enabled Sources directly from their
publishers, and you decide which Sources to use. The Sources page links each Source to its
publisher's list, so you can see who publishes it and follow their terms.
[Sources](sources.md) explains the Catalog and your own lists.

## Where to start

- [Quick start](quick-start.md): install with Docker Compose or Portainer.
- [First steps](first-steps.md): turn on Sources and get your first feed URL.
- [Air-gapped install](air-gapped.md): run it with no internet access.
