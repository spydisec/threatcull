---
title: Outputs
description: The lists ThreatCull publishes, their formats, which device reads which, and how feed tokens protect them.
sidebar:
  order: 7
---

An Output is one list ThreatCull publishes, such as `ip-high`. Each Compile rebuilds every Output,
and the Outputs update every hour. Devices fetch an Output from its feed URL.

## What an Output holds

Each Output has:

- a **name**, which is part of its feed URL
- a **kind**: IP addresses or domains
- the **categories** it takes entries from, such as `malicious` or `phishing`
- a **lowest tier** (`min_tier`): it publishes every indicator in that tier or a higher one (see
  [Scoring](scoring.md))
- an optional **cap** on the number of entries, which keeps the highest scores first
- a **format**

A new install has these Outputs, all in the plain format:

| Output | Kind | Categories | Lowest tier |
|---|---|---|---|
| `ip-high` | IP | `malicious`, `c2`, `scanner` | high |
| `ip-medium` | IP | `malicious`, `c2`, `scanner` | medium, capped at 25,000 entries |
| `domains-malicious` | domain | `malicious`, `c2`, `phishing` | low |
| `domains-spam` | domain | `spam` | low |
| `domains-ads` | domain | `ads_tracking` | low |

Add your own on the **Outputs** page. Outputs list single IP addresses and domains, never CIDR
ranges, and leave out everything on your allowlist and your own network.

## Formats

| Format | Use it for | Each entry |
|---|---|---|
| `plain` | IP and domain lists for firewall aliases and pfBlockerNG | `example.org` |
| `hosts` | Pi-hole and other hosts-file blockers | `0.0.0.0 example.org` |
| `adguard` | AdGuard Home filter syntax | `\|\|example.org^` |
| `rpz` | Response policy zones for BIND and other RPZ-capable DNS servers | `example.org CNAME .` and `*.example.org CNAME .` |
| `csv` | SIEMs, scripts and anything that wants structured data | one row |
| `json` | SIEMs, scripts and anything that wants structured data | one object |

`hosts`, `adguard` and `rpz` can't be used for IP Outputs. `plain`, `csv` and `json` suit both kinds.

The text formats start with comment lines that name the Output, the generation time, the
number of entries and the Sources it draws on. The `csv` and `json` formats carry the same fields
for each entry: `indicator`, `kind`, `score`, `tier`, `sources`, `first_seen` and `last_seen`. The
`json` document also has `output`, `generated_at`, `count` and `attribution` at the top level.

## Feed tokens

Each Output has its own Feed Token, a secret in the feed URL. A device fetches an Output from
either form:

```text
http://<server-ip>:6969/o/<name>/<feed-token>
http://<server-ip>:6969/o/<name>?token=<feed-token>
```

ThreatCull stores a hash of each Feed Token, not the token itself, so it shows a token once: when
you tick **Confirm** and click **Rotate token** on the **Outputs** page. A new install has no token
you can read until you rotate one. Rotating replaces the token, and the old feed URL stops working
at once, so update every device that uses it.

A wrong token, an unknown Output and an Output no Compile has written yet all return the same
`404 not found`. [Feed URLs](api.md#feed-urls) covers caching headers and the **Download** button,
which needs a logged-in session and doesn't work as a feed URL.
