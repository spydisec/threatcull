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
- an optional **minimum number of lists** (see [Require more lists](#require-more-lists))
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

`domains-ads` stays empty until you add an ads and tracking Source of your own (category
`ads_tracking`, see [Your own Sources](sources.md#your-own-sources)): the Catalog has had none
since revision 7.

Add your own Outputs on the **Outputs** page. Outputs list single IP addresses and domains, never
CIDR ranges, and leave out everything on your allowlist and your own network.

## Require more lists

An Output can require each indicator to be in at least N lists, from 1 to 100. The indicator must
meet both this number and the Output's lowest tier. Lists that
[count as one](scoring.md#lists-that-count-as-one) add 1 together.

When you add an Output, fill in the **In at least N lists** field. To change it later, open **Token and
limits** under the Output, enter it under **Minimum lists** and select **Save minimum**. Leave it
empty for no minimum. The feed URL and Feed Token stay the same. The feed keeps serving its last file until the next Compile, and
that Compile skips the [shrink check](#when-a-compile-is-blocked) for this Output once.

When you have fewer lists that count than an Output needs, the **Outputs** page says so. The same
notice appears when the Output's tier is out of reach. A new install shows it until enough Sources
have been fetched.

## Fit a firewall's limit

Firewalls load a text list of IP addresses from a URL. Palo Alto calls it an External Dynamic List,
FortiGate a threat feed and pfSense a URL Table alias. An IP Output in the `plain` or
`plain-no-comments` format is such a list, and its feed URL goes into the firewall.

Each firewall has a limit on IP addresses. It covers **all lists together**, so a second list does not
add room:

| Firewall | IP addresses in all lists together | Above the limit |
|---|---|---|
| pfSense | about 200,000: half of [Firewall Maximum Table Entries](https://docs.netgate.com/pfsense/en/latest/config/advanced-firewall-nat.html), which is 400,000 by default and can be raised if the firewall has the memory | the firewall rules can fail to load |
| Palo Alto | 50,000 to 300,000, by [model and PAN-OS version](https://docs.paloaltonetworks.com/network-security/security-policy/objects/external-dynamic-lists) | it skips the rest |
| FortiGate, FortiOS 7.4.4 and later | 300,000 entry-level, 1,000,000 mid-range, 5,000,000 high-end ([threat feeds](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/9463/threat-feeds)) | it cuts off the rest |

Vendors change these numbers, so check the page for your model and version.

To fill the room you have with the strongest entries, use one Output with the lowest tier `medium` and
a cap below the limit. The cap keeps the highest scores first, then the most recently seen, so the
list holds every high IP address before the first medium one. Leave room for the firewall's other
lists: 150,000 suits a pfSense with default settings, and 45,000 a Palo Alto with a limit of 50,000.

To change the cap of an Output, open **Token and limits** under it, enter the number under **Max
entries** and select **Save cap**. Leave it empty for no cap. The feed URL and Feed Token stay the
same, and the new cap applies from the next Compile.

pfSense fetches a URL Table alias once a day at most.

## Formats

| Format | Use it for | Each entry |
|---|---|---|
| `plain` | IP and domain lists for firewall aliases and pfBlockerNG | `example.org` |
| `plain-no-comments` | The same lists, for devices that refuse comment lines | `example.org` |
| `hosts` | Pi-hole and other hosts-file blockers | `0.0.0.0 example.org` |
| `adguard` | AdGuard Home filter syntax | `\|\|example.org^` |
| `rpz` | Response policy zones for BIND and other RPZ-capable DNS servers | `example.org CNAME .` and `*.example.org CNAME .` |
| `csv` | SIEMs, scripts and anything that wants structured data | one row |
| `json` | SIEMs, scripts and anything that wants structured data | one object |

`hosts`, `adguard` and `rpz` can't be used for IP Outputs. The other formats suit
both kinds.

`plain`, `hosts`, `adguard` and `rpz` start with comment lines that name the Output, the generation
time, the number of entries and the Sources it draws on. `plain-no-comments` has the entries and
nothing else. The `csv` and `json` formats carry the same fields
for each entry: `indicator`, `kind`, `score`, `tier`, `sources`, `first_seen` and `last_seen`. The
`json` document has `output`, `generated_at`, `count` and `attribution` at the top level, and an
`indicators` array that holds one object per entry.

## Feed tokens

Each Output has its own Feed Token, a secret in the feed URL. A device fetches an Output from
either form:

```text
http://<server-ip>:6969/o/<name>/<feed-token>
http://<server-ip>:6969/o/<name>?token=<feed-token>
```

ThreatCull stores a hash of each Feed Token, not the token itself, so it shows a token once: when
you tick **Confirm** and click **Rotate token** under **Token and limits** on the **Outputs** page, or with
`threatcull outputs rotate-token <name>`. The first command on a new install creates the default
Outputs. `serve`, which a Docker install starts with, keeps their tokens out of the log, so you
rotate one before you can read it. Any other first command, such as `init` or `user create`,
prints each default token once. Rotating replaces the token, and the old feed URL stops working
at once, so update every device that uses it.

A wrong token, an unknown Output and an Output no Compile has written yet all return the same
`404 not found`. [Feed URLs](api.md#feed-urls) covers caching headers and the **Download** button,
which needs a logged-in session and doesn't work as a feed URL.

## When a Compile is blocked

The Shrink Guard stops a Compile from publishing when an Output would shrink by more than
`max_shrink` (50% by default), or when more than `max_stale_ratio` (30% by default) of the enabled
blocklist Sources are Stale. The Compile then keeps the previous Outputs, so a broken upstream feed
can't empty the lists your devices fetch. [Configuration](configuration.md#settings) has both
settings.

The **Runs** page lists that Compile as `blocked`, with the reason, and the dashboard shows an
**Outputs not updated** note.

The shrink check skips an Output once after you disable a Source that counts towards its scores,
count lists as one, change its minimum number of lists or its cap, or upgrade to 2.10. A Catalog update that
joins or drops lists does the same. The Stale Source check still applies.

When the drop is expected, publish anyway: on **Runs**, open **Force Compile**, tick the confirm
box and select **Force Compile**. It rebuilds the Outputs without a Fetch and skips the Shrink
Guard. On the command line, stop ThreatCull and run a forced Compile:

```bash
docker compose stop threatcull
docker compose run --rm threatcull compile --force
docker compose up -d
```

`threatcull compile` and `threatcull run` exit with code 2 when the Shrink Guard blocks the
Compile.

A Fetch has a guard of its own. When a Source with 1,000 or more current entries returns a list
with fewer than 10% of that number, ThreatCull fails that Fetch and keeps the Source's previous
list. The **Runs** page shows the failed Fetch and the counts.
