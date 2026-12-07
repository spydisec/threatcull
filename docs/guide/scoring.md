---
title: Scoring
description: How ThreatCull scores each indicator by source agreement, sorts it into a confidence tier, and how to change the thresholds.
sidebar:
  order: 6
---

ThreatCull trusts an indicator more when independent Sources agree on it. Each indicator gets a
score, the score puts it in a confidence tier, and each Output publishes the tiers you choose.

## The score

The score is the number of distinct Source **families** that list an indicator. Sources from the
same upstream share a family, so they count once: two lists cut from one publisher's data are not
two independent opinions.

A Source counts toward the score when:

- the Source is an enabled blocklist (allowlist Sources never add to a score)
- its latest successful Fetch still lists the indicator
- that Fetch falls inside the active window, `active_window_days` (default 7)
- that Fetch is no older than `stale_after_hours` (default 72), so a Source that keeps failing
  stops counting

Each Catalog Source names its family in `catalog.yaml`. A Catalog Source without a family, and
every custom Source, is a family of its own.

To see the score of one IP, CIDR or domain and the Sources behind it, use the **Lookup** page or
[`GET /api/v1/lookup`](api.md#get-apiv1lookupqvalue).

## Tiers

| Tier | Score |
|---|---|
| high | `tier_high` or more (default 3) |
| medium | `tier_medium` or more (default 2), below `tier_high` |
| low | 1 or more, below `tier_medium` |

The thresholds must follow 1 ≤ `tier_medium` < `tier_high` ≤ 100.

## Outputs and tiers

Each Output has a lowest tier, `min_tier`, and publishes every indicator in that tier or a higher
one. An Output whose `min_tier` is `medium` publishes medium and high indicators. The default Outputs:

| Output | Lowest tier |
|---|---|
| `ip-high` | high |
| `ip-medium` | medium (at most 25,000 entries) |
| `domains-malicious`, `domains-spam`, `domains-ads` | low |

When an Output has a cap on its number of entries, it keeps the highest scores first. Your allowlist
and your own network stay out of every Output whatever their score. [Outputs](outputs.md) covers
the rest of an Output's settings.

## The active window

`active_window_days` is 7 by default and can be 1 to 365. It can't be longer than `retention_days`
(default 30), which sets how long ThreatCull keeps Sightings.

The window applies to the time of a Source's latest successful Fetch. A Source that drops an
indicator from its list stops counting toward it at that Fetch, whatever the window. A Source that
can't be fetched keeps counting until its last successful Fetch is older than the window or than
`stale_after_hours`, whichever comes first.

## Change the thresholds

Change them on the **Settings** page under **Pipeline**: enter the new values and select **Save
pipeline settings**. The form saves the fields you changed and leaves the others as they are.
It refuses a value outside its range, a medium tier that isn't lower than the high tier, or a
retention shorter than the active window, and then changes nothing. The form takes the Shrink Guard
limits as whole percentages, 1 to 99, while an import accepts any value above 0 and below 1.

A configuration import changes them too. Export the configuration, edit the keys under `settings:`
and import the file, on the **Settings** page or with `threatcull config import`. A short file that
sets the values you change is enough:

```yaml
threatcull_config: 1
settings:
  tier_high: 4
  tier_medium: 2
  active_window_days: 14
```

[Configuration](configuration.md#change-a-setting) has the commands and every setting. Saving or
importing starts no Compile: the next Compile uses the new values.
