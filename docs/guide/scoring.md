---
title: Scoring
description: How ThreatCull scores each indicator by the number of lists that name it, asks about near-identical lists, sorts scores into tiers, and how to change the thresholds.
sidebar:
  order: 6
---

ThreatCull trusts an indicator more when several lists name it. Four rules decide what an Output
publishes:

1. The score is the number of lists that name the indicator. Lists that count as one add 1 together.
2. A score of 1 is low, 2 is medium, and 3 or more is high, however many Sources you enable. You can
   [change the thresholds](#change-the-thresholds).
3. An Output can ask for more, such as "in at least 5 lists".
4. When two lists are nearly the same, ThreatCull asks whether to count them as one.

## The score

The score is the number of enabled Sources that name an indicator, with
[lists that count as one](#lists-that-count-as-one) adding 1 together. It counts lists of every
category.

A Source counts toward the score when:

- the Source is an enabled blocklist (allowlist Sources never add to a score)
- its latest successful Fetch still lists the indicator
- that Fetch falls inside the active window, `active_window_days` (default 7)
- that Fetch is no older than `stale_after_hours` (default 72), so a Source that keeps failing
  stops counting

To see the score of one IP, CIDR or domain and the Sources behind it, use the **Lookup** page or
[`GET /api/v1/lookup`](api.md#get-apiv1lookupqvalue). When lists count as one, Lookup names them:
"In 3 lists, counted as 2: List A and List B count as one".

## Lists that count as one

Two lists that carry the same data would count one report twice. Two things make lists count as one:

- **The Catalog.** Sources that share a `family` in `catalog.yaml` come from the same publisher,
  one is built from another, or they carry nearly the same entries. You can't
   undo a relation the Catalog sets.
- **Your answer.** Each Compile compares every pair of enabled blocklists of the same kind. When 90%
  or more of the smaller list is also in the larger one, the **Sources** page asks whether to count
  them as one. ThreatCull skips Stale Sources and pairs where the smaller list has fewer than 100
  entries.

Answer with **Count as one** or **Keep separate**. Until you answer, both lists count separately. The
question goes away without an answer when a later Compile finds the overlap below 80%, or when you
disable either Source. ThreatCull remembers each answer, and you can change it later on that page,
under **Lists you compared**. An answer applies from the next Compile. It changes scores and removes
nothing from the data.

Answers join up. If A counts as one with B, and B with C, all three count once, even while B is
disabled or Stale. That holds even if you kept A and C separate. When an answer would join more than
two lists, the page names them all first. IP lists and domain lists never join each other.

The **Source overlap** card on the dashboard shows each Source's **Closest match**: the Source that
shares the most of its entries.

ThreatCull can't find every copy. A list that copies only part of another still counts separately,
because the data looks the same as two independent lists that agree. A small independent list can also
sit inside a large one by chance: choose **Keep separate** for that. Agreement between lists doesn't
prove an indicator is malicious.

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

An Output can also set a minimum number of lists. An indicator then needs both the tier and that
score. With many Sources enabled, 3 lists is easier to reach, so a higher minimum keeps an Output
strict. See [Require more lists](outputs.md#require-more-lists).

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
