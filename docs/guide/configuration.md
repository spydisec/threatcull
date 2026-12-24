---
title: Configuration
description: Environment variables for the container, and the settings that control each Compile.
sidebar:
  order: 8
---

## Environment variables

Set these under `environment:` in `docker-compose.yaml`.

| Variable | Default | What it does |
|---|---|---|
| `THREATCULL_ADMIN_PASSWORD` | none | Creates the `admin` user on the first start (12 or more characters) |
| `THREATCULL_ADMIN_PASSWORD_FILE` | none | Same, read from the first line of a file such as a Docker secret; takes precedence over `THREATCULL_ADMIN_PASSWORD` |
| `THREATCULL_DATA_DIR` | `data` in the current directory | Where ThreatCull keeps its database and Outputs when it runs without Docker. `--data-dir` does the same. The image always uses `/data` |
| `TZ` | `UTC` | Timezone for times in the web UI, as an IANA name such as `Australia/Melbourne` |

ThreatCull reads the admin password on the first start only, while it has no users. To change a
password later, see [Users and passwords](security.md#users-and-passwords).

ThreatCull stores and schedules everything in UTC, so you can change `TZ` at any time. Hover a time
in the web UI to see its UTC value.

## Settings

The **Settings** page shows the current values under **Pipeline** and can change them (see
[Change a setting](#change-a-setting)).

| Setting | Default | Range | What it does |
|---|---|---|---|
| `active_window_days` | 7 | 1 to 365 | A Source counts toward an indicator's score while its last successful Fetch still lists the indicator and falls inside this window |
| `retention_days` | 30 | 1 to 3650 | Sightings older than this are deleted. An enabled allowlist Source that keeps failing keeps its last entries. It can't be lower than `active_window_days` |
| `stale_after_hours` | 72 | 1 to 8760 | A Source without a successful Fetch for this long stops counting |
| `tier_high` | 3 | 1 to 100 | The lowest score in the high tier |
| `tier_medium` | 2 | 1 to 100 | The lowest score in the medium tier. It must be lower than `tier_high` |
| `frozen_after_days` | 30 | 1 to 3650 | A blocklist Source whose list has not changed for this long is marked frozen. Its entries still count |
| `max_shrink` | 0.5 | above 0, below 1 | A Compile keeps the previous Outputs when one would shrink by more than this share |
| `max_stale_ratio` | 0.3 | above 0, below 1 | A Compile keeps the previous Outputs when more than this share of the enabled blocklist Sources is Stale |

[Scoring](scoring.md) explains how the score and the tiers work.

## Change a setting

### On the Settings page

1. Open **Settings**. The **Pipeline** card shows a field for each setting, with its current value.
2. Change the values you want to change. The form takes `max_shrink` and `max_stale_ratio` as
   whole percentages, 1 to 99: enter 40 for 0.4. An import accepts any value above 0 and below 1
   for them.
3. Select **Save pipeline settings**.

The form saves the fields you changed. A field you leave alone keeps its stored value, even
when the form shows it rounded: a `max_shrink` of 0.333 shows as 33 and stays 0.333. A value
another user saved after you opened the page also stays, unless you changed the same field.

Any signed-in user can save the form. Saving starts no Compile: the next Compile uses the new
values. The Sources page and the dashboard mark Stale and frozen Sources with the new values at
once.

### With a configuration import

1. Export the configuration, either with **Settings > Configuration file > Export configuration**
   or with this command:

   ```bash
   docker compose run --rm -T threatcull config export > threatcull-config.yaml
   ```

2. Edit the keys under `settings:` in the file.
3. Import the file on the **Settings** page, or with this command:

   ```bash
   docker compose run --rm -T threatcull config import - < threatcull-config.yaml
   ```

An import adds and updates, and never deletes. A file may leave out the parts you don't want to
change, as long as it has the line `threatcull_config: 1`. Settings you leave out keep their
current values:

```yaml
threatcull_config: 1
settings:
  tier_high: 4
```

ThreatCull refuses a value outside its range, or a pair of values that breaks a rule above, and
changes nothing. The next Compile uses the new values.

### Lists in a configuration file

Two parts of the file affect how lists count in the score:

- `min_lists` on an entry under `outputs:` is the Output's
  [minimum number of lists](outputs.md#require-more-lists), 1 to 100, or `null` for none. A file from
  before 2.10 has no `min_lists` and imports as none. An import skips an Output that exists with a
  different definition, so change the minimum of an existing Output on the **Outputs** page.
  [Restoring the Feed Tokens](backup-restore.md) from the file brings the Output back as the file
  defines it, minimum included.
- `source_pairs:` holds your answers about
  [lists that count as one](scoring.md#lists-that-count-as-one). `answer` is `one` or `separate`. An
  import skips a pair that names a Source this install doesn't have, or a custom Source
  the same import skipped, and says so.

```yaml
threatcull_config: 1
source_pairs:
  - a: cins-army
    b: custom-my-blocklist
    answer: one
```
