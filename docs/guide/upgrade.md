---
title: Upgrade
description: Pull a new image, or update the Catalog between releases.
sidebar:
  order: 10
---

Pull the new image and restart:

```bash
docker compose pull && docker compose up -d
```

The `:2` tag follows 2.x releases. Pin a version such as `:2.0.0` to upgrade by hand. Sources you
disabled stay disabled.

**Catalog only:** to pick up new or corrected Sources between releases, use **Check for updates**
on the Sources page, or run `threatcull catalog update`. New Sources arrive disabled. Without
internet access, upload a newer `catalog.yaml` on the Sources page, or run
`threatcull catalog update --file <path>`. In Docker, the path is inside the container, so copy
the file into the volume first, as [Local files](sources.md#local-files) shows.
[How it behaves](how-it-behaves.md) shows how to run a command in Docker, and
[Keeping it up to date](sources.md#keeping-it-up-to-date) has the details.

## Upgrading to 2.10

Some lists now count once together, so an indicator that only those lists name gets a lower score.
`ip-high` and other Outputs with a high or medium tier can shrink. The first Compile after the upgrade
skips the shrink check, so the smaller Outputs publish without **Force Compile**. The Stale Source
check still applies. Feed URLs, Feed Tokens and your own Sources stay as they are.

Lookup shows which lists count as one for an indicator.
[Scoring](scoring.md#lists-that-count-as-one) explains the rule. Older versions refuse Catalog
revision 10 and later, so upgrade ThreatCull before you update the Catalog.

The first start runs migration 15, which adds one small table and two columns. As with any upgrade,
take a backup first: `docker compose run --rm threatcull backup create`. To go back to an older
version, [restore that backup](backup-restore.md) too. Older versions ignore minimum lists and your
answers about near-identical lists, and can't read the newer Compile history or configuration exports.

The [changelog](../../CHANGELOG.md) lists what changed in each release.
