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

The [changelog](../../CHANGELOG.md) lists what changed in each release.
