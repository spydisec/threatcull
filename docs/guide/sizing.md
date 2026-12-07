---
title: Sizing
description: Memory, disk and CPU for the number of entries your Sources list.
sidebar:
  order: 9
---

What ThreatCull needs depends on how many entries your enabled Sources list in total. It runs on a
single-board computer, a small VM or a large server. As a rough guide:

| Entries across your enabled Sources | Memory | Disk for `/data` |
|---|---|---|
| Up to about a million | 1 GB | 1 GB |
| A few million | 2 GB | 5 GB |
| Ten million or more | 4 GB or more | 10 GB or more |

These are starting points, not limits. ThreatCull also runs with less; Fetches and Compiles then
take longer.

- **Memory** is mostly for the operating system to keep the database in its file cache. ThreatCull's
  own process stays small at any size, because it downloads each Source to a temporary file and
  reads it line by line.
- **Disk** holds the database and the Output files. The **Settings** page and the dashboard show
  their current sizes.
- **CPU:** a Compile uses one core, so a faster core helps more than extra cores.
- **Time** grows with the number of entries. ThreatCull skips an unchanged Source in seconds, so
  only the first Fetch and Fetches of Sources that changed take long.

ThreatCull reuses the space that deleted entries leave in the database, but the file itself doesn't
shrink. To give that space back to the disk, stop ThreatCull and compact the database. It needs free
disk space for a second copy of the database while it runs:

```bash
docker compose stop
docker compose run --rm threatcull db compact
docker compose start
```

To measure your own host, run `uv run python scripts/bench.py --lines 1000000` from a git checkout
(see [Run without Docker](run-without-docker.md)). On a small host (1 to 2 GB of RAM, an SD card or a
slow disk, as on a Raspberry Pi or a small VPS):

- Start with the Catalog's default Sources and add large Sources one at a time.
- Remove the `#` in front of `mem_limit: 1g` in `docker-compose.yaml`, so Docker stops ThreatCull
  before the host runs out of memory, and watch `docker stats` during the first Fetch of a large
  Source.
- Keep other busy containers off the same SD card if you can: database writes compete for it.
