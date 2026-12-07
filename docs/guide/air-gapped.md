---
title: Air-gapped install
description: Run ThreatCull on a host with no internet access.
sidebar:
  order: 3
---

On a machine with internet access, pull and save the image:

```bash
docker pull ghcr.io/spydisec/threatcull:2
docker save ghcr.io/spydisec/threatcull:2 -o threatcull.tar
```

Copy `threatcull.tar` and `docker-compose.yaml` to the air-gapped machine, then load the image there:

```bash
docker load -i threatcull.tar
```

Start it with `docker compose up -d`. Catalog Sources download from the internet, so on an
air-gapped host you supply each list yourself. Copy a list into the volume (the file must be
readable by everyone, mode 644):

```bash
docker compose cp mylist.txt threatcull:/data/imports/
```

Then add a Source on the Sources page with the URL `file:///data/imports/mylist.txt`. A `file://`
Source added in the web UI must point to a file in the data directory's `imports/` folder. To update
the Catalog, upload a newer `catalog.yaml` on the Sources page. The web UI loads nothing from the
internet.
