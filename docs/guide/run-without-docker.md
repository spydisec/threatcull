---
title: Run without Docker
description: Install and start ThreatCull from a git checkout with uv.
sidebar:
  order: 12
---

This needs Linux or macOS with Python 3.12 or newer and [uv](https://docs.astral.sh/uv/). Windows
isn't supported without Docker. To install and start it:

```bash
git clone https://github.com/spydisec/threatcull.git && cd threatcull
uv sync
uv run threatcull init
uv run threatcull user create admin
uv run threatcull serve --host <lan-ip> --port 6969
```

`init` prints each default Output's Feed Token once. `uv run threatcull --help` lists every command.
