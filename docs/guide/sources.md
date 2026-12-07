---
title: Sources
description: The built-in Catalog of public feeds, your own lists, the formats ThreatCull reads, and private feeds.
sidebar:
  order: 5
---

A Source is one list ThreatCull downloads. It comes from the built-in Catalog, or is a custom
Source you add yourself. Each Source has:

- a **role**: `blocklist` (its entries are scored and published) or `allowlist` (its entries feed
  the allowlist and never appear in Outputs)
- a **kind**: `ip` (IPs and CIDRs) or `domain`
- a **category**, such as `malicious`, `c2`, `scanner`, `phishing`, `spam` or `ads_tracking`.
  Outputs pick their entries by category. Sources with the `allowlist` role file as `infrastructure`.
- a **format**, the way the list is written (see [Formats](#formats))

## The Catalog

The Catalog is the list of public threat feeds ThreatCull knows how to fetch, with the category of
each and whether a new install turns it on. It ships with every release in
[`src/threatcull/catalog.yaml`](../../src/threatcull/catalog.yaml).
The [Catalog table](https://threatcull.com/sources/) on the ThreatCull website lists every Source in it. Turn Sources on
and off on the **Sources** page.

ThreatCull downloads each Source straight from its publisher, and you decide which ones to use.
The Feed link shows where each list comes from; check the publisher's page before you rely on it.

Lists from the same upstream share a family and count once in the confidence score. See
[Scoring](scoring.md).

### Keeping it up to date

New Sources and corrections reach you between releases:

- **Web UI:** Sources page, **Catalog** card, **Check for updates**.
- **CLI:** `threatcull catalog update`, and `threatcull catalog show` for the revision in use.
- **No internet access:** upload a newer `catalog.yaml` on the same card, or run
  `threatcull catalog update --file catalog.yaml`.

An update adds new Sources **disabled**, refreshes the details of existing ones and disables
Sources the Catalog no longer lists. ThreatCull keeps the update across restarts and uses whichever
Catalog has the higher revision: the saved update or the one in a newer release.

To suggest a Source for the Catalog, see [Suggest a Source](../CATALOG.md#suggest-a-source).

## Your own Sources

Add a custom Source on the **Sources** page under **Add your own list**, or on the command line:

```bash
threatcull sources add-custom --name "My blocklist" --url https://example.com/list.txt --kind ip
threatcull sources enable custom-my-blocklist
```

The web form enables the Source when it adds it. The command adds it disabled, and prints the
command that enables it. Each custom Source is its own family, so it counts once in the score.
Add `--allowlist` to make it an allowlist Source, and `--category` to file a blocklist under
another category (the default is `malicious`).

The URL starts with `https://`, `http://` or `file://`.

### Local files

A `file://` Source reads a file on the ThreatCull host. A `file://` Source added in the web UI must
point to a file in the data directory's `imports/` folder. In Docker, copy the file into the
volume (it must be readable by everyone, mode 644):

```bash
docker compose cp mylist.txt threatcull:/data/imports/
```

Then use the URL `file:///data/imports/mylist.txt`. The command line can read any path.
ThreatCull reads the file again at each Fetch, so to update the list, copy a new version over it.

## Formats

| Format | What ThreatCull reads |
|---|---|
| `plain` | One value per line. ThreatCull reads the first word on each line and ignores the rest. |
| `hosts` | A hosts file: the names after the address on each line. It skips names such as `localhost`. |
| `adblock` | AdGuard rules of the form `\|\|example.com^`. It skips other rules, and rules with a path or a `*`. |
| `csv` | One column of a CSV file. Choose the column by number, counting from 0. A negative number is refused. |
| `json` | A JSON object. Name the keys that hold lists of values. |

In the line formats (`plain`, `hosts` and `adblock`), ThreatCull skips empty lines and lines that
start with `#`, `;`, `//` or `!`, and drops anything after a `#`. In `csv`, it skips rows whose
first field starts with `#`.

Set the CSV column and the JSON keys under **Advanced** in the web form (JSON keys separated by
commas), or with `--csv-column` and `--json-key` (once per key) on the command line. For example,
with the JSON keys `ips` and `domains`, ThreatCull reads every value in both lists from this file:

```json
{"ips": ["198.51.100.7"], "domains": ["example.org"], "updated": "2026-12-01"}
```

## Private feeds

ThreatCull has no field for an authentication header. A private feed works in one of two ways:

- **A local file.** Download the list yourself, for example from a script, and add it as a
  [local file](#local-files).
- **Access in the URL.** Put a key in the query string, if the publisher supports that, or a user
  name and password in the URL (`https://user:password@example.com/list.txt`), which ThreatCull
  sends as basic authentication.

Output headers leave out the user name, password and query string. The Sources page shows the
host as the link text, but the link itself, the configuration export and `GET /api/v1/sources`
carry the full URL. Keep exported configuration files private.
