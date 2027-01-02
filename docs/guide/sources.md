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

Lists share a family and count once in the confidence score when they come from the same upstream,
one is built from another, or they carry nearly the same entries. When two other
lists turn out to be nearly the same, the Sources page asks whether to count them as one. See [Lists that count as one](scoring.md#lists-that-count-as-one).

### Keeping it up to date

New Sources and corrections reach you between releases:

- **Web UI:** Sources page, **Catalog** card, **Check for updates**.
- **CLI:** `threatcull catalog update`, and `threatcull catalog show` for the revision in use.
  [How it behaves](how-it-behaves.md) shows how to run a command in Docker.
- **No internet access:** upload a newer `catalog.yaml` on the same card, or run
  `threatcull catalog update --file catalog.yaml`.

An update adds new Sources **disabled**, refreshes the details of existing ones and disables
Sources the Catalog no longer lists. The Sources page offers no Enable for a Source the Catalog
dropped: the next Catalog sync would disable it again. To keep using its feed, add it as your own
list. ThreatCull keeps the update across restarts and uses whichever
Catalog has the higher revision: the saved update or the one in a newer release.

To suggest a Source for the Catalog, see [Suggest a Source](../CATALOG.md#suggest-a-source).

## Your own Sources

Add a custom Source on the **Sources** page with **Add your own list**, or on the command line.
In Docker, put `docker exec threatcull` in front of each `threatcull` command shown here:

```bash
threatcull sources add-custom --name "My blocklist" --url https://example.com/list.txt --kind ip
threatcull sources enable custom-my-blocklist
```

The web form enables the Source when it adds it. The command adds it disabled, and prints the
command that enables it. ThreatCull fetches a custom Source every 60 minutes. A custom
Source counts separately in the score until you count it as one with another list.
Add `--allowlist` to make it an allowlist Source, and `--category` to file a blocklist under
another category (the default is `malicious`).

The URL starts with `https://`, `http://` or `file://`. It may name a server on your own network; see
[Addresses a list can reach](security.md#addresses-a-list-can-reach).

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

Some feeds need an account: the publisher gives you a key, and each download must send it. Give
the custom Source a key, and ThreatCull sends it with each Fetch of that Source.

### Add a key

On the **Sources** page, click **Add your own list**, then **Advanced**, and fill in **Key**:

- **Send the key as**: **Header** or **Query parameter**, whichever the publisher's documentation
  asks for.
- **Header or parameter name**: for example `Auth-Key`, `X-API-Key`, `Authorization` or `apikey`.
- **Key**: the key itself. For `Authorization: Bearer <key>`, enter `Authorization` as the name
  and `Bearer <key>` as the key.

Enter the URL without the key. For a query parameter, ThreatCull adds `name=<key>` to the URL at
each download, and refuses a URL that already has a parameter with that name.

To add a key to a custom Source you added earlier, open **No key** under its Feed link. The
same place replaces the key, or removes it once you tick **Confirm**. After you save a key, the page shows only how ThreatCull
sends it and, for a key of 16 characters or more, its last 4 characters.

On the command line, the key comes from a prompt, or from one line of standard input with
`--key-stdin`. No option takes the key itself, so it stays out of `ps` and the shell history. In
Docker, use `docker exec -it threatcull threatcull ...` for the prompt, and `docker exec -i` when
you pipe the key in:

```bash
threatcull sources add-custom --name "Vendor feed" --url https://feeds.example/ips.txt \
  --kind ip --key-header Auth-Key
printf '%s\n' "$VENDOR_KEY" | threatcull sources set-key custom-vendor-feed \
  --query apikey --key-stdin
threatcull sources remove-key custom-vendor-feed
```

`threatcull sources list` marks Sources that have a key. Catalog Sources take no key, and a
Catalog update never changes a custom Source: Catalog ids can't start with `custom-`.

ThreatCull refuses a header that would change how the request works: `Host`, `Content-Length`,
`Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Cookie`,
`User-Agent`, and the `If-None-Match` and `If-Modified-Since` headers it sets itself. A key with
a line break or another control character is refused too, and so is a key shorter than 8
characters. A key sent in a header must be ASCII text.

### Where the key goes, and where it never appears

- ThreatCull sends the key only to the scheme, host and port of the Source's URL. When the feed
  redirects somewhere else, ThreatCull follows the redirect without the key. When the new
  location still carries the key anywhere in its URL, ThreatCull stops and the Fetch fails. Use
  an `https://` URL: a redirect from `http://` to `https://` counts as another place, and loses
  the key. With an `http://` URL the key travels unencrypted; ThreatCull saves it and warns.
- A Source with a key keeps its scheme, host and port. ThreatCull refuses a configuration import
  that points it elsewhere: remove the key first, then change the URL.
- A 401 or 403 answer to a request that carried the key fails the Fetch with "the Source
  refused its key". Check the key, or
  replace it.
- The key never appears on the web pages, in Run errors, in the logs, in Outputs, in
  `GET /api/v1/sources` or in the configuration export. The export says that the Source needs a
  key and how ThreatCull sends it. An import never changes a key already stored. Imported into
  another install, the Source stays disabled until you add its key there.
- ThreatCull stores the key in its database on the data volume, readable by whoever can read the
  volume or a full database backup. See [Security](security.md#source-keys).

ThreatCull sends the key with a GET request. APIs that need a POST body or paging, such as the
abuse.ch APIs, don't fit a Source. For those, use a local file.

### Without a key

Two other ways remain:

- **A local file.** Download the list yourself, for example from a script, and add it as a
  [local file](#local-files).
- **Access in the URL.** Put a user name and password in the URL
  (`https://user:password@example.com/list.txt`), which ThreatCull sends as basic
  authentication.

Output headers leave out the user name, password and query string. A URL with access in it
appears in full in the Sources page link, the configuration export and `GET /api/v1/sources`, so
prefer a key, and keep exported configuration files private.
