# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Releases are tagged `vX.Y.Z`
and published as `ghcr.io/spydisec/threatcull` for linux/amd64 and linux/arm64.

## [Unreleased]

## [2.12.0] - 2027-01-02

Lists that fit your firewall, and a check on where a list can lead ThreatCull. The upgrade needs no
action from you, and your feed URLs stay the same.

### Added

- **Change an Output's cap on the Outputs page.** Open **Token and limits**, the new name of **Token and
  minimum**, and enter it under **Max entries**. The feed URL stays the same.
- **A `plain-no-comments` format** for IP and domain Outputs: one entry per line and no comment lines,
  for firewalls that refuse them. ThreatCull 2.11 can't read an Output in this format, so restore a
  backup from before the upgrade if you go back.
- The guide says how to [use an Output with a firewall](docs/guide/outputs.md#use-it-with-a-firewall).

### Changed

- The **Enable** and **Disable** buttons on the Sources page have the size of the other row buttons.
- A Run in progress and **my network** entries show in blue. Amber now means something needs a look.

### Fixed

- A device given an Output's **Download** link gets a message that says to use the feed URL, where it got
  the login page.
- An opened entry in the Runs history stays open when a Run finishes.
- **Add and enable** opens **Advanced** when a field in there has a mistake, so you see what to fix.
- A Pipeline settings error about two fields marks both.
- Too long an Output name gets a short message with the limit, and a refused API token name stays
  in its field.

### Security

- **A Catalog list can't reach private addresses,** and a public site can't redirect ThreatCull to one.
  Lists you add yourself may still name a server on your own network. See
  [Addresses a list can reach](docs/guide/security.md#addresses-a-list-can-reach).

## [2.11.1] - 2027-01-02

Follow-ups to the new web UI. The upgrade needs no action from you.

### Changed

- 📏 **The dashboard's bars on phones and narrow windows are to scale.** Only the smallest ones are
  drawn wider, so you can still see them.

### Fixed

- ⏳ **The Sources page marks a Stale Source,** as the dashboard does, where it said "ok". You can also
  filter the table by Stale.
- 📈 A trend with one number shows it as a dot.
- 🧾 A CSV feed keeps each entry on one line, also when a Source's name has a line break.
- 🔀 The dashboard's picture keeps the right kind for a list that changed its kind since the last
  Compile.

## [2.11.0] - 2027-01-02

A new look for the web UI. Your data, settings, feed URLs, API and command line stay the same, and
there is nothing to do after the upgrade.

### Changed

- 🎨 **Every page of the web UI has a new layout,** in light and dark, from phone to wide screen.
- 📊 **The dashboard shows how lists become Outputs.** One picture follows the entries from your
  enabled Sources, through the duplicates and the allowlist, to the domains
  and IPs left to block. The category chart, the cleanup funnel and the download links box are gone.
- 📋 **Sources and Outputs open with your own lists.** A button opens the form for adding one, and
  disabled Sources stay folded until you open them or a search finds a match there.
- 🔑 **Rotating a Feed Token and setting a minimum number of lists** moved under **Token and minimum**
  on each Output.
- 📈 **Runs shows progress while it fetches,** what each Fetch added and removed, and a Run's errors
  without opening anything. A list that did not change reads "unchanged"; the API still returns
  `not_modified`.
- ⚙️ **Settings groups the pipeline values** into Scoring and Safety.
- 📦 Updated Python base images, with security fixes for SQLite, and updated dependencies.

### Fixed

- 🕒 **The dashboard's "Fetched" time is the last download,** also when the list had not changed.
- 🔄 **Browsers load the new styles and scripts right after an upgrade,** not their saved copies.
- 🔎 **Lookup counts an Output as published only when its feed holds the value.** It reads the files
  your devices download, so a cap, a blocked Compile or a change since the last Compile no longer
  gives a wrong answer. It also says what the next Compile adds or removes.
- 🚨 **The dashboard says when a run crashed.** Its badge no longer reads "Pipeline healthy" then.
- 🧾 **A Max entries value too large to store is a form error** and no longer a server error page.
- 📐 **Long notes, feed URLs and lookup values no longer push buttons off the screen.**

## [2.10.1] - 2026-12-24

Fixes allowlists that lose their entries when their downloads keep failing. Upgrading is
recommended if you use allowlist Sources; nothing else to do.

### Fixed

- 🛡️ **An allowlist that keeps failing to download still protects its entries.** ThreatCull deleted
  them once the last successful download was older than `retention_days` (30 by default), so an
  Output could then publish addresses or domains the allowlist covers.

### Changed

- 📦 Updated Python base images.

## [2.10.0] - 2026-12-24

Near-identical lists can count once in the score, and an Output can require a minimum number of
lists. **`ip-high` can shrink after this upgrade,** because some Catalog lists now count once
together. The first start runs migration 15, which adds one small table and two columns. As with any
upgrade, take a backup first: `docker compose run --rm threatcull backup create`.

### Added

- 🔎 **ThreatCull asks when two lists are nearly the same.** When 90% or more of a list is already in
  another one, the Sources page asks whether to count them as one. The answer applies from the next
  Compile, can be changed later and travels with a configuration export (`source_pairs`).
- 🎚️ **A minimum number of lists per Output.** "In at least N lists" works together with the
  Output's tier. Set it on a new Output or change it on an existing one; the feed URL and Feed Token
  stay the same. The Outputs page says when an Output needs more lists than you have.
- 📊 **Closest match in the Source overlap card.** The dashboard names the Source that shares the
  most of each list's entries.
- 💬 **Lookup explains a reduced score,** on the page, in the CLI and as `counted_as_one` in
  `GET /api/v1/lookup`: "In 3 lists, counted as 2: List A and List B count as one".

### Changed

- 🧮 **Catalog revision 10 counts more related lists once.** The HaGeZi IP list counts together with
  IPsum, because it holds most of IPsum's entries. The SiberKapan phishing domains and the scam list
  `durablenapkin-scam` count together with the HaGeZi domain list, which uses both as inputs. The
  revision needs ThreatCull 2.10.0; older versions keep the Catalog they have.
- 🛡️ **The shrink check skips an Output once when its scores change on purpose:** at the first
  Compile after this upgrade, after lists are counted as one, and after its minimum changes. The
  Stale Source check still applies.

### Fixed

- 🛡️ **Disabling a Source that never downloaded keeps the shrink check on.** It used to skip the
  check for one Compile, so a drop in another Source could be published.

## [2.9.3] - 2026-12-23

Updated base images with security fixes, and dependency updates. Upgrading is recommended; nothing
else to do.

### Security

- 🔐 **Security fixes in the base image.** The Docker Hardened Images `python:3.15` and
  `python:3.15-dev` bases move to new digests with fixed `libc6`, `libexpat1`, `libsqlite3-0`,
  `openssl` and `ncurses` packages, some of them for high-severity vulnerabilities (#239).

### Changed

- 📦 **Dependency updates.** FastAPI goes to 0.168.0 (#237, #243), `uvicorn` to 0.56.0 (#243) and
  Chart.js to 4.6.3 (#240).

## [2.9.2] - 2026-12-08

UI fixes from a browser audit of every page (#229). No migration. The allowlist page, the API
and the CLI now refuse a value that is already on the allowlist instead of replacing its note.
Rotate token and Remove key now ask for a confirm tick.

### Changed

- ✋ **The API and CLI refuse a value already on the allowlist,** like the allowlist page.
  `POST /api/v1/allowlist` answers `400` and `threatcull allow add` exits `1`, and the entry
  keeps its note and My network flag. To change those, remove the entry and add it again. A
  config import also keeps an existing entry's note, and can only add its My network flag.

### Fixed

- 🚦 **Enabling a Source follows the same rules everywhere.** The CLI, the API and a config
  import no longer enable a Source the Catalog dropped, or a custom Source still waiting for its
  key: the API answers `409`, the CLI exits `1` and the import lists it as skipped. Disabling a
  dropped Source keeps its reason, and the Sources page hides Enable until the key is added.
  `threatcull sources list` marks each Source that waits for a key.
- 🔐 **`threatcull fetch` and `compile` refuse to run next to `serve`,** as `run` does, so a
  manual Compile can't write the same Output files as a scheduled one. Use Run now or Force
  Compile on the Runs page while ThreatCull runs.
- 🏠 **A config import keeps My network.** An allowlist entry that is already listed gets the
  My network flag from the file, and keeps its note.
- 🧩 **A custom Source is checked the same way on every path.** The CLI refuses a blank name, and
  a config import files an allowlist Source as infrastructure, as the web form does.
- 💬 **Clearer import and API answers.** A config import that skips an Output names the ways to
  replace it, since the Outputs page can't edit one. `POST /api/v1/allowlist/detect` with
  `public_ip=true` returns `public_ip`, or `null` when the lookup failed.
- 🖥️ **Pages update when a run finishes.** The Runs page swaps in its History, last-run block
  and Force Compile card, and the Dashboard refreshes its header and tiles, without a reload.
  The Force Compile card stays closed while a run is going and says when nothing is blocked.
- 📊 **The Dashboard shows what devices are served.** After a Compile the Shrink Guard blocked,
  the tiles, funnel, Output changes and trend keep the last published numbers. The 24h trend
  now plots domains, and an unchanged Fetch no longer hides the change before it.
- 🔒 **An expired session shows a notice.** The Dashboard refresh no longer puts the login page
  inside the app, and a form sent after the session ended says to log in again.
- 🧾 **Rejected forms keep what you typed.** Adding a custom Source, creating an Output and
  adding to the allowlist keep their fields after an error and show the error next to the
  form, in plain words.
- 🔑 **Source keys.** A custom Source without a key shows a quiet "No key" instead of "Add a
  key". Saving the key of a Source that needs one says it is still disabled, and the form
  starts with how the key is sent. Remove key asks for confirmation.
- 📚 **Catalog Sources.** A Source removed from the Catalog no longer offers Enable, which the
  next Catalog update would undo, and the Catalog update message names the Sources it changed.
- 🔎 **Lookup** names only published Outputs and marks sightings from disabled Sources and
  allowlist Sources as such.
- 🔁 **Outputs.** Rotate token asks for confirmation, a refresh after creating an Output no
  longer shows an error, and the table shows each Output's categories.
- ✅ **Your allowlist.** The web form refuses a value that is already on the allowlist instead of
  wiping its note and My network flag. Detect no longer claims every address is allowlisted
  after a failed or empty lookup, and adding one candidate keeps the rest.
- ⚙️ **Settings.** A refresh after creating an API token or importing a file no longer posts
  it again, pages that show a new Feed Token are not cached, and Pipeline errors point at the
  field.
- ♿ **Accessibility and layout.** Tables no longer push phone-width pages sideways, tags and
  change values meet WCAG AA contrast, auto-refresh keeps keyboard focus, errors are
  announced, and unknown pages get a proper page instead of raw JSON. The app now has a
  favicon.

### Documentation

- 📝 **The guide matches the code.** It names the Pipeline card for settings, the API's `422` and
  `400` answers, the `indicators` array in JSON Outputs, the Docker forms of `allow detect` and
  other commands, and when a new install prints Feed Tokens. New sections cover password resets,
  login limits, blocked Compiles, the empty `domains-ads` Output and a Commands page.

## [2.9.1] - 2026-12-08

Two fixes. The first start after this upgrade runs migration 14, which adds one small table. As
with any upgrade, take a backup first: `docker compose run --rm threatcull backup create`.

### Fixed

- 🔑 **A password reset ends a login that was still being checked.** A login with the old
  password that was still in its Argon2 check when the reset happened got a session tied to
  the new password, so the reset did not end it. A login also no longer overwrites a reset
  that lands during that check with a rehash of the old password (#225).
- 🔐 **An export keeps the key entry of a Source still waiting for its key.** After an import
  left a custom Source disabled until you add its key, exporting that install dropped the
  Source's `key` entry. The next import then made it an ordinary disabled Source that fetched
  without its key once enabled. Migration 14 stores how the key is sent, never the key, until
  you add it (#224).

## [2.9.0] - 2026-12-07

Keys for custom Sources, a Pipeline settings form, and the guide on the ThreatCull website. The
first start after this upgrade runs migration 13, which adds one table and takes a moment. As
with any upgrade, take a backup first: `docker compose run --rm threatcull backup create`.

### Added

- 🔐 **Custom Sources can send a key.** For a feed that needs an account, a custom Source now
  carries a key that ThreatCull sends with each Fetch, as a request header (`Auth-Key`,
  `Authorization: Bearer <key>`) or as a query parameter. Add it under **Advanced** in **Add your
  own list**, under **Add a key** on an existing custom Source, or with
  `threatcull sources add-custom --key-header` / `--key-query` and `threatcull sources set-key`,
  which read the key from a prompt or from stdin. After you save it, ThreatCull never shows the
  key again: pages, the API, logs, Run errors, Outputs and the configuration export leave it out.
  ThreatCull sends the key only to the Source's own scheme, host and port, never across a
  redirect to another site, and a 401 or 403 says the Source refused the key. A full database
  backup holds the key. Catalog Sources, POST APIs and paged APIs such as abuse.ch's take no key
  for now (#116, #220). Migration 13 adds the `source_keys` table. ThreatCull warns when a key
  goes to an `http://` URL, where it travels unencrypted, and refuses to change a keyed Source's
  URL to another scheme, host or port on import until you remove the key. Catalog ids can't
  start with `custom-`, so a Catalog file for `threatcull --catalog <file> serve` that uses such
  an id now stops ThreatCull at start-up.

  Upgrading: a key you put in a Source URL before this release stays where it already is: in
  the stored URL, in old Run errors, in configuration files you exported, and in Output headers
  if it sat in the URL's path (headers already leave out the query string and user info). Move
  it into a key: change the URL to the one without the key (a configuration import, or add the
  Source again), then add the key. From then on the Source's URL is the one without the key.
  Rotate the key at the publisher if old Run errors or exports may have been seen.

- 🎚️ **Change the Pipeline settings on the Settings page.** The **Pipeline** card is now a form
  for the active window, retention, Stale and frozen limits, the Confidence Tier thresholds and
  the Shrink Guard limits. The form takes the Shrink Guard limits as whole percentages, 1 to 99,
  while an import accepts any value above 0 and below 1. It saves the fields you change and
  leaves the others alone, keeps what you entered when it refuses a value, and starts no Compile:
  the next Compile uses the new values. A configuration import still changes them too (#219).

### Changed

- 📝 **A shorter README.** It keeps the overview, screenshots, Quick start and development notes.
  Sizing, upgrades, backups, the API and the rest of the guide are on the
  [ThreatCull website](https://threatcull.com/docs/), built from `docs/guide/` (#211, #212, #218).

### Fixed

- 🐛 **Settings explains the active window correctly.** The help text said an indicator counts
  while a Source listed it within the window. The window applies to the Source's latest
  successful Fetch, and an indicator the Source drops stops counting at the next Fetch. The
  Sizing and API links on the page now open the guide on the ThreatCull website (#218).

### Removed

- 🗑️ **BlackHole TODAY IPs leaves the Catalog (revision 9).** The maintainer asked to drop
  `blackhole-today-ips`. It was off by default. Use **Check for updates** on the Sources page:
  ThreatCull disables it on an existing install and marks it removed from the Catalog (#203).

## [2.8.2] - 2026-12-04

Fixes and internal cleanup. No database change: upgrade by pulling the new image.

### Fixed

- 🔢 **The CLI refuses a negative CSV column.** `threatcull sources add-custom --csv-column -1`
  saved a custom Source that read the last column of each row. The CLI now prints an error, as
  the web form already did (#192).
- 🔄 **A Catalog update that changes how a Source parses fetches it again.** ThreatCull kept the
  old `ETag`, so the next Fetch could get "not modified" and keep the Indicators parsed the old
  way. Custom Sources already worked this way (#200).
- 📏 **An oversized Catalog file is refused.** A file just over 1 MiB that started with a UTF-8
  byte order mark was cut short and applied. The Sources page upload and
  `catalog update --file` now refuse it (#200).

### Changed

- 🧱 **Internal cleanup with no change in behaviour.** Each rule the CLI, the web UI and the
  pipeline share now has one owner: Source status, the Fetch and Compile pipeline, Output selection
  and formats, setting bounds, Run records, the login session and the web app's shared objects. The
  web routes are split into one module per page (#192 to #199).
- 📋 **The Settings routes log under a new name.** Their log lines now come from
  `threatcull.web.routes.settings` instead of `threatcull.web.routes.pages`. A log filter on the old
  name needs updating (#199).

## [2.8.1] - 2026-12-04

Fixes and internal cleanup. No database change: upgrade by pulling the new image.

### Security

- 🛡️ **The web server refuses a request body over about 1 MiB.** FastAPI read a form body before
  the login and CSRF checks ran, so an anonymous client could make ThreatCull write any amount to
  disk. A request that declares or sends more than 1 MiB plus 64 KiB now gets a 413. Uploads keep
  their own 1 MiB limit and message (#182).

### Fixed

- 🆔 **A taken id is an error, not a traceback.** Adding a custom Source with an id that is already
  used printed a raw SQLite error. The CLI and the web UI now say the id is taken (#181).
- 📝 **A comma in an allowlist note no longer turns the line into CSV.** A text line such as
  `1.2.3.4 # office, Sydney` now imports as an address with a note (#181).
- 🔐 **A busy server no longer uses up a login attempt.** A login refused because the server was
  busy counted towards the five failed attempts (#181).
- 📊 **The dashboard legend shows your Tier thresholds.** It always said "three or more" (#181).
- 🔄 **Changing how a custom Source parses fetches it again.** ThreatCull kept the old `ETag`, so the
  next Fetch could get "not modified" and skip parsing with the new settings (#181).
- 🗂️ **A Source that comes back to the Catalog loses "Removed from the Catalog".** (#181)
- 🌐 **CSV and JSON Sources reject an HTML page.** An error or login page served instead of the list
  now fails the Fetch, as it already did for the other formats and the health check (#181).
- 🏷️ **A Catalog may require a version written as `v1.3`.** ThreatCull read it as 0.0.0 (#188).
- 💾 **A Catalog update survives a power cut.** ThreatCull now syncs `catalog.yaml` to disk before
  and after it replaces the old file, so a crash leaves the old Catalog or the new one (#188).

### Changed

- 🐳 **New base images.** The image builds on the current Docker Hardened Python 3.15 images (#189),
  with FastAPI 0.165, Pydantic 2.14.4 and other patch updates (#179, #180).
- 📖 **`--catalog` help says it changes stored state.** Each command that opens the database syncs
  the stored Source list from that file (#188).
- 🧱 **Internal cleanup with no change in behaviour.** Each piece of shared knowledge (the data
  directory layout, how Sightings are stored, the rules the CLI and web UI share, the Shrink Guard
  and the download handling) now lives in one module (#183 to #188).

## [2.8.0] - 2026-11-28

A faster, smaller ThreatCull on large lists.

**The database changes format at the first start after this upgrade (migration 12).** An older
ThreatCull can't open the database afterwards.

### Upgrading

1. Before you upgrade, take a full backup: `docker compose run --rm threatcull backup create`.
2. Pull the new image and start it. The migration takes a while on a large database, so let the
   first start finish.
3. Stop ThreatCull and run `docker compose run --rm threatcull db compact` once to get the freed
   disk space back.

### Added

- 🧹 **`threatcull db compact` gives freed disk space back.** The database file never shrank after
  ThreatCull deleted entries. Stop ThreatCull and run `docker compose run --rm threatcull db
  compact`: it rewrites the file without the unused space and needs room for a second copy while it
  runs. Run it once after this upgrade, because migration 12 leaves the old table's space in the
  file.

### Changed

- 🗜️ **Sightings take less space, and an unchanged Fetch writes almost nothing.** ThreatCull now
  stores each Sighting as a few numbers. A Fetch that finds its list unchanged used to rewrite every
  Sighting of that Source; it now updates one row. Database migration 12 rewrites the sightings
  table at the first start after the upgrade.
- 📉 **The write-ahead log is emptied after each Compile.** SQLite kept the log file at its largest
  size ever; ThreatCull now folds it into the database when a Compile ends.
- ⏱️ **No Compile after a Fetch that changed nothing.** ThreatCull started a Compile two minutes
  after every Fetch, including one that found its list unchanged. It now starts one only when a
  list changed or a Stale Source came back. The hourly Compile still runs.
- 🚀 **Faster Compiles.** The Compile counts its dashboard stats in the database and writes plain,
  hosts, AdGuard and RPZ Outputs in batches, instead of handling each Indicator in Python. The
  Output files are the same, byte for byte.

### Fixed

- 🐢 **Settings opens fast on a large database.** The Storage card counted every Sighting each time
  the page opened, which was slow on a large database and slowest right after a restart. ThreatCull
  now counts once per Compile, and the card shows that number as "Sightings at the last Compile".
  Until the first Compile after the upgrade, the card says the next Compile counts them.

## [2.7.3] - 2026-11-28

**After this update your domain feeds may be empty until you enable a domain Source.** Ten Sources
that stopped updating leave the Catalog, including the two domain blocklists that were on by
default. The feed URLs keep answering, so a DNS filter stops blocking those domains without an
error: enable a domain Source on the Sources page, for example `phishing-army-extended`. This
release also adds API tokens to the web UI and fixes the web UI on phones. Use **Check for
updates** on the Sources page to get Catalog revision 8 on an existing install.

### Added

- 🔑 **API tokens on Settings.** The new **API tokens** card lists every token with its user,
  creation time and last use, creates a token for the logged-in user and revokes one of that user's
  tokens after a confirm tick. ThreatCull shows a new token once. Before, tokens needed the command line inside the
  container, which left installs without a shell on the host (Portainer, for example) with no way to
  create one. The JSON API still can't create or revoke tokens.

### Fixed

- 📱 **Row actions are reachable on a phone.** On a narrow screen, Sources, Outputs, Runs, the
  allowlist and the dashboard's download links show each row as a block. Before, Enable, Disable
  and Rotate token sat off screen and needed a sideways scroll.
- 🧾 **The Runs history shows Status and Counts again.** Long timings pushed both columns off
  screen on a desktop. Status now sits next to the Source and the timings wrap.
- ♿ **A skip link and clearer form fields.** Every page starts with a "Skip to content" link, and
  empty text fields have a visible border instead of a grey fill.

### Changed

- 🛡️ **Phishing Army (extended) is on by default for new installs (Catalog revision 8).** Revision 7
  left no domain blocklist enabled by default. An existing install keeps its own choices: a Catalog
  update or an image upgrade never enables a Source, so enable `phishing-army-extended` on the
  Sources page if your domain Outputs are empty.
- 🎨 **One set of buttons, headings and notices across the web UI.** Enable is an outlined button,
  the dashboard's card titles and tables match the other pages, and its banner is titled
  Dashboard. The "token is shown once" notice uses the warning colour.

### Removed

- 🗑️ **Ten Sources that stopped updating leave the Catalog (revision 7).** The six Block List
  Project lists (`blocklistproject-ads`, `-tracking`, `-malware`, `-phishing`, `-ransomware` and
  `-scam`) last changed in July 2026, `botvrij-ip-dst` in February 2026, `adaway-hosts` in
  December 2025, `stamparm-blackbook` in June 2025 and `digitalside-domains` in October 2024.
  `blocklistproject-ads` and `blocklistproject-phishing` were enabled by default until now.
  ThreatCull disables these Sources on an existing install after **Check for updates**, or at the
  first start of this release, and their entries leave the Outputs at the next Compile. **If they
  were your only domain Sources, your domain Outputs become empty** and the feed URLs keep
  answering, so your DNS filter stops blocking those domains without an error: enable another
  domain Source on the Sources page. To keep using a removed list, add it again as a custom Source
  with the same URL. Re-enabling it on the Sources page lasts only until the next restart. The
  Catalog has no ads and tracking Source left.

## [2.7.2] - 2026-11-23

A rebuilt image that fixes two high-severity glibc vulnerabilities, and three new Catalog Sources.
Nothing to do when upgrading. Use **Check for updates** on the Sources page to get Catalog revision 6
on an existing install.

### Security

- 🔐 **The image's base fixes 14 glibc vulnerabilities**, two of them rated high (CVE-2026-19499
  and CVE-2026-5435). The image builds on newer digests of the Docker Hardened Images
  `python:3.15` base, which ship `libc6` 2.41-12+deb13u5, and with uv 0.13.9.

### Added

- 🆕 **Three new Catalog Sources (revision 6)**, all disabled until you enable them: StopForumSpam
  IPs (`stopforumspam-ips-7d`), BotScout bot IPs (`botscout-7d`) and CyberCrime Tracker C2 IPs
  (`cybercrime-tracker`). ThreatCull downloads them from the daily FireHOL mirror, because the
  publishers offer no plain list. Use **Check for updates** on the Sources page to get them on an
  existing install.

## [2.7.1] - 2026-11-16

Dependency and base image updates, with one security fix. Nothing to do when upgrading.

### Security

- 🔐 **`opentelemetry-api` 1.45.2 fixes a denial of service** (GHSA-mf5v-w3w3-f6cg). FastAPI
  installs `opentelemetry-api`, and 1.45.1 parsed the `traceparent` header in quadratic time.

### Changed

- 📦 **Dependency and base image updates.** FastAPI goes to 0.163.1, Starlette to 1.10.0, Pydantic
  to 2.14.3 and python-multipart to 0.0.33. The image builds with uv 0.13.8 on newer digests of the
  Docker Hardened Images `python:3.15` base.

## [2.7.0] - 2026-11-02

Backups that bring an install back with the same feed URLs, and an optional full database backup.
After upgrading, export your configuration so your backup has the new fields. If a `cron` job runs
`threatcull run` next to `serve`, remove it: `serve` runs its own schedule, and `run` now refuses to
start beside it.

### Added

- 💾 **Configuration and full backups.** The configuration export now carries Feed Token and API
  token hashes (still no passwords or raw tokens). `threatcull config import --restore-tokens`
  brings them back, so old feed URLs and API tokens keep working on a fresh install. The
  **Restore Feed Tokens from the file** box on Settings restores Feed Tokens only; API tokens are
  restored from the command line. `threatcull backup create` copies the whole database while
  ThreatCull runs, and `threatcull backup restore` replaces it with a checked backup file while
  ThreatCull is stopped, keeping a safety copy. See the README's "Back up and restore". A
  configuration file exported by this version needs this version or newer to import, because older
  versions reject the new fields.

### Changed

- 🔒 **One ThreatCull per data directory.** `serve` and `run` now hold a lock on the data directory.
  A second `serve`, or `threatcull run` while `serve` runs (for example from `cron`), stops with
  "ThreatCull is running on …: stop it first". Commands also refuse to open the database while a
  `backup restore` is running.

### Documentation

- 📝 **Safer full backups.** The README told you to copy the `threatcull-data` volume for a full
  backup, which can give a corrupt database while ThreatCull runs. It now uses
  `threatcull backup create` and shows how to restore on a new host. The Quick start is numbered
  steps, the README says who ThreatCull is for, and an Air-gapped install section covers offline
  hosts.

## [2.6.0] - 2026-11-02

A weekly Catalog health check, a private `/data` for new volumes, Outputs and upgrades that survive a
power cut, and the abuse.ch Sources leave the Catalog. After upgrading, use **Check for updates** on
the Sources page to get Catalog revision 5.

### Added

- 🩺 **Catalog health check.** A workflow that runs every Monday downloads every Catalog Source
  and keeps one issue listing Sources that stopped working or stopped changing, so a broken Source
  is caught before it ships. The Catalog request bot now also rejects suggested feeds that serve an
  HTML page.
  [#87](https://github.com/spydisec/threatcull/issues/87)

### Fixed

- 🔧 **The image creates `/data` as 0700.** Since 2.1.0 the image created `/data` as 0755, so every
  new Docker volume started readable by other users and ThreatCull logged a warning on each start.
  New volumes now start as 0700. A volume created before this release keeps 0755: run
  `docker compose run --rm --entrypoint python threatcull -c "import os; os.chmod('/data', 0o700)"`
  once to tighten it.
- 🔧 **Outputs and upgrades survive a power cut and a second process.** A Compile now writes each
  Output to disk before it replaces the published file, so a power cut leaves the previous Output or
  the new one, never an empty file. It records the new Output counts together in one transaction.
  Starting a CLI command while the server upgrades the database no longer runs a migration twice.

### Removed

- 🗑️ **abuse.ch Sources leave the Catalog (revision 5).** The abuse.ch
  [terms of use](https://abuse.ch/terms-of-use/) now give access to authenticated users only, for
  not-for-profit use within query limits, so anonymous downloads no longer fit the Catalog. The
  Catalog drops `feodotracker-ipblocklist` (enabled by default until now), `urlhaus-hostfile` and
  `threatfox-hostfile`; the last two already answer HTTP 410. Use **Check for updates** on
  the Sources page: ThreatCull disables all three on an existing install and marks them removed from
  the Catalog. Support for Sources that need an API key is tracked in
  [#116](https://github.com/spydisec/threatcull/issues/116).

### Documentation

- 📝 **Contribution policy.** ThreatCull doesn't accept code pull requests from outside contributors
  for now. Bug reports, feature ideas and Catalog Source suggestions in issues are welcome; describe
  a fix in words and the maintainer implements it. The bug report and feature request forms have
  an optional "Suggested fix" field for that. See
  [CONTRIBUTING.md](CONTRIBUTING.md#contributions-at-the-moment).
- 📝 **Supported platforms.** The README lists where ThreatCull runs: Docker on Linux (amd64 or
  arm64) is supported and tested, and Docker Desktop on Windows or macOS runs the same image but
  isn't tested. 32-bit ARM and Windows without Docker aren't supported. Keep the named data volume
  instead of mounting a Windows folder as `/data`.

## [2.5.2] - 2026-11-02

Security fix for the CA bundle, and the image moves to Python 3.15. Nothing to do when upgrading.

### Security

- 🔐 **`certifi` 2026.10.23 drops the compromised `emSign` roots** (GHSA-6q48-6c7w-9gw2).
  `certifi` 2026.7.22 trusted `emSign` root certificates whose intermediate keys leaked, and
  ThreatCull uses that bundle for every HTTPS feed fetch. Upgrade to stop trusting certificates
  signed with those keys.
- 🔐 **libexpat1 2.9.0 in the base image.** The Docker Hardened Images `python:3.15` base ships
  libexpat1 `2.9.0-1~deb13u1+dhi1`, which fixes the six CVEs that 2.5.1 listed as not reachable, so
  the image scan no longer ignores them.

### Changed

- 📦 **Python 3.15 and dependency updates.** The image runs on the Docker Hardened Images
  `python:3.15` base (Python 3.15.2) and builds with uv 0.13.6. FastAPI goes to 0.162.0 and the web
  UI charts to Chart.js 4.6.1.

## [2.5.1] - 2026-10-19

Updated base images and dependencies. Nothing to do when upgrading.

### Changed

- 📦 **Dependency updates.** The Docker Hardened Images `python:3.14` and `python:3.14-dev` bases move
  to new digests, the image builds with uv 0.13.1, and FastAPI goes to 0.143.0 and `pydantic` to
  2.14.1.

### Security

- 🔐 **libexpat1 CVEs in the base image are not reachable.** The `python:3.14` base still ships
  libexpat1 `2.8.3-1~deb13u1+dhi5`, which has CVE-2026-66046, CVE-2026-77214, CVE-2026-93990,
  CVE-2026-76956, CVE-2026-76957 and CVE-2026-102633, fixed in `2.9.0-1~deb13u1`. Expat parses XML
  and ThreatCull parses none, so the image scan ignores these CVEs until a Docker Hardened Images
  digest ships the fix.

## [2.5.0] - 2026-10-11

ThreatCull now warns about Sources whose list stopped changing, and the Catalog gains eight Sources.
Nothing to do when upgrading: database migration 11 runs on start and dates each Source's last change
from the newest entry it added. Use **Check for updates** on the Sources page to get Catalog revision 4
on an existing install.

### Added

- 🆕 **Eight new Catalog Sources**, all disabled until you enable them. IP blocklists: Binary
  Defense Artillery ban list (`binarydefense-banlist`), ThreatCluster IPs (`threatcluster-ips`) and
  SiberKapan honeypot IPs (`siberkapan-ips`). Domain blocklists: abuse.ch ThreatFox
  (`threatfox-hostfile`), C2IntelFeeds C2 domains (`c2intelfeeds-domain-30d`), ThreatView
  high-confidence domains (`threatview-domain-high`), ThreatCluster domains
  (`threatcluster-domains`) and SiberKapan phishing domains (`siberkapan-domains`).
- 🧊 **Frozen Sources.** ThreatCull records when each Source's list last gained or lost an entry and
  marks an enabled blocklist Source **frozen** when that is 30 or more days ago
  (`frozen_after_days`). The Sources page shows "changed 4 months ago" for every Source and has a
  Frozen filter, the dashboard counts frozen Sources, `/api/v1/sources` returns `last_changed_at` and
  `frozen`, and `threatcull sources list` prints both. Frozen Sources still count towards scores.
  After the upgrade, the change date starts from the newest entry each Source added.
  [#84](https://github.com/spydisec/threatcull/issues/84)

### Changed

- 👪 **Source Families for C2IntelFeeds and ThreatView.** The IP and domain Sources from each
  publisher now share a Family (`c2intelfeeds`, `threatview`), so together they count once towards
  a Confidence Score.

## [2.4.0] - 2026-10-03

Fetch and Compile are about twice as fast, runs show how long each stage took, and Settings shows
how much disk the database and Outputs use. Nothing to do when upgrading. After the upgrade, the
first Fetch of each Source parses its list in full once.

### Changed

- 🚀 **Faster Fetch and Compile.** Domain validation skips steps that can't change its result, the
  database looks each new entry up once instead of three times, and Outputs read from one sorted
  index instead of sorting once each. Measured with `scripts/bench.py` on 1 million lines: the first
  Fetch went from 45 s to 19 s and a Compile from 29 s to 16 s. What counts as a valid entry is
  unchanged.
- ⏱️ **Run timings per stage.** The run history has a "Took" column with the time each stage took
  (download, parse, apply for a Fetch; prune, score, allowlist, stats, outputs, publish for a
  Compile), and `/api/v1/runs` returns `duration_seconds` and `timings`.
- 💽 **Storage shown.** Settings and the dashboard footer show the size of the database and of the
  Outputs; `/api/v1/status` returns `database_bytes` and `outputs_bytes`.
- 📏 **Sizing guide for any host.** The Sizing section of the README gives measured times, memory and
  database sizes for lists of 0.5 to 3 million lines and advice for small hosts.
  `scripts/bench.py` measures your own host.

## [2.3.1] - 2026-10-03

Fetches keep large lists on disk instead of in memory, so a big Source no longer needs hundreds of
MB of RAM. Nothing to do when upgrading. After the upgrade, the first Fetch of each Source parses
its list in full once.

### Changed

- 💾 **Large downloads go to disk.** A Fetch writes the download to a temporary file on the data
  volume (anything over 8 MB) and parses it line by line, instead of holding the whole list in
  memory twice (as bytes and as text). On a 3 million-line, 49 MB list the peak memory of a Fetch
  fell from 165 MB to 76 MB, and it no longer grows with the list's size. The image sets
  `TMPDIR=/data` so the temporary file stays on the volume.

## [2.3.0] - 2026-10-03

The status line shows what a run is doing, unchanged lists refresh in seconds, and enabling Sources
no longer starts a burst of Fetches. ThreatCull upgrades its database on the first start (new
columns only). After the upgrade, the first Fetch of each Source parses its list in full once;
on a Raspberry Pi with multi-million-line lists, expect that first run to take as long as it did
on a new install.

### Changed

- 📡 **See what a run is doing.** The status line on the dashboard and Runs page names the step
  ("Fetching *Source* (3 of 10)" or "Compiling the Outputs"), how long it has run, how long it
  took last time and what started it (Run now, Force Compile or the schedule). While idle it shows
  the next Fetch and Compile, and it now refreshes every 20 s, so a scheduled run shows up without
  a reload. Outputs that no Compile has written yet say "not published yet" on the Outputs page
  and in the status line, since their feed URLs answer 404 until then. `GET /api/v1/status`
  returns the same information. The elapsed time counts up every second between refreshes.
  [#58](https://github.com/spydisec/threatcull/issues/58)
- ⚡ **Unchanged lists skip parsing.** A Fetch hashes each download and compares it with the list
  it last applied. When nothing changed, ThreatCull refreshes the Source's entries without parsing
  them again, even if the server sends no `ETag` header. A 3 million-line list re-fetched in 5 s
  instead of 4 min in testing. An upgrade, or a change to a Source's URL or format, parses every
  list in full once.
- 🌐 **The first Fetch waits for DNS.** After a restart, the first scheduled Fetch waits up to two
  minutes for the Source's host to resolve, so a server that boots before the router no longer
  records a row of failed Fetches.
- 🗄️ **SQLite tuning.** ThreatCull refreshes the query planner's statistics after each Compile
  (`PRAGMA optimize`) and keeps its temporary tables on disk, so large Compiles don't depend
  on how the Python image's SQLite was built.

- 🐳 **`docker exec` needs no `--data-dir`.** The image sets `THREATCULL_DATA_DIR=/data`, so
  `docker exec threatcull threatcull api-token create <name> --user admin` works as written. It
  also sets `SQLITE_TMPDIR=/data`, so SQLite's temporary files stay on the data volume even when
  `/tmp` is a `tmpfs` mount.
- 🔗 **`feed_path` in `/api/v1/outputs`.** Each Output lists its feed URL path (`/o/<name>`); add
  the Feed Token to get a working URL.
- 📖 **API and sizing docs.** [docs/API.md](docs/API.md) covers every endpoint with curl examples,
  feed URLs and the difference between a feed URL and the Download button. The README has a
  Sizing section with measured numbers and advice for a Raspberry Pi, and `docker-compose.yaml`
  has a commented `mem_limit` example.
- 🗓️ **Enabling a Source no longer starts a Fetch.** A Source enabled in the web UI, the API, the
  CLI or by a Catalog update waits for the regular schedule (at most an hour for its first Fetch),
  so enabling several Sources in a row doesn't start a Fetch and a Compile for each one. Click
  **Run now** to fetch them at once. The Sources page shows when a new Source's first Fetch is
  due. After a restart, ThreatCull still catches up on overdue Sources within minutes.
  [#60](https://github.com/spydisec/threatcull/issues/60)

### Fixed

- 🕒 **New Sources are not Stale.** A Source that has never fetched counted as Stale, so enabling
  several new Sources could push the Stale share over `max_stale_ratio` and block the Compile until
  they had fetched. Only a Source whose last success is older than `stale_after_hours` counts now;
  the dashboard lists new ones as "waiting for first Fetch".
- 🔁 **Re-enabled Sources fill up again.** A Source disabled for longer than the retention period
  lost its entries to pruning, and when it was re-enabled the server's `304 Not Modified` kept it
  empty until the upstream list changed. ThreatCull now notices the missing entries and downloads
  the full list.
- ⏱️ **Runs show how long they took.** Every Fetch and Compile stored its start time as its finish
  time, so the run history and `/api/v1/runs` showed 0 s for every run. ThreatCull now records the
  real finish time. [#59](https://github.com/spydisec/threatcull/issues/59)
- 🧭 **Force Compile no longer hangs the page.** The page waited until the whole Compile finished,
  which takes minutes with large lists. Force Compile now starts in the background like Run now,
  and the run status shows when it ends. [#57](https://github.com/spydisec/threatcull/issues/57)

## [2.2.1] - 2026-10-03

Updated base images with OpenSSL security fixes. Upgrading is recommended; nothing else to do.

### Security

- 🔐 **OpenSSL fixes in the base image.** The Docker Hardened Images `python:3.14` and
  `python:3.14-dev` bases move to new digests that ship OpenSSL `3.5.7-1~deb13u3`, which fixes
  High-severity vulnerabilities in the 2.2.0 image (CVE-2026-54873, CVE-2026-84782, CVE-2026-84784,
  CVE-2026-72897). The image scan finds no High or Critical vulnerabilities again.

### Changed

- 📦 **uv 0.12.22** builds the image (was 0.12.19).

## [2.2.0] - 2026-09-28

The image runs on Python 3.14. Nothing to do when upgrading.

### Changed

- 🐍 **Python 3.14.** The image builds on `dhi.io/python:3.14-dev` and runs on `dhi.io/python:3.14`,
  both still Docker Hardened Images pinned by digest. Building without a Docker account now uses
  `python:3.14-slim` for both build arguments.
- 🔄 **Base images update themselves.** Dependabot now reads the hardened base images and opens a
  pull request when Docker patches them or a new Python release comes out.

## [2.1.0] - 2026-09-28

The image now builds on Docker Hardened Images: no shell or package manager inside, and no known
vulnerabilities in the scan. Nothing to do when upgrading: it still runs as uid 10001, so your
`/data` volume keeps working, and you still pull it from `ghcr.io/spydisec/threatcull`.

### Changed

- 🛡️ **Docker Hardened Images base.** The image builds on `dhi.io/python:3.13` (runtime) and
  `dhi.io/python:3.13-dev` (build): no shell or package manager in the image, near-zero known CVEs,
  signed SBOMs and provenance from Docker. It still runs as uid 10001, so existing `/data` volumes
  keep working, and the image is still published to `ghcr.io/spydisec/threatcull`.
  [#39](https://github.com/spydisec/threatcull/issues/39)

## [2.0.2] - 2026-09-28

A security fix for domain feeds in `csv` or `json` format. Upgrading is recommended; nothing else
to do.

### Security

- 🧱 **Line breaks can't reach Outputs.** A `csv` or `json` feed could list a domain containing a line
  break (for example `"google\n.com\n.zz.zz"`): it passed validation and each part became its own
  line in plain, hosts, AdGuard and RPZ Outputs, which could add broad blocking rules past the
  allowlist. Values with whitespace or control characters inside are now rejected, and the Output
  writer refuses a line break as a last check. Found in an internal security review.

## [2.0.1] - 2026-09-28

A new Catalog Source, owner-only approval for Catalog suggestions, and releases that also work when
made in the GitHub Release UI. Nothing to do when upgrading from 2.0.0.

### Added

- 🆕 **New Catalog Source: BlackHole TODAY IPs.** An IP blocklist (`blackhole-today-ips`) of
  about 7,000 addresses, disabled until you enable it. Installs on 2.0.0 already get it with
  **Check for updates**. [#28](https://github.com/spydisec/threatcull/issues/28)

### Changed

- 🔏 **Only the owner approves Catalog suggestions.** The `approved` label opens the pull request
  only when the repository owner adds it; the bot removes it when others add it. Approval also closes
  the issue.
- 🏷️ **Releases from the GitHub Release UI build the image.** The tag sets the version: when
  `pyproject.toml` still has the previous one, the Release workflow builds the tagged version and
  warns instead of stopping. Without a CHANGELOG.md section the release keeps its own notes.

## [2.0.0] - 2026-09-28

ThreatCull no longer tracks licences: every Source is a public feed, and you decide which ones to
use. The Catalog gets its own page, and Source suggestions are checked automatically.

**Upgrading from 1.x**

| If you | Now |
|---|---|
| Use the `:1` image tag (the 1.x compose file) | Change it to `:2` in your compose file or Portainer stack; `:1` stays on 1.x. |
| Read the Licence or Business use columns on the Sources page | The Feed column links each Source to its list; check the publisher's page. |
| Run `sources enable --acknowledge-restricted` or `sources add-custom --business-use` | Drop the flag; both are gone. |
| Read `licence`, `licence_url`, `licence_class` or `business_use` from `/api/v1/sources` | Those fields are gone. |
| Send `acknowledge_restricted` to `POST /api/v1/sources/{id}` | Send `{"enabled": true}` only; the old field is refused (422). |
| Parse Output headers | Each Source line reads `name \| feed URL`; JSON `attribution` entries carry `name` and `url`. |
| Import a configuration file from 1.x | It still imports; `business_use` is ignored. |
| Stay on 1.x and use **Check for updates** | 1.x refuses the 2.0 Catalog ("needs ThreatCull 2.0.0"). Upgrade the image. |

### Added

- 📖 **Catalog page.** [docs/CATALOG.md](docs/CATALOG.md) lists every Source with its category,
  feed and default, explains Catalog updates, and says which Sources are wanted and how to suggest
  one. The tables are generated from `catalog.yaml` (`make catalog-docs`).
- 🤖 **Checked Catalog suggestions.** The "Add a Source to the Catalog" issue form asks for
  everything a Source needs. A bot downloads the feed, counts the entries ThreatCull would keep,
  looks for duplicates, and comments with the result. The `approved` label from a maintainer opens
  the pull request that adds the Source.

### Removed

- 🧹 **Licence data.** The Catalog, the database, the Sources page, the API, the CLI and
  configuration files no longer carry a licence, licence link, licence class or business use, and
  enabling a Source never asks for an acknowledgement. The Sources page shows a Feed link instead.
  Output headers still name every contributing Source, with its feed URL.

## [1.4.0] - 2026-09-26

The web UI can show times in your own timezone, and the README shows what ThreatCull looks like.

**Upgrading from 1.3.x**

| If you | Now |
|---|---|
| Want times in your own timezone | Set `TZ` to an IANA name such as `Australia/Melbourne` in `docker-compose.yaml`. |
| Leave `TZ` unset | Nothing changes. Times stay in UTC. |

### Added

- 🕒 **Local times in the web UI.** Set `TZ` to an IANA timezone name such as `Australia/Melbourne`
  and the web UI shows every time in that zone, with its abbreviation (`AEST`). Hovering a time
  shows its UTC value. ThreatCull still stores and schedules in UTC, and `serve` refuses to start on a
  name it does not know. Unset `TZ` keeps UTC.
- 🖼️ **README screenshots and settings table.** The README shows the dashboard, Sources and lookup
  pages in light and dark themes, and lists every environment variable, `TZ` included.

## [1.3.0] - 2026-09-26

The Catalog of Sources can now be updated between releases, and the container image is scanned for
known vulnerabilities on every change.

**Upgrading from 1.2.x**

| If you | Now |
|---|---|
| Run the image with `docker compose pull && docker compose up -d` | Nothing else to do. The Sources page gains a Catalog card. |
| Keep your own copy of `docker-compose.yaml` | Optionally add `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]` from the new file. |

### Added

- 📚 **Catalog updates between releases.** **Check for updates** on the Sources page, or
  `threatcull catalog update`, downloads the newest Catalog from this repository. Installs without
  internet access upload a `catalog.yaml` or run `threatcull catalog update --file`. New Sources
  arrive disabled, existing ones get their corrected details, and Sources the Catalog no longer
  lists are disabled. The update survives restarts, and a release with a newer Catalog takes over
  from it. `threatcull catalog show` prints the revision in use.
  [#1](https://github.com/spydisec/threatcull/issues/1)
- 🔎 **Image vulnerability scanning.** Every pull request scans the image with Grype and fails on a
  high or critical CVE that has a fix. A weekly job scans the published `:latest` image.
- 🤝 **Security policy, contributing guide and issue forms.** Report vulnerabilities privately
  through GitHub. The issue forms cover bugs, feature requests and new Catalog Sources.

### Changed

- 🐧 **Debian 13 base image.** The image moves from `python:3.13-slim-bookworm` to
  `python:3.13-slim-trixie`.
- 🔐 **Hardened compose file.** `docker-compose.yaml` drops all Linux capabilities and blocks
  privilege escalation. ThreatCull runs as a non-root user on an unprivileged port and needs
  neither.

- 🐰 **Focused CodeRabbit reviews.** Pull request reviews cover security and correctness in the
  application, workflows and container, and skip tests, lock files and generated files.

### Security

- 🧱 **Catalog updates refuse unsafe files.** An update refuses an older revision, `file://`
  Sources (which could read files on the host), YAML aliases and files over 1 MiB.

## [1.2.0] - 2026-09-26

Your own blocklists and allowlists in one step, no CIDR ranges in Outputs, and a clear message
instead of an error when a large fetch holds the database.

**Upgrading from 1.1.x**

| If you | Now |
|---|---|
| Publish IP Outputs to a firewall | Outputs list single addresses only. Ranges from blocklists stop appearing; the dashboard counts them as "Ranges left out". |
| Keep allowlists outside ThreatCull | Add them on the Sources page with **Use as** set to allowlist. |

### Added

- ➕ **Add your own list in one step.** The Sources page asks for a name, a URL, whether the list
  is a blocklist or an allowlist, and whether it holds IPs or domains. ThreatCull picks the id and
  enables the Source. Format and parsing options sit under Advanced.
- 🛡️ **Sources that feed the allowlist.** Every value on such a custom Source stays out of all
  Outputs, like the built-in CDN ranges. The CLI takes `sources add-custom --allowlist`.

### Changed

- 🎯 **No CIDR ranges in Outputs.** A range on a blocklist can block many unrelated hosts, so
  Outputs list single IP addresses and domains. The dashboard funnel shows "Ranges left out" and
  Lookup explains why a range is in no Output. Ranges on the allowlist still cover every address
  inside them.

### Fixed

- ⏳ **Saving during a large fetch.** Saving a change while a large Source was being stored failed
  with "database is locked". ThreatCull now waits up to 30 seconds for the lock and then shows a
  "busy, try again" page instead of an error.
- 🆔 **Readable custom Source errors.** A custom Source id that doesn't fit the pattern now gets a
  plain explanation instead of a validation error.

## [1.1.0] - 2026-09-26

"My network" replaces the Home Network page, charts work from the first Compile, and the Outputs,
Lookup, Sources, allowlist and login pages are easier to read.

**Upgrading from 1.0.x**

| If you used | Now |
|---|---|
| The Home Network page or `threatcull home` | Your entries moved to the allowlist, marked **My network**. Use `threatcull allow add --mine`. |
| `/api/v1/home` | Use `/api/v1/allowlist` with `"mine": true`. |
| A configuration file with a `home_network` section | It still imports; the entries arrive marked My network. |

### Added

- 👋 **First-run guide and early charts.** A new install shows a getting-started card, and the
  trend charts draw from the first Compile.

### Changed

- 🏠 **My network is part of the allowlist.** Mark an allowlist entry as your own address to keep
  the dashboard alert when a Source lists it. Private and special-purpose addresses need no entry.
- 🧭 **Clearer pages.** Outputs show each feed URL with Download and Rotate buttons, Lookup gives a
  verdict at the top, Sources list enabled ones first, and the login page carries the brand.

### Fixed

- 🏷️ **Settings page title.** The browser tab of the Settings page showed a copy of the
  configuration card.

## [1.0.1] - 2026-09-26

A plain compose file that also works as a Portainer stack, and fixes from the release review.

### Changed

- 🐳 **Plain `docker-compose.yaml`.** Download one file, set `THREATCULL_ADMIN_PASSWORD` and run
  `docker compose up -d`, or paste it into a Portainer stack. `THREATCULL_ADMIN_PASSWORD_FILE`
  still works.
- 📖 **Shorter README** with the quick start, upgrade and backup steps.

### Fixed

- 🧹 **Stricter configuration import, data directory errors and custom Source URLs.**

## [1.0.0] - 2026-09-25

First release.

### Added

- 📋 **Catalog of public blocklists** with licence details and business-use notes for each Source.
- ⚙️ **Compile pipeline.** Fetches Sources, drops invalid entries, duplicates and private ranges,
  scores each indicator by how many independent Sources list it (high, medium, low) and applies
  the allowlist, including the built-in CDN ranges.
- 📤 **Outputs** as plain, hosts, AdGuard, RPZ, CSV or JSON, each at its own URL behind a Feed Token.
  The Shrink Guard keeps the previous Output when a new one would shrink sharply.
- 🖥️ **Web UI** with a dashboard of what each Compile cleaned up, Lookup, run history, table
  search and a built-in scheduler.
- ⌨️ **CLI and JSON API** with API tokens for scripts.
- 💾 **Configuration export and import** as YAML, with no passwords or tokens in the file.
- 🐳 **Container image** for linux/amd64 and linux/arm64 that runs as a non-root user with a health
  check.

[Unreleased]: https://github.com/spydisec/threatcull/compare/v2.12.0...HEAD
[2.12.0]: https://github.com/spydisec/threatcull/compare/v2.11.1...v2.12.0
[2.11.1]: https://github.com/spydisec/threatcull/compare/v2.11.0...v2.11.1
[2.11.0]: https://github.com/spydisec/threatcull/compare/v2.10.1...v2.11.0
[2.10.1]: https://github.com/spydisec/threatcull/compare/v2.10.0...v2.10.1
[2.10.0]: https://github.com/spydisec/threatcull/compare/v2.9.3...v2.10.0
[2.9.3]: https://github.com/spydisec/threatcull/compare/v2.9.2...v2.9.3
[2.9.2]: https://github.com/spydisec/threatcull/compare/v2.9.1...v2.9.2
[2.9.1]: https://github.com/spydisec/threatcull/compare/v2.9.0...v2.9.1
[2.9.0]: https://github.com/spydisec/threatcull/compare/v2.8.2...v2.9.0
[2.8.2]: https://github.com/spydisec/threatcull/compare/v2.8.1...v2.8.2
[2.8.1]: https://github.com/spydisec/threatcull/compare/v2.8.0...v2.8.1
[2.8.0]: https://github.com/spydisec/threatcull/compare/v2.7.3...v2.8.0
[2.7.3]: https://github.com/spydisec/threatcull/compare/v2.7.2...v2.7.3
[2.7.2]: https://github.com/spydisec/threatcull/compare/v2.7.1...v2.7.2
[2.7.1]: https://github.com/spydisec/threatcull/compare/v2.7.0...v2.7.1
[2.7.0]: https://github.com/spydisec/threatcull/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/spydisec/threatcull/compare/v2.5.2...v2.6.0
[2.5.2]: https://github.com/spydisec/threatcull/compare/v2.5.1...v2.5.2
[2.5.1]: https://github.com/spydisec/threatcull/compare/v2.5.0...v2.5.1
[2.5.0]: https://github.com/spydisec/threatcull/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/spydisec/threatcull/compare/v2.3.1...v2.4.0
[2.3.1]: https://github.com/spydisec/threatcull/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/spydisec/threatcull/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/spydisec/threatcull/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/spydisec/threatcull/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/spydisec/threatcull/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/spydisec/threatcull/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/spydisec/threatcull/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/spydisec/threatcull/compare/v1.4.0...v2.0.0
[1.4.0]: https://github.com/spydisec/threatcull/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/spydisec/threatcull/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/spydisec/threatcull/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/spydisec/threatcull/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/spydisec/threatcull/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/spydisec/threatcull/releases/tag/v1.0.0
