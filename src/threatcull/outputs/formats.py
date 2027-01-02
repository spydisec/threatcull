# SPDX-License-Identifier: AGPL-3.0-only
"""The Output formats and everything ThreatCull knows about each one.

Writing, serving and validating an Output all read ``FORMATS``, so a new format is one
entry here plus its rendering in ``outputs.render`` when it needs more than a line.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

OutputFormat = Literal["plain", "plain-no-comments", "hosts", "adguard", "rpz", "csv", "json"]


@dataclass(frozen=True, slots=True)
class FormatSpec:
    """How one Output format is stored, served and written.

    ``comment_prefix`` starts each header line (None: the format has no comment lines).
    ``line_template`` builds an entry from the Indicator's value alone, as
    ``line_template.format(value)`` (None: an entry needs the whole ScoredIndicator).
    ``domain_only`` formats only suit domain Outputs.
    """

    extension: str
    media_type: str
    comment_prefix: str | None
    line_template: str | None
    domain_only: bool


_TEXT = "text/plain; charset=utf-8"

# 0.0.0.0 in "hosts" is the hosts-file sink address (routes nowhere), not a bind address.
FORMATS: dict[OutputFormat, FormatSpec] = {
    "plain": FormatSpec("txt", _TEXT, "#", "{0}\n", domain_only=False),
    # For devices that read a comment line as a bad entry.
    "plain-no-comments": FormatSpec("txt", _TEXT, None, "{0}\n", domain_only=False),
    "hosts": FormatSpec("txt", _TEXT, "#", "0.0.0.0 {0}\n", domain_only=True),
    "adguard": FormatSpec("txt", _TEXT, "!", "||{0}^\n", domain_only=True),
    "rpz": FormatSpec("rpz", _TEXT, ";", "{0} CNAME .\n*.{0} CNAME .\n", domain_only=True),
    "csv": FormatSpec("csv", "text/csv; charset=utf-8", None, None, domain_only=False),
    "json": FormatSpec("json", "application/json", None, None, domain_only=False),
}

# Formats whose entry is built from the Indicator's value alone.
LINE_FORMATS: frozenset[OutputFormat] = frozenset(
    fmt for fmt, spec in FORMATS.items() if spec.line_template is not None
)
