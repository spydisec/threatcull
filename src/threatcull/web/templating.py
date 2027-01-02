# SPDX-License-Identifier: AGPL-3.0-only
"""Jinja2 templates (always auto-escaped) and a page-render helper."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any, get_args

import jinja2
from fastapi import Request
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from starlette.responses import HTMLResponse, Response

from threatcull.catalog import Category, SourceRole
from threatcull.clock import local, ts, utcnow
from threatcull.indicators import SourceKind
from threatcull.lookup import LOOKUP_MAX_LENGTH
from threatcull.outputs.formats import OutputFormat
from threatcull.parsers import SourceFormat
from threatcull.source_urls import feed_label
from threatcull.tiers import TIERS
from threatcull.web.csrf import CSRF_FORM_FIELD
from threatcull.web.dashboard import CATEGORY_LABELS
from threatcull.web.feed_urls import feed_url
from threatcull.web.session import csrf_token, pop_flash, pop_flash_tone, session_user

WEB_DIR = Path(__file__).parent
STATIC_DIR = WEB_DIR / "static"


@cache
def static_url(name: str) -> str:
    """The address of a static file, changing with its content.

    Browsers keep static files without asking again, so after an upgrade a fixed address
    would show new pages with the old styles.
    """
    digest = hashlib.sha256((STATIC_DIR / name).read_bytes()).hexdigest()
    return f"/static/{name}?v={digest[:12]}"


_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(WEB_DIR / "templates"),
    autoescape=True,
    undefined=jinja2.StrictUndefined,
)


def _when(value: str | None, missing: str = "never") -> Markup:
    """Show a stored ISO-8601 UTC timestamp in the ``TZ`` zone, as
    ``2026-09-25 07:53 AEST``; the stored UTC value stays in the tooltip."""
    if not value:
        return Markup("{}").format(missing)
    try:
        moment = local(value)
    except ValueError:
        return Markup("{}").format(value)
    return Markup('<time datetime="{}" title="{}">{}</time>').format(
        value, value, moment.strftime("%Y-%m-%d %H:%M %Z")
    )


def _when_short(value: str | None, missing: str = "-") -> Markup:
    """``07:53`` for a time today and ``2026-09-24 07:53`` before that, for table cells;
    the zone is in the page header and the stored UTC value in the tooltip."""
    if not value:
        return Markup("{}").format(missing)
    try:
        moment = local(value)
    except ValueError:
        return Markup("{}").format(value)
    today = moment.date() == local(ts(utcnow())).date()
    return Markup('<time datetime="{}" title="{}">{}</time>').format(
        value, value, moment.strftime("%H:%M" if today else "%Y-%m-%d %H:%M")
    )


@jinja2.pass_context
def csrf_input(context: jinja2.runtime.Context) -> Markup:
    """The hidden form field that carries the page's ``csrf`` token to ``check_csrf``."""
    return Markup('<input type="hidden" name="{}" value="{}">').format(
        CSRF_FORM_FIELD, context["csrf"]
    )


_DAYS_AS_DAYS = 14
_DAYS_AS_WEEKS = 60
_DAYS_AS_MONTHS = 730


def age_label(then: datetime, now: datetime) -> str:
    """``3 days``, ``5 weeks``, ``4 months``, ``2 years``: how long ago ``then`` was."""
    days = (now - then).days
    if days < 1:
        return "less than a day"
    if days < _DAYS_AS_DAYS:
        return f"{days} day" if days == 1 else f"{days} days"
    if days < _DAYS_AS_WEEKS:
        return f"{days // 7} weeks"
    if days < _DAYS_AS_MONTHS:
        return f"{days // 30} months"
    return f"{days // 365} years"


def _age(value: str | None) -> Markup:
    """How long ago a stored timestamp was; the exact UTC time in the tooltip."""
    if not value:
        return Markup("never")
    try:
        then = datetime.fromisoformat(value)
    except ValueError:
        return Markup("{}").format(value)
    if then.tzinfo is None:  # stored times are UTC; a hand-edited one may lack the zone
        then = then.replace(tzinfo=UTC)
    return Markup('<time datetime="{}" title="{}">{}</time>').format(
        value, value, age_label(then, utcnow())
    )


_PER_UNIT = 60  # seconds per minute, minutes per hour


def _duration(value: float | None) -> str:
    """``45 s``, ``3 min 20 s``, ``1 h 5 min``: a run's length, for people."""
    if value is None:
        return ""
    if 0 < value < 1:
        return "<1 s"
    seconds = round(value)
    if seconds < _PER_UNIT:
        return f"{seconds} s"
    minutes, secs = divmod(seconds, _PER_UNIT)
    if minutes < _PER_UNIT:
        return f"{minutes} min {secs} s" if secs else f"{minutes} min"
    hours, minutes = divmod(minutes, _PER_UNIT)
    return f"{hours} h {minutes} min" if minutes else f"{hours} h"


_BYTE_UNITS = ("B", "KB", "MB", "GB", "TB")
_KILO = 1024


def _size(value: int | None) -> str:
    """``950 B``, ``95.7 MB``, ``1.5 GB``: a file or database size, for people."""
    if value is None:
        return ""
    size = float(value)
    for unit in _BYTE_UNITS[:-1]:
        if size < _KILO:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= _KILO
    return f"{size:.1f} {_BYTE_UNITS[-1]}"


_env.filters["when"] = _when
_env.filters["when_short"] = _when_short
_env.filters["age"] = _age
_env.filters["size"] = _size
_env.filters["duration"] = _duration
_env.filters["feed_label"] = feed_label
_env.globals["category_labels"] = CATEGORY_LABELS  # readable category names
_env.globals["lookup_max_length"] = LOOKUP_MAX_LENGTH
_env.globals["feed_url"] = feed_url
_env.globals["static_url"] = static_url
_env.globals["csrf_input"] = csrf_input


def literal_options(
    literal: Any, labels: Mapping[str, str] | None = None
) -> tuple[tuple[str, str], ...]:
    """``(value, label)`` pairs for a ``Literal`` type, in the order the type lists them.

    Templates build their ``<select>`` options and checkboxes from these pairs, so a
    value added to the type shows up in every form. Without ``labels`` each value is
    its own label. ``labels`` may name only values the type has; a value it leaves
    out shows as itself.
    """
    values: tuple[str, ...] = get_args(literal)
    names = labels or {}
    unknown = set(names) - set(values)
    if unknown:
        raise ValueError(f"labels for values the type does not have: {sorted(unknown)}")
    return tuple((value, names.get(value, value)) for value in values)


# Form options, from the Literal types that own each set of values.
_env.globals["categories"] = get_args(Category)
_env.globals["category_options"] = literal_options(Category, CATEGORY_LABELS)
_env.globals["tiers"] = TIERS
_env.globals["output_formats"] = get_args(OutputFormat)
_env.globals["source_kinds"] = get_args(SourceKind)
_env.globals["source_role_options"] = literal_options(
    SourceRole, {"blocklist": "Blocklist", "allowlist": "Allowlist"}
)
_env.globals["source_kind_options"] = literal_options(
    SourceKind, {"ip": "IPs and CIDRs", "domain": "Domains"}
)
_env.globals["source_format_options"] = literal_options(
    SourceFormat, {"plain": "plain (one value per line)"}
)
templates = Jinja2Templates(env=_env)


def render(
    request: Request,
    name: str,
    context: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> Response:
    """Render ``name`` with the logged-in ``user``, the session ``csrf`` token and
    any pending flash message (shown once, then gone)."""
    page: dict[str, Any] = {
        "user": session_user(request),
        "csrf": csrf_token(request),
        "flash": pop_flash(request),
        "flash_tone": pop_flash_tone(request),
    }
    page.update(context or {})
    return templates.TemplateResponse(request, name, page, status_code=status_code, headers=headers)


def render_fragment(
    request: Request,
    name: str,
    context: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
) -> Response:
    """Render an htmx-swap fragment: just the piece, no ``base.html`` layout.

    Still carries the session ``csrf`` token, since a fragment usually
    contains its own form.
    """
    page: dict[str, Any] = {"csrf": csrf_token(request)}
    page.update(context or {})
    return HTMLResponse(_env.get_template(name).render(**page), status_code=status_code)
