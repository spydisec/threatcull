# SPDX-License-Identifier: AGPL-3.0-only
"""Tiers: the three confidence bands a Confidence Score falls into.

``policy.scoring`` decides which Tier a score earns. This module only names the Tiers
and their order, so the store, the Outputs and the web UI can use them without
importing the scoring policy.
"""

from __future__ import annotations

from typing import Literal, get_args

Tier = Literal["high", "medium", "low"]

TIERS: tuple[Tier, ...] = get_args(Tier)
"""Every Tier, highest first."""
