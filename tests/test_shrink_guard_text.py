# SPDX-License-Identifier: AGPL-3.0-only
"""How the Shrink Guard words its reasons."""

from threatcull.shrink_guard import shrink_reasons
from threatcull.store.settings import Settings


def test_shrink_reasons_format_counts_with_thousands_separators() -> None:
    reasons = shrink_reasons(
        {"ip-medium": 4667}, {"ip-medium": 161}, stale=0, enabled=1, settings=Settings()
    )
    assert reasons == ["Output ip-medium would shrink from 4,667 to 161 (limit 50%)"]
