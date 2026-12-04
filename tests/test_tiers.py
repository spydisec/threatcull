from threatcull.tiers import TIERS


def test_tiers_run_highest_first() -> None:
    assert TIERS == ("high", "medium", "low")
