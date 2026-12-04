# SPDX-License-Identifier: AGPL-3.0-only
import pytest

from threatcull.web.deps import is_api_path


@pytest.mark.parametrize("path", ["/api/v1/status", "/api/", "/api/v1/sources/x/enable"])
def test_is_api_path_accepts_paths_under_api(path: str) -> None:
    assert is_api_path(path)


@pytest.mark.parametrize("path", ["/", "/api", "/apiary", "/sources", "/o/token/out.txt"])
def test_is_api_path_refuses_every_other_path(path: str) -> None:
    assert not is_api_path(path)
