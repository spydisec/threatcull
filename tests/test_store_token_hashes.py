# SPDX-License-Identifier: AGPL-3.0-only
import hashlib

import pytest

from threatcull.store.token_hashes import hash_token, is_token_hash


def test_hash_token_is_the_hex_sha256_of_the_token() -> None:
    assert hash_token("tc_abc") == hashlib.sha256(b"tc_abc").hexdigest()


def test_a_hash_has_the_form_is_token_hash_accepts() -> None:
    assert is_token_hash(hash_token("anything"))


@pytest.mark.parametrize("value", ["", "XYZ", "A" * 64, "a" * 63, "a" * 65, "g" * 64])
def test_is_token_hash_refuses_other_text(value: str) -> None:
    assert not is_token_hash(value)
