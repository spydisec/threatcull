# SPDX-License-Identifier: AGPL-3.0-only
"""``routes._pages_common``: the form helpers the page modules share."""

from __future__ import annotations

import io

import pytest
from fastapi import UploadFile
from pydantic import ValidationError

from threatcull.web.routes._pages_common import read_upload, validation_message
from threatcull.web.schemas import AllowlistEntryIn


def test_validation_message_names_each_field() -> None:
    with pytest.raises(ValidationError) as caught:
        AllowlistEntryIn(value="", note="", mine=False)
    message = validation_message(caught.value)
    assert message.startswith("value: ")


def test_read_upload_reads_one_byte_past_the_limit() -> None:
    upload = UploadFile(io.BytesIO(b"0123456789"), filename="list.txt")
    assert read_upload(upload, 4) == b"01234"


@pytest.mark.parametrize("upload", [None, UploadFile(io.BytesIO(b"x"), filename="")])
def test_read_upload_refuses_a_missing_file(upload: UploadFile | None) -> None:
    with pytest.raises(ValueError, match="Choose a file to import"):
        read_upload(upload, 4)
