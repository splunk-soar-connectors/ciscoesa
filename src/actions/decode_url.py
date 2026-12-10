# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from urllib.parse import unquote

from soar_sdk.abstract import SOARClient
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..consts import (
    DECODE_URL_ENTIRE_MESSAGE,
    DECODE_URL_PARSED_MESSAGE,
    SECURE_WEB_URL_PATTERN,
)
from ..params import Text
from ..results import action_result

logger = getLogger()


class DecodeUrlParams(Params):
    encoded_url: Text = Param(
        description="Encoded URL to process",
        required=True,
        primary=True,
        cef_types=["url", "encoded url"],
    )


def decode_url(encoded_url: str) -> tuple[str, str]:
    """Return (decoded URL, message), the same way legacy decoded it.

    A secure-web.cisco.com URL gives its last path part, unquoted. Anything else
    is unquoted as a whole.
    """
    match = SECURE_WEB_URL_PATTERN.match(encoded_url)
    if match:
        return unquote(match.group("quoted")), DECODE_URL_PARSED_MESSAGE
    return unquote(encoded_url), DECODE_URL_ENTIRE_MESSAGE


def decode_url_action(params: DecodeUrlParams, soar: SOARClient, asset: Asset):
    """Parse and decode URL from "secure-web.cisco.com" to get the redirected URL."""
    logger.progress("Decoding URL")
    decoded, message = decode_url(params.encoded_url)
    logger.progress("Decoding URL succeeded")
    return action_result(
        params, status=True, message=message, data=[{"decoded_url": decoded}]
    )
