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
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger

from .asset import Asset
from .consts import (
    CONNECTIVITY_TEST_MESSAGE,
    TEST_CONNECTIVITY_ENDPOINT,
    TEST_CONNECTIVITY_FAIL,
    TEST_CONNECTIVITY_SUCCESS,
)
from .esa_client import build_url, rest_call

logger = getLogger()


def run_test_connectivity(asset: Asset) -> None:
    # Same steps and messages as legacy: query the AsyncOS health API
    logger.progress(CONNECTIVITY_TEST_MESSAGE)
    logger.progress(f"Configured URL: {build_url(asset, '')}")
    try:
        rest_call(asset, TEST_CONNECTIVITY_ENDPOINT)
    except ActionFailure as e:
        logger.progress(e.message)
        raise ActionFailure(f"{TEST_CONNECTIVITY_FAIL}. {e.message}") from e
    logger.progress(TEST_CONNECTIVITY_SUCCESS)
