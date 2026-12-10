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
from typing import Any

from soar_sdk.action_results import ActionResult
from soar_sdk.params import Params


def action_result(
    params: Params,
    *,
    status: bool,
    message: str,
    data: list[dict[str, Any]] | None = None,
    summary: dict[str, Any] | None = None,
) -> ActionResult:
    """Build an action result with the legacy message, keeping the parameters.

    Legacy messages had no "Action failure in ..." prefix, and failed results kept
    the parameters the action ran with, so the results table shows them. The SDK's
    own failure result has neither, so the actions build their result here.
    """
    result = ActionResult(
        status=status, message=message, param=params.model_dump(by_alias=True)
    )
    for row in data or []:
        result.add_data(row)
    if summary is not None:
        result.set_summary(summary)
    return result
