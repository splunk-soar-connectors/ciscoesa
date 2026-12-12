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
"""The dictionary widgets, with the same tables as the legacy ciscoesa_view.py."""

from typing import Any

from soar_sdk.models.view import ViewContext

from ..outputs import DictionaryChangeOutput, DictionaryItemOutput


def display_dictionary_items(
    context: ViewContext, outputs: list[DictionaryItemOutput]
) -> dict:
    """List dictionary items: one row per item, with its value and weight."""
    return {
        "container_id": context.container,
        "items": [{"value": item.value, "weight": item.weight} for item in outputs],
    }


def display_dictionary_change(
    context: ViewContext,
    outputs: list[DictionaryChangeOutput],
    params: list[dict[str, Any]],
) -> dict:
    """Add or remove dictionary item: the dictionary name, the item and the message."""
    rows = []
    for output, row_params in zip(outputs, params, strict=False):
        param = row_params or {}
        rows.append(
            {
                "name": param.get("name"),
                "value": param.get("value"),
                "message": output.message,
            }
        )
    return {"container_id": context.container, "rows": rows}
