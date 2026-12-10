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
"""Output models: the datapaths, column names and example values in the manifest.

The datapaths, types, CEF types and example values match the legacy 3.0.3
manifest, so playbooks keep working.
"""

import itertools
from collections.abc import Iterator

from pydantic import ConfigDict
from soar_sdk.action_results import (
    ActionOutput,
    OutputField,
    OutputFieldSpecification,
)

from .report_datapaths import REPORT_DATAPATHS


class DecodeUrlOutput(ActionOutput):
    decoded_url: str = OutputField(
        cef_types=["url"],
        example_values=[
            "https://www.w3schools.com/tags/ref_urlencode.ASP#:~:text=URL Encoding (Percent Encoding)&text=URLs can only be sent,followed by two hexadecimal digits."
        ],
        column_name="Decoded URL",
    )


class GetReportOutput(ActionOutput):
    """An AsyncOS report reply, stored as it came (as legacy did).

    Replies differ per report, so the fields are not declared one by one. The
    manifest lists the datapaths legacy declared (see report_datapaths.py).
    """

    model_config = ConfigDict(extra="allow")

    @classmethod
    def _to_json_schema(
        cls,
        parent_datapath: str = "action_result.data.*",
        column_order_counter: itertools.count | None = None,
    ) -> Iterator[OutputFieldSpecification]:
        for datapath, data_type, example_values in REPORT_DATAPATHS:
            spec = OutputFieldSpecification(
                data_path=f"{parent_datapath}.{datapath}", data_type=data_type
            )
            if example_values:
                spec["example_values"] = list(example_values)
            yield spec


class DictionaryItemOutput(ActionOutput):
    """One entry of an ESA dictionary."""

    value: str = OutputField(
        cef_types=["ciscoesa item value"], example_values=["test@user.com"]
    )
    # Text, as legacy returned it (the SSH CLI weight, e.g. " 1")
    weight: str = OutputField(example_values=[" 1"])


class ListDictionaryItemsSummary(ActionOutput):
    total_items: int = OutputField(example_values=[36])


class DictionaryChangeOutput(ActionOutput):
    message: str = OutputField(
        example_values=["Successfully added entry to dictionary"]
    )


class DictionaryChangeSummary(ActionOutput):
    status: str = OutputField(example_values=["Successfully added entry to dictionary"])
