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
"""Parameter types that accept what legacy accepted.

The SDK checks parameters before the action runs, and a value that fails the
check ends the action without a result. Playbooks and the app tests send values
that legacy accepted and checked itself: a blank value for an optional
parameter, a number for a text parameter (e.g. value 12345), and limit or offset
as text. These types keep such values, so the actions can check them with the
legacy messages. The manifest data type comes from the base type.
"""

from typing import Annotated, Any

from pydantic import BeforeValidator, PlainSerializer, PlainValidator

_TRUE_TEXT = frozenset({"true", "t", "yes", "y", "on", "1"})
_FALSE_TEXT = frozenset({"false", "f", "no", "n", "off", "0"})


def _is_blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _to_text(value: Any) -> Any:
    # A required text parameter: a number becomes its text, a missing value is blank
    if value is None:
        return ""
    if isinstance(value, int | float) and not isinstance(value, bool):
        return str(value)
    return value


def _to_optional_text(value: Any) -> Any:
    # An optional text parameter: blank means not given, as legacy's param.get() treated it
    if _is_blank(value):
        return None
    return _to_text(value)


def _to_flag(value: Any) -> Any:
    # Legacy used the value's truth: blank is off, and "true"/"false" text is read as such
    if _is_blank(value):
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _TRUE_TEXT:
            return True
        if text in _FALSE_TEXT:
            return False
    return bool(value)


def _keep_number(value: Any) -> Any:
    # Kept as given (blank means not given); the action checks it with the legacy message
    if _is_blank(value):
        return None
    return value


def _as_is(value: Any) -> Any:
    return value


Text = Annotated[str, BeforeValidator(_to_text)]
OptionalText = Annotated[str | None, BeforeValidator(_to_optional_text)]
Flag = Annotated[bool | None, BeforeValidator(_to_flag)]
# Any value is kept, so the action can report an invalid number the legacy way
Number = Annotated[int | None, PlainValidator(_keep_number), PlainSerializer(_as_is)]
