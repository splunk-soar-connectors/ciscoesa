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
"""The dictionary widgets render the legacy tables, with values escaped."""

import subprocess
import sys
from pathlib import Path

from soar_sdk.action_results import ActionResult
from soar_sdk.models.view import ViewContext
from soar_sdk.views.template_renderer import get_template_renderer

from src.app import app
from src.views.dictionary import display_dictionary_change, display_dictionary_items

TEMPLATES = Path(__file__).parent.parent / "templates"
CONTEXT = {
    "QS": {},
    "container": 7,
    "app": 1,
    "no_connection": False,
    "google_maps_key": False,
    "dark_title_logo": None,
    "title_logo": None,
    "app_name": "Cisco ESA",
}


def _render(identifier: str, data: list[dict], param: dict) -> str:
    view = app.actions_manager.get_action(identifier).meta.view_handler
    result = ActionResult(status=True, message="", param=param)
    for row in data:
        result.add_data(row)
    return view(
        identifier,
        [
            (
                {"app_run_id": 1, "total_objects": 1, "total_objects_successful": 1},
                [result],
            )
        ],
        dict(CONTEXT),
    )


def test_list_widget_shows_items_and_escapes_values() -> None:
    html = _render(
        "list_dictionary_items",
        [{"value": '<b>"x"</b>', "weight": "1"}, {"value": "seedword", "weight": "2"}],
        {"name": "SOAR_TEST"},
    )
    assert "Item value" in html
    assert "Item weight" in html
    assert "seedword" in html
    assert "<b>" not in html
    assert "&lt;b&gt;" in html
    assert 'class="ciscoesa-report"' in html


def test_list_widget_without_items_says_no_data() -> None:
    assert "No data found" in _render("list_dictionary_items", [], {"name": "x"})


def test_change_widget_shows_name_item_and_message() -> None:
    html = _render(
        "add_dictionary_item",
        [{"message": "Successfully added entry to dictionary"}],
        {"name": "SOAR_TEST", "value": "test_item"},
    )
    for text in (
        "Dictionary Name",
        "Dictionary Item",
        "Message",
        "SOAR_TEST",
        "test_item",
    ):
        assert text in html
    assert "Successfully added entry to dictionary" in html


def test_view_functions_build_rows_from_outputs_and_params() -> None:
    context = ViewContext.model_validate(CONTEXT)
    items = (
        display_dictionary_items.__wrapped__
        if hasattr(display_dictionary_items, "__wrapped__")
        else display_dictionary_items
    )
    assert items(context, [])["items"] == []
    change = (
        display_dictionary_change.__wrapped__
        if hasattr(display_dictionary_change, "__wrapped__")
        else display_dictionary_change
    )
    assert change(context, [], [])["rows"] == []


def test_templates_load_without_the_app() -> None:
    renderer = get_template_renderer("jinja", str(TEMPLATES))
    assert renderer is not None


def test_views_module_imports_on_its_own() -> None:
    # SOAR imports the view module by itself to render old results
    code = (
        "import src.views.dictionary as v; print(v.display_dictionary_items.__name__)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).parent.parent,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
