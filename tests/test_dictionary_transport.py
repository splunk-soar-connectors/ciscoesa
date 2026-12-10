# File: tests/test_dictionary_transport.py
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
"""Unit tests for the dictionary transport setting and the shared REST helper.

The SOAR platform modules (phantom.*) are not installable outside SOAR, so they are replaced by small stubs, as are
paramiko, bs4 and requests when they are not installed. Run with: python -m unittest discover -s tests
(or python -m pytest tests).
"""

import importlib
import json
import os
import sys
import types
import unittest
from unittest import mock


APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _install_stubs():
    phantom = types.ModuleType("phantom")
    app = types.ModuleType("phantom.app")
    app.APP_SUCCESS, app.APP_ERROR = True, False
    app.is_fail = lambda status: not status
    app.is_success = lambda status: bool(status)
    app.is_ip = lambda value: False
    app.is_email = lambda value: "@" in value

    action_result_module = types.ModuleType("phantom.action_result")

    class ActionResult:
        def __init__(self, param=None):
            self.param = param
            self.data = []
            self.summary = {}
            self.status = None
            self.message = ""

        def set_status(self, status_code, message="", exception=None, **kwargs):
            self.status = status_code
            self.message = (message.format(**kwargs) if kwargs else message) + (f" {exception}" if exception else "")
            return status_code

        def get_status(self):
            return self.status

        def get_message(self):
            return self.message

        def add_data(self, data):
            self.data.append(data)

        def set_summary(self, summary):
            self.summary = summary

    action_result_module.ActionResult = ActionResult

    base_connector_module = types.ModuleType("phantom.base_connector")

    class BaseConnector:
        def __init__(self):
            self.results = []
            self.progress = []

        def add_action_result(self, action_result):
            self.results.append(action_result)
            return action_result

        def save_progress(self, message):
            self.progress.append(message)

        def error_print(self, *args):
            pass

        def set_status(self, status, message=""):
            self.status = status
            return status

        def set_status_save_progress(self, status, message=""):
            self.status = status
            return status

    base_connector_module.BaseConnector = BaseConnector
    sys.modules.update(
        {
            "phantom": phantom,
            "phantom.app": app,
            "phantom.action_result": action_result_module,
            "phantom.base_connector": base_connector_module,
        }
    )

    for name in ("bs4", "paramiko", "requests"):
        try:
            importlib.import_module(name)
        except ImportError:
            stub = types.ModuleType(name)
            if name == "bs4":
                stub.UnicodeDammit = lambda raw: types.SimpleNamespace(unicode_markup=raw.decode() if isinstance(raw, bytes) else raw)
            elif name == "paramiko":
                stub.SSHClient = object
                stub.RejectPolicy = object
                stub.hostkeys = types.SimpleNamespace(HostKeyEntry=None)
            else:
                for method in ("get", "post", "put", "delete"):
                    setattr(stub, method, None)
            sys.modules[name] = stub


_install_stubs()
sys.path.insert(0, APP_DIR)
import ciscoesa_connector
import ciscoesa_consts as consts


class FakeResponse:
    def __init__(self, status_code, body="", content_type=None, text=None):
        self.status_code = status_code
        self._body = body
        if content_type is None and body != "":
            content_type = "application/json"
        self.headers = {"content-type": content_type} if content_type else {}
        self.text = text if text is not None else (json.dumps(body) if body != "" else "")

    def json(self):
        if not self.text:
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return self._body


WORDS = {"data": {"words_count": {"term_count": 2}, "words": [["seedword", 1], ["restword1", 1]]}}
SSH_FIELDS = {"ssh_username": "u", "ssh_password": "p", "ssh_host_key": "ssh-ed25519 AAAA"}  # pragma: allowlist secret


class ConnectorTestCase(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.responses = {}
        self.patchers = []
        for method in ("get", "post", "put", "delete"):
            patcher = mock.patch.object(ciscoesa_connector.requests, method, self._fake_request(method), create=True)
            patcher.start()
            self.patchers.append(patcher)

    def tearDown(self):
        for patcher in self.patchers:
            patcher.stop()

    def _fake_request(self, method):
        def request(url, params=None, headers=None, json=None, timeout=None, verify=None):
            self.calls.append({"method": method, "url": url, "params": params, "json": json})
            return self.responses[method]

        return request

    def connector(self, transport=None, ssh_fields=None):
        connector = ciscoesa_connector.CiscoesaConnector()
        config = {"url": "https://esa:6443", "username": "u", "password": "p", "verify_server_cert": False}  # pragma: allowlist secret
        config.update(SSH_FIELDS if ssh_fields is None else ssh_fields)
        if transport is not None:
            config["dictionary_transport"] = transport
        connector.get_config = lambda: config
        connector.set_validator = lambda *args: None
        connector.initialize()
        return connector

    @staticmethod
    def run_action(connector, handler, param):
        getattr(connector, handler)(param)
        return connector.results[-1]


class TestTransportSelection(ConnectorTestCase):
    def test_existing_asset_without_setting_uses_ssh(self):
        connector = self.connector()
        connector._esa_helper._send_command = lambda command, timeout=0: (True, "seedword, 1\nsshword1, 1", 0)
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertTrue(result.status)
        self.assertEqual(result.data, [{"value": "seedword", "weight": "1"}, {"value": "sshword1", "weight": "1"}])
        self.assertEqual(self.calls, [])

    def test_key_only_ssh_asset_still_uses_ssh(self):
        # A blank SSH password (key based login from the SOAR host) must not switch the action to REST
        connector = self.connector(ssh_fields={"ssh_username": "u", "ssh_host_key": "ssh-ed25519 AAAA"})
        commands = []
        connector._esa_helper._send_command = lambda command, timeout=0: commands.append(command) or (True, "seedword, 1", 0)
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertTrue(result.status)
        self.assertEqual(len(commands), 1)
        self.assertEqual(self.calls, [])

    def test_ssh_failure_does_not_fall_back_to_rest(self):
        connector = self.connector(transport="SSH")
        connector._esa_helper._send_command = lambda command, timeout=0: (False, "SSH connection failed", None)
        for handler, param in (
            ("_handle_list_dictionary_items", {"name": "SOAR_TEST"}),
            ("_handle_add_dictionary_item", {"name": "SOAR_TEST", "value": "x", "commit_message": "m"}),
            ("_handle_remove_dictionary_item", {"name": "SOAR_TEST", "value": "x", "commit_message": "m"}),
        ):
            result = self.run_action(connector, handler, param)
            self.assertFalse(result.status)
            self.assertIn("SSH connection failed", result.message)
        self.assertEqual(self.calls, [])

    def test_rest_transport_does_not_use_ssh(self):
        connector = self.connector(transport="REST API")
        connector._esa_helper._send_command = mock.Mock(side_effect=AssertionError("SSH must not be used"))
        self.responses["get"] = FakeResponse(200, WORDS)
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertTrue(result.status, result.message)
        self.assertEqual(result.data, [{"value": "seedword", "weight": "1"}, {"value": "restword1", "weight": "1"}])
        self.assertEqual(result.summary, {"total_items": 2})
        self.assertEqual(self.calls[0]["url"], "https://esa:6443/esa/api/v2.0/config/dictionaries/SOAR_TEST/words")
        self.assertEqual(self.calls[0]["params"], {"device_type": "esa"})

    def test_invalid_transport_is_rejected(self):
        connector = self.connector(transport="Telnet")
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertFalse(result.status)
        self.assertIn('Invalid dictionary transport "Telnet"', result.message)
        self.assertEqual(self.calls, [])


class TestSshDictionaryChanges(ConnectorTestCase):
    def test_ssh_add_and_remove_build_commands_and_succeed(self):
        for cluster_mode, prefix in ((False, ""), (True, "clustermode cluster;")):
            connector = self.connector(transport="SSH")
            commands = []
            connector._esa_helper._send_command = lambda command, timeout=0, commands=commands: commands.append(command) or (True, "", 0)
            param = {"name": "SOAR_TEST", "value": 'a"b', "commit_message": "m", "cluster_mode": cluster_mode}
            result = self.run_action(connector, "_handle_add_dictionary_item", param)
            self.assertTrue(result.status, result.message)
            self.assertEqual(result.message, consts.CISCOESA_ADD_DICTIONARY_SUCCESS_MESSAGE)
            result = self.run_action(connector, "_handle_remove_dictionary_item", param)
            self.assertTrue(result.status, result.message)
            self.assertEqual(result.message, consts.CISCOESA_REMOVE_DICTIONARY_SUCCESS_MESSAGE)
            self.assertEqual(
                commands,
                [
                    prefix + 'dictionaryconfig edit SOAR_TEST new "a\\"b";commit "m";',
                    prefix + 'dictionaryconfig edit SOAR_TEST delete "a\\"b";commit "m";',
                ],
            )
        self.assertEqual(self.calls, [])


class TestRestDictionaryActions(ConnectorTestCase):
    def test_add_and_remove_bodies_and_cluster_mode(self):
        connector = self.connector(transport="REST API")
        self.responses["post"] = FakeResponse(201, {"data": {"message": "Added Successfully"}})
        result = self.run_action(
            connector, "_handle_add_dictionary_item", {"name": "SOAR_TEST", "value": 'a"b\\c', "cluster_mode": True, "commit_message": "m"}
        )
        self.assertTrue(result.status, result.message)
        self.assertEqual(result.message, consts.CISCOESA_ADD_DICTIONARY_SUCCESS_MESSAGE)
        self.assertEqual(self.calls[-1]["json"], {"data": {"words": [['a"b\\c']]}})
        self.assertEqual(self.calls[-1]["params"], {"device_type": "esa", "mode": "cluster"})

        for status_code, body in ((200, {"data": {"message": "Deleted Successfully"}}), (204, "")):
            self.responses["delete"] = FakeResponse(status_code, body)
            result = self.run_action(
                connector, "_handle_remove_dictionary_item", {"name": "SOAR_TEST", "value": "restword1", "commit_message": "m"}
            )
            self.assertTrue(result.status, result.message)
            self.assertEqual(self.calls[-1]["json"], {"data": {"words": ["restword1"]}})

    def test_missing_dictionary_keeps_status_and_detail(self):
        connector = self.connector(transport="REST API")
        self.responses["get"] = FakeResponse(404, {"error": {"message": "Dictionary does not exist.", "code": "404"}})
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "NOPE"})
        self.assertFalse(result.status)
        self.assertIn("Status code: 404", result.message)
        self.assertIn("Dictionary does not exist.", result.message)
        self.assertNotIn("15.5.1", result.message)

    def test_404_without_dictionary_api_gives_hint_not_proof(self):
        connector = self.connector(transport="REST API")
        for response in (
            FakeResponse(404, {"error": {"message": "Not Found.", "code": "404"}}),
            FakeResponse(404, "<html>Not Found</html>", content_type="text/html"),
        ):
            self.responses["get"] = response
            result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
            self.assertFalse(result.status)
            self.assertIn("Status code: 404", result.message)
            self.assertIn(consts.CISCOESA_DICTIONARY_REST_UNSUPPORTED_HINT, result.message)

    def test_other_errors_keep_http_status(self):
        connector = self.connector(transport="REST API")
        self.responses["post"] = FakeResponse(401, "")
        result = self.run_action(connector, "_handle_add_dictionary_item", {"name": "SOAR_TEST", "value": "x", "commit_message": "m"})
        self.assertFalse(result.status)
        self.assertIn("Status code: 401", result.message)

    def test_malformed_rows_are_rejected(self):
        connector = self.connector(transport="REST API")
        for words in (
            [["seedword", 1], 5],
            [["seedword", 1], []],
            [["", 1]],
            [[None, 1]],
            [["a", 1, 2]],
            [["a", 1, "prefix", "x"]],
            [["a", None]],
            [["a", True]],
            [["a", "x"]],
            "notalist",
        ):
            self.responses["get"] = FakeResponse(200, {"data": {"words": words}})
            result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
            self.assertFalse(result.status, words)
            self.assertIn("Unexpected response from the AsyncOS REST API", result.message)
            self.assertEqual(result.data, [])

    def test_smart_identifiers_are_listed_with_plain_terms(self):
        # AsyncOS returns smart identifiers with an optional third field (the prefix option)
        connector = self.connector(transport="REST API")
        words = [["seedword", 1], ["*credit", 2, "prefix"], ["*aba", 1, ""], ["eno"]]
        self.responses["get"] = FakeResponse(200, {"data": {"words": words}})
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertTrue(result.status, result.message)
        self.assertEqual(
            result.data,
            [
                {"value": "seedword", "weight": "1"},
                {"value": "*credit", "weight": "2"},
                {"value": "*aba", "weight": "1"},
                {"value": "eno", "weight": "1"},
            ],
        )
        self.assertEqual(result.summary, {"total_items": 4})

    def test_undecodable_error_body_keeps_http_status(self):
        class BadJsonResponse(FakeResponse):
            def json(self):
                raise ValueError("Expecting value: line 1 column 1 (char 0)")

        connector = self.connector(transport="REST API")
        self.responses["get"] = BadJsonResponse(502, content_type="application/json", text="<html>Bad Gateway</html>")
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertFalse(result.status)
        self.assertIn("Status code: 502", result.message)
        self.assertIn("Unable to parse the response", result.message)

    def test_config_success_codes_do_not_depend_on_the_body(self):
        class BadJsonResponse(FakeResponse):
            def json(self):
                raise ValueError("Expecting value: line 1 column 1 (char 0)")

        connector = self.connector(transport="REST API")
        for response in (
            FakeResponse(200, "", content_type="application/json"),
            FakeResponse(200, "Deleted", content_type="text/plain", text="Deleted"),
            BadJsonResponse(201, content_type="application/json", text="<html>Created</html>"),
            FakeResponse(204, ""),
        ):
            self.responses["delete"] = response
            result = self.run_action(connector, "_handle_remove_dictionary_item", {"name": "SOAR_TEST", "value": "x"})
            self.assertTrue(result.status, result.message)

        # A list response that is not the words object is still an error, with a dictionary (not report) message
        self.responses["get"] = FakeResponse(200, "hello", content_type="text/plain", text="hello")
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertFalse(result.status)
        self.assertIn("Unexpected response from the AsyncOS REST API", result.message)
        self.assertNotIn("report", result.message)

    def test_empty_dictionary_is_success(self):
        connector = self.connector(transport="REST API")
        self.responses["get"] = FakeResponse(200, {"data": {"words": []}})
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "SOAR_TEST"})
        self.assertTrue(result.status)
        self.assertEqual(result.summary, {"total_items": 0})


class TestDictionaryValidation(ConnectorTestCase):
    def test_dot_only_names_are_rejected(self):
        for transport in ("SSH", "REST API"):
            connector = self.connector(transport=transport)
            for name in (".", "..", "..."):
                result = self.run_action(connector, "_handle_list_dictionary_items", {"name": name})
                self.assertFalse(result.status)
                self.assertIn("cannot consist only of dots", result.message)
        self.assertEqual(self.calls, [])

    def test_names_with_dots_are_allowed(self):
        connector = self.connector(transport="REST API")
        self.responses["get"] = FakeResponse(200, {"data": {"words": []}})
        result = self.run_action(connector, "_handle_list_dictionary_items", {"name": "my.dict-1"})
        self.assertTrue(result.status, result.message)
        self.assertTrue(self.calls[-1]["url"].endswith("/dictionaries/my.dict-1/words"))

    def test_commit_message_required_only_for_ssh(self):
        connector = self.connector(transport="SSH")
        connector._esa_helper._send_command = mock.Mock(side_effect=AssertionError("SSH must not be used"))
        for handler in ("_handle_add_dictionary_item", "_handle_remove_dictionary_item"):
            result = self.run_action(connector, handler, {"name": "SOAR_TEST", "value": "x"})
            self.assertFalse(result.status)
            self.assertIn(consts.CISCOESA_DICTIONARY_COMMIT_MESSAGE_REQUIRED, result.message)

        connector = self.connector(transport="REST API")
        self.responses["post"] = FakeResponse(201, "")
        self.responses["delete"] = FakeResponse(200, {"data": {}})
        for handler in ("_handle_add_dictionary_item", "_handle_remove_dictionary_item"):
            result = self.run_action(connector, handler, {"name": "SOAR_TEST", "value": "x"})
            self.assertTrue(result.status, result.message)


class TestSharedRestHelperContract(ConnectorTestCase):
    """The report and connectivity actions only accept 200, as in 3.0.3."""

    def call(self, response):
        connector = self.connector()
        self.responses["get"] = response
        action_result = ciscoesa_connector.ActionResult()
        status, data = connector._make_rest_call("/esa/api/v2.0/health", action_result)
        return status, data, action_result

    def test_200_object_is_success(self):
        status, data, _ = self.call(FakeResponse(200, {"data": {}}))
        self.assertTrue(status)
        self.assertEqual(data, {"data": {}})

    def test_200_non_object_is_failure(self):
        status, _, _ = self.call(FakeResponse(200, "not json", content_type="text/plain"))
        self.assertFalse(status)

    def test_other_success_codes_are_failure(self):
        for response in (FakeResponse(204, ""), FakeResponse(206, {"data": {}}), FakeResponse(201, {"data": {}})):
            status, _, action_result = self.call(response)
            self.assertFalse(status, response.status_code)
            self.assertIn(f"Status code: {response.status_code}", action_result.message)

    def test_connectivity_fails_on_empty_204(self):
        connector = self.connector()
        self.responses["get"] = FakeResponse(204, "")
        connector._test_asset_connectivity({})
        self.assertFalse(connector.status)
        self.assertTrue(any("Status code: 204" in message for message in connector.progress), connector.progress)

        connector = self.connector()
        self.responses["get"] = FakeResponse(200, {"data": {}})
        connector._test_asset_connectivity({})
        self.assertTrue(connector.status)


if __name__ == "__main__":
    unittest.main()
