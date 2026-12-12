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
"""Shared helpers for the Cisco ESA unit tests.

None of these tests call an ESA. The `esa` fixture replaces the HTTP call with a
fake server that answers from prepared replies, and the `ssh` fixture replaces
the SSH CLI, so the app's real code (URLs, login, parsing, messages) still runs.

Reply shapes follow the AsyncOS API guide and replies seen on lab ESAs
(AsyncOS 15.5.1 and 16.0.1):
https://www.cisco.com/c/en/us/td/docs/security/esa/esa16-0/api_guide/b_Secure_Email_API_Guide_16-0.html
"""

import json
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx2
import pytest

from src import esa_client
from src.actions import dictionary

# Not real credentials. Tests use them to check where they are (and are not) sent.
FAKE_USERNAME = "soar-test"
FAKE_PASSWORD = "fake-test-password"  # pragma: allowlist secret
FAKE_SSH_PASSWORD = "fake-ssh-password"  # pragma: allowlist secret
FAKE_HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
)

URL = "https://esa.example:6443"


def make_asset(**overrides: Any) -> SimpleNamespace:
    """An asset like a configured Cisco ESA asset. Actions only read these."""
    values = {
        "url": URL,
        "verify_server_cert": True,
        "username": FAKE_USERNAME,
        "password": FAKE_PASSWORD,
        "dictionary_transport": "SSH",
        "ssh_username": "admin",
        "ssh_password": FAKE_SSH_PASSWORD,
        "ssh_host_key": FAKE_HOST_KEY,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture
def asset() -> SimpleNamespace:
    return make_asset()


@pytest.fixture
def rest_asset() -> SimpleNamespace:
    return make_asset(
        dictionary_transport="REST API",
        ssh_username=None,
        ssh_password=None,
        ssh_host_key=None,
    )


@dataclass
class Reply:
    status: int = 200
    body: Any = None
    # Sent as is when set, instead of body as JSON
    text: str | None = None
    content_type: str = "application/json"


@dataclass
class Request:
    method: str
    url: str
    path: str
    query: dict[str, str]
    json: Any
    content: Any
    headers: dict[str, str]
    auth: Any
    verify: Any
    timeout: Any
    follow_redirects: Any


@dataclass
class FakeEsa:
    """Stands in for httpx2.request. Answers from replies queued per (method, path)."""

    replies: dict[tuple[str, str], list[Reply | Exception]] = field(
        default_factory=dict
    )
    requests: list[Request] = field(default_factory=list)

    def reply(self, method: str, path: str, *replies: Reply | Exception) -> None:
        self.replies.setdefault((method, path), []).extend(replies)

    def __call__(self, method: str, url: str, **kwargs: Any) -> httpx2.Response:
        parts = urlsplit(url)
        query = dict(parse_qsl(parts.query))
        params = kwargs.get("params") or {}
        pairs = params.items() if isinstance(params, dict) else params
        query.update({k: str(v) for k, v in pairs})
        self.requests.append(
            Request(
                method=method,
                url=url,
                path=parts.path,
                query=query,
                json=kwargs.get("json"),
                content=kwargs.get("content"),
                headers=kwargs.get("headers") or {},
                auth=kwargs.get("auth"),
                verify=kwargs.get("verify"),
                timeout=kwargs.get("timeout"),
                follow_redirects=kwargs.get("follow_redirects"),
            )
        )
        queued = self.replies.get((method, parts.path))
        if not queued:
            raise AssertionError(f"Unexpected request: {method} {parts.path}")
        reply = queued.pop(0) if len(queued) > 1 else queued[0]
        if isinstance(reply, Exception):
            raise reply
        if reply.text is not None:
            content = reply.text.encode()
        elif reply.body is None:
            content = b""
        else:
            content = json.dumps(reply.body).encode()
        return httpx2.Response(
            reply.status,
            content=content,
            headers={"content-type": reply.content_type},
            request=httpx2.Request(method, url),
        )

    @property
    def last(self) -> Request:
        return self.requests[-1]


@pytest.fixture
def esa(monkeypatch) -> FakeEsa:
    fake = FakeEsa()
    monkeypatch.setattr(esa_client.httpx2, "request", fake)
    return fake


@dataclass
class FakeSsh:
    """Stands in for EsaSsh in the dictionary actions. Records the calls."""

    list_reply: tuple[bool, str] = (True, "")
    change_reply: tuple[bool, str] = (True, "")
    calls: list[tuple] = field(default_factory=list)

    def __call__(self, asset: Any) -> "FakeSsh":
        return self

    def list_dictionary_items(self, *args: Any) -> tuple[bool, str]:
        self.calls.append(("list", *args))
        return self.list_reply

    def add_dictionary_item(self, *args: Any) -> tuple[bool, str]:
        self.calls.append(("add", *args))
        return self.change_reply

    def remove_dictionary_item(self, *args: Any) -> tuple[bool, str]:
        self.calls.append(("remove", *args))
        return self.change_reply


@pytest.fixture
def ssh(monkeypatch) -> FakeSsh:
    fake = FakeSsh()
    monkeypatch.setattr(dictionary, "EsaSsh", fake)
    return fake


@pytest.fixture
def no_network(monkeypatch) -> None:
    """Fail the test if anything calls the REST API or opens SSH."""

    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("No REST call expected")

    monkeypatch.setattr(esa_client.httpx2, "request", refuse)
    monkeypatch.setattr(
        dictionary, "EsaSsh", lambda asset: pytest.fail("No SSH expected")
    )


def words(*rows: Any) -> dict:
    """A dictionary words reply: {"data": {"words": [...], "words_count": {...}}}."""
    return {
        "data": {
            "words": list(rows),
            "words_count": {"term_count": len(rows), "smart_identifier_count": 0},
        }
    }


def asyncos_error(status: int, message: str) -> dict:
    """An AsyncOS error reply."""
    return {"error": {"code": str(status), "message": message, "explanation": ""}}
