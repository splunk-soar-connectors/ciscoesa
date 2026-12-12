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
"""The SSH CLI: same commands, host key check and output handling as legacy 3.0.3."""

from typing import Any, ClassVar

import pytest

from src import esa_ssh
from src.esa_ssh import EsaSsh

from .conftest import FAKE_SSH_PASSWORD, make_asset


class FakeChannel:
    def __init__(self, chunks: list[bytes], exit_status: int = 0) -> None:
        self.chunks = list(chunks)
        self.exit_status = exit_status
        self.command = None
        self.sent: list[str] = []

    def settimeout(self, timeout: float) -> None:
        pass

    def set_combine_stderr(self, combine: bool) -> None:
        pass

    def get_pty(self) -> None:
        pass

    def exec_command(self, command: str) -> None:
        self.command = command

    def recv_ready(self) -> bool:
        return bool(self.chunks)

    def recv(self, size: int) -> bytes:
        return self.chunks.pop(0)

    def send(self, text: str) -> None:
        self.sent.append(text)

    def exit_status_ready(self) -> bool:
        return not self.chunks

    def recv_exit_status(self) -> int:
        return self.exit_status


class FakeClient:
    """Stands in for paramiko.SSHClient."""

    instances: ClassVar[list["FakeClient"]] = []
    connect_error: Exception | None = None
    channel: FakeChannel | None = None

    def __init__(self) -> None:
        self.closed = False
        self.connected: dict[str, Any] | None = None
        self.host_keys = FakeHostKeys()
        FakeClient.instances.append(self)

    def set_missing_host_key_policy(self, policy: Any) -> None:
        self.policy = policy

    def get_host_keys(self) -> "FakeHostKeys":
        return self.host_keys

    def connect(self, **kwargs: Any) -> None:
        if FakeClient.connect_error:
            raise FakeClient.connect_error
        self.connected = kwargs

    def get_transport(self) -> "FakeClient":
        return self

    def open_session(self) -> FakeChannel:
        return FakeClient.channel

    def close(self) -> None:
        self.closed = True


class FakeHostKeys:
    def __init__(self) -> None:
        self.added: list[tuple] = []

    def add(self, *args: Any) -> None:
        self.added.append(args)


@pytest.fixture
def client(monkeypatch):
    FakeClient.instances = []
    FakeClient.connect_error = None
    FakeClient.channel = FakeChannel([b"ok"])
    monkeypatch.setattr(esa_ssh.paramiko, "SSHClient", FakeClient)
    monkeypatch.setattr(esa_ssh.time, "sleep", lambda seconds: None)
    return FakeClient


def run(channel: FakeChannel, client, method: str = "list", **asset) -> tuple:
    client.channel = channel
    ssh = EsaSsh(make_asset(**asset))
    if method == "list":
        return ssh.list_dictionary_items("SOAR_TEST")
    if method == "add":
        return ssh.add_dictionary_item("SOAR_TEST", 'a"b\\c', "msg", cluster_mode=True)
    return ssh.remove_dictionary_item("SOAR_TEST", "v", "msg")


def test_list_runs_the_cli_command_against_the_url_host(client) -> None:
    channel = FakeChannel([b"seedword, 1\n"])
    assert run(channel, client) == (True, "seedword, 1")
    assert channel.command == "dictionaryconfig print SOAR_TEST;"
    connected = client.instances[0].connected
    assert connected["hostname"] == "esa.example"
    assert connected["username"] == "admin"
    assert connected["allow_agent"] is False
    assert client.instances[0].closed is True


def test_add_and_remove_escape_values_and_commit(client) -> None:
    channel = FakeChannel([b""])
    channel.chunks = []
    run(channel, client, "add")
    assert channel.command == (
        'clustermode cluster;dictionaryconfig edit SOAR_TEST new "a\\"b\\\\c";'
        'commit "msg";'
    )
    run(channel, client, "remove")
    assert channel.command == 'dictionaryconfig edit SOAR_TEST delete "v";commit "msg";'


@pytest.mark.parametrize("message", ["a;b", "a\nb"])
def test_commit_messages_with_separators_are_refused(client, message) -> None:
    ssh = EsaSsh(make_asset())
    assert ssh.add_dictionary_item("SOAR_TEST", "v", message) == (
        False,
        "Commit messages cannot contain semicolons or newlines",
    )
    assert client.instances == []


def test_a_host_key_is_required(client) -> None:
    assert run(FakeChannel([]), client, ssh_host_key=None) == (
        False,
        "SSH host public key is required for dictionary actions",
    )


def test_an_invalid_host_key_is_reported(client) -> None:
    success, message = run(FakeChannel([]), client, ssh_host_key="not-a-key")
    assert success is False
    assert message.startswith("Invalid SSH host public key")
    assert client.instances[0].closed is True


def test_connection_failures_give_the_legacy_message_and_close(client) -> None:
    client.connect_error = OSError("timed out")
    assert run(FakeChannel([]), client) == (
        False,
        "SSH connection failed. Verify the SSH credentials and configured host public key",
    )
    assert client.instances[0].closed is True


@pytest.mark.parametrize(
    "output, exit_status",
    [
        (b"Dictionary SOAR_TEST does not exist", 0),
        (b"Invalid arguments", 0),
        (b"something", 1),
    ],
)
def test_cli_errors_and_exit_status_fail(client, output, exit_status) -> None:
    success, message = run(FakeChannel([output], exit_status), client)
    assert success is False
    assert message.startswith(
        "Could not send command: dictionaryconfig print SOAR_TEST;"
    )
    assert f"Exit Status: {exit_status}" in message


@pytest.mark.parametrize(
    "call",
    [
        lambda ssh: ssh.list_dictionary_items("SOAR_TEST", cluster_mode=True),
        lambda ssh: ssh.add_dictionary_item("SOAR_TEST", "v", "m", cluster_mode=True),
        lambda ssh: ssh.remove_dictionary_item(
            "SOAR_TEST", "v", "m", cluster_mode=True
        ),
    ],
    ids=["list", "add", "remove"],
)
def test_cluster_mode_on_a_standalone_esa_fails(client, call) -> None:
    # What a standalone ESA's CLI answers to "clustermode cluster;"
    client.channel = FakeChannel(
        [b"Unknown command or missing feature key: clustermode\n"]
    )
    success, message = call(EsaSsh(make_asset()))

    assert client.channel.command.startswith("clustermode cluster;dictionaryconfig")
    assert success is False
    assert "missing feature key: clustermode" in message


def test_pages_and_password_lines_are_handled(client) -> None:
    channel = FakeChannel(
        [
            f"{FAKE_SSH_PASSWORD}\n".encode(),
            b"one, 1\n-Press Any Key For More-\n",
            b"two, 1\n",
        ]
    )
    success, output = run(channel, client)
    assert success is True
    assert output == "one, 1\ntwo, 1"
    assert "\n" in channel.sent
    assert FAKE_SSH_PASSWORD not in output


def test_utf8_split_across_reads_is_kept(client) -> None:
    text = "café, 1".encode()
    success, output = run(FakeChannel([text[:4], text[4:]]), client)
    assert (success, output) == (True, "café, 1")


def test_invalid_names_are_refused_before_connecting(client) -> None:
    assert EsaSsh(make_asset()).list_dictionary_items("a b")[0] is False
    assert client.instances == []
