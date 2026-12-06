"""portal の SSH 公開鍵とシェルの画面。account-agent の呼び出しは差し替える。"""

from __future__ import annotations

import json

import pytest

from conftest import ROOT, load_script

HEADERS = {
    "X-Forwarded-Preferred-Username": "alice",
    "X-Forwarded-Access-Token": "token",
    "Origin": "https://portal.example",
}
STATUS = {
    "username": "alice",
    "shell": "/bin/sh",
    "shells": ["/bin/bash", "/bin/zsh"],
    "keys": [
        {"type": "ssh-ed25519", "comment": "alice@laptop", "fingerprint": "SHA256:abc"}
    ],
    "max_keys": 10,
}


@pytest.fixture(scope="module")
def portal(tmp_path_factory):
    config = tmp_path_factory.mktemp("portal") / "portal.json"
    agent = {"url": "https://127.0.0.1:9", "key": "k", "ca_file": "/nonexistent"}
    config.write_text(
        json.dumps(
            {
                "base_url": "https://portal.example",
                "logout_url": "/logout",
                "account_url": "/account-settings",
                "services": [],
                "smb_agent": agent | {"server": "smb01", "min_password_length": 12},
                "inference_agent": agent
                | {"api_base": "https://gpu01", "models": [], "max_conns": {}},
                "account_agent": agent,
                "rdp": {
                    "domain": "os1.example",
                    "port": 3389,
                    "username": "rdp",
                    "password": "x",
                },
            }
        )
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("PORTAL_CONFIG", str(config))
        return load_script("portal_account", ROOT / "portal/portal.py")


@pytest.fixture
def calls(portal, monkeypatch):
    calls = []

    def call(self, method, path, token, body=None):
        calls.append((method, path, body))
        if path == "/v1/account":
            return STATUS
        if path.startswith("/v1/account/"):
            if body == {"key": "bad"}:
                raise portal.AgentError("invalid_key")
            return STATUS
        raise portal.AgentError("unavailable")

    monkeypatch.setattr(portal.Agent, "call", call)
    return calls


@pytest.fixture
def client(portal):
    return portal.app.test_client()


def test_page(client, calls):
    res = client.get("/account", headers=HEADERS)
    assert res.status_code == 200
    assert "SHA256:abc" in res.text and "alice@laptop" in res.text
    assert '<option value="/bin/zsh">' in res.text
    assert "今は <code>/bin/sh</code>" in res.text


def test_index_card(client, calls):
    assert "SSH 公開鍵とシェル" in client.get("/", headers=HEADERS).text


def test_actions(client, calls):
    res = client.post(
        "/account/keys", headers=HEADERS, data={"key": "ssh-ed25519 AAAA x"}
    )
    assert "result=key_added" in res.location
    assert calls[-1] == ("POST", "/v1/account/keys", {"key": "ssh-ed25519 AAAA x"})
    res = client.post("/account/keys", headers=HEADERS, data={"key": "bad"})
    assert "result=invalid_key" in res.location
    client.post(
        "/account/keys/delete", headers=HEADERS, data={"fingerprint": "SHA256:abc"}
    )
    assert calls[-1] == (
        "POST",
        "/v1/account/keys/delete",
        {"fingerprint": "SHA256:abc"},
    )
    client.post("/account/shell", headers=HEADERS, data={"shell": "/bin/zsh"})
    assert calls[-1] == ("PUT", "/v1/account/shell", {"shell": "/bin/zsh"})


def test_message(client, calls):
    assert (
        "公開鍵の形が正しくありません"
        in client.get("/account?result=invalid_key", headers=HEADERS).text
    )


def test_cross_site_post_is_rejected(client, calls):
    h = HEADERS | {"Origin": "https://evil.example"}
    assert (
        client.post("/account/shell", headers=h, data={"shell": "/bin/zsh"}).status_code
        == 403
    )
