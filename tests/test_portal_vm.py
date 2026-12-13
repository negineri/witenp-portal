"""portal の VM の画面。vm-agent への呼び出しは差し替える。"""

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
    "today": "2026-12-01",
    "domain": "os1.example",
    "public_domain": "example",
    "limits": {"max_vms": 2, "max_days": 90},
    "options": {
        "os": {
            "debian13": {"label": "Debian 13", "kind": "server"},
            "ubuntu-desktop2604": {"label": "Ubuntu Desktop 26.04", "kind": "desktop"},
            "windows-server2025": {"label": "Windows Server 2025", "kind": "windows"},
        },
        "sizes": {
            "server": {"small": {"label": "2 コア / 4 GiB / 32 GiB"}},
            "desktop": {"small": {"label": "4 コア / 16 GiB / 64 GiB"}},
            "windows": {"small": {"label": "2 コア / 4 GiB / 64 GiB"}},
        },
    },
    "windows": {"min_password_length": 12},
    "vms": [
        {
            "name": "alice-desk01",
            "fqdn": "alice-desk01.os1.example",
            "os": "ubuntu-desktop2604",
            "size": "small",
            "expires": "2026-11-30",
            "public_port": 8080,
            "public_url": "https://alice-desk01.example/",
            "created": True,
            "ip": "10.0.0.5",
            "pending": None,
        },
        {
            "name": "alice-win01",
            "fqdn": "alice-win01.os1.example",
            "os": "windows-server2025",
            "size": "small",
            "expires": "2027-01-30",
            "public_port": None,
            "public_url": None,
            "created": True,
            "ip": "10.0.0.6",
            "pending": None,
        },
    ],
    "requested": [{"name": "alice-dev02", "number": 7, "action": "create"}],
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
                "account_url": "/account",
                "services": [],
                "smb_agent": agent | {"server": "smb01", "min_password_length": 12},
                "inference_agent": agent
                | {"api_base": "https://gpu01", "models": [], "max_conns": {}},
                "vm_agent": agent,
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
        module = load_script("portal_vm", ROOT / "portal/portal.py")
    return module


@pytest.fixture
def calls(portal, monkeypatch):
    calls = []

    def call(self, method, path, token, body=None):
        calls.append((self.url, method, path, body))
        if path == "/v1/vms" and method == "GET":
            return STATUS
        if self.url == "https://127.0.0.1:9":
            if path.endswith("/password"):
                return {"status": "ok"}
            if path.startswith("/v1/vms"):
                return {
                    "pull_request": {"number": 12, "url": "https://github.example/12"}
                }
        raise portal.AgentError("unavailable")

    monkeypatch.setattr(portal.Agent, "call", call)
    return calls


@pytest.fixture
def client(portal):
    return portal.app.test_client()


def test_vm_page(client, calls):
    res = client.get("/vm", headers=HEADERS)
    assert res.status_code == 200
    assert "alice-desk01.os1.example" in res.text
    assert "過ぎています" in res.text
    assert "https://alice-desk01.example/" in res.text
    assert "依頼 #7 が承認待ち" in res.text
    assert "リモートデスクトップ" in res.text


def test_index_card(client, calls):
    res = client.get("/", headers=HEADERS)
    assert "2 台 (依頼中 1)" in res.text


def test_create(client, calls):
    res = client.post(
        "/vm/create",
        headers=HEADERS,
        data={
            "name": "dev01",
            "os": "debian13",
            "size": "small",
            "days": "30",
            "public_port": "",
        },
    )
    assert res.status_code == 302
    assert "result=requested" in res.location and "pr=12" in res.location
    assert calls[-1][1:] == (
        "POST",
        "/v1/vms",
        {
            "name": "dev01",
            "os": "debian13",
            "size": "small",
            "days": 30,
            "public_port": None,
        },
    )


def test_public_disable_and_port(client, calls):
    client.post("/vm/alice-desk01/public", headers=HEADERS, data={"disable": "1"})
    assert calls[-1][1:] == (
        "PUT",
        "/v1/vms/alice-desk01/public",
        {"public_port": None},
    )
    client.post(
        "/vm/alice-desk01/public", headers=HEADERS, data={"public_port": "3000"}
    )
    assert calls[-1][3] == {"public_port": 3000}
    res = client.post(
        "/vm/alice-desk01/public", headers=HEADERS, data={"public_port": ""}
    )
    assert "result=invalid_port" in res.location


def test_delete_requires_typed_name(client, calls):
    res = client.post("/vm/alice-desk01/delete", headers=HEADERS, data={"confirm": "x"})
    assert "result=confirm_mismatch" in res.location
    assert not any(c[1] == "DELETE" for c in calls)
    client.post(
        "/vm/alice-desk01/delete", headers=HEADERS, data={"confirm": "alice-desk01"}
    )
    assert calls[-1][1:3] == ("DELETE", "/v1/vms/alice-desk01")


def test_bad_names_never_reach_the_agent(client, calls):
    res = client.post("/vm/..%2Fetc/extend", headers=HEADERS, data={"days": "1"})
    assert res.status_code == 404


def test_result_message(client, calls):
    res = client.get("/vm?result=requested&pr=12", headers=HEADERS)
    assert "依頼を出しました" in res.text and "(依頼 #12)" in res.text


def test_windows_vm(client, calls):
    page = client.get("/vm", headers=HEADERS).get_data(as_text=True)
    assert "/vm/alice-win01/password" in page
    assert "/vm/alice-win01/rdp" in page
    # Desktop には Windows のパスワードの欄を出さない
    assert "/vm/alice-desk01/password" not in page
    assert "<th>Windows</th>" in page


def test_windows_password(client, calls):
    form = {"password": "Correct-Horse-9", "password_confirm": "Correct-Horse-9"}
    res = client.post("/vm/alice-win01/password", headers=HEADERS, data=form)
    assert res.status_code == 302
    assert "result=password_set" in res.headers["Location"]
    assert calls[-1][1:] == (
        "PUT",
        "/v1/vms/alice-win01/password",
        {"password": "Correct-Horse-9"},
    )
    form["password_confirm"] = "other"
    res = client.post("/vm/alice-win01/password", headers=HEADERS, data=form)
    assert "result=password_mismatch" in res.headers["Location"]
    assert len([c for c in calls if c[2].endswith("/password")]) == 1


def test_windows_rdp_file(client, calls):
    res = client.get("/vm/alice-win01/rdp", headers=HEADERS)
    text = res.get_data().decode("utf-16")
    assert "full address:s:alice-win01.os1.example:3389" in text
    assert "username:s:alice" in text
    assert "password" not in text
    assert client.get("/vm/..%2Fx/rdp", headers=HEADERS).status_code == 404
