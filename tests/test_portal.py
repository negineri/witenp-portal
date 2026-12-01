from __future__ import annotations

import json

import pytest

from conftest import ROOT, load_script

HEADERS = {
    "X-Forwarded-Preferred-Username": "alice",
    "X-Forwarded-Access-Token": "token",
}


@pytest.fixture(scope="module")
def client(tmp_path_factory, monkeypatch_module):
    config = tmp_path_factory.mktemp("portal") / "portal.json"
    # エージェントには繋がらない (画面は「接続できませんでした」を出す)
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
                "rdp": {
                    "domain": "os1.example",
                    "port": 3389,
                    "username": "rdp",
                    "password": "S3cret!",
                },
            }
        )
    )
    monkeypatch_module.setenv("PORTAL_CONFIG", str(config))
    portal = load_script("portal", ROOT / "portal/portal.py")
    return portal.app.test_client()


@pytest.fixture(scope="module")
def monkeypatch_module():
    with pytest.MonkeyPatch.context() as mp:
        yield mp


def test_requires_oauth2_proxy_headers(client):
    assert client.get("/").status_code == 401


def test_index_survives_unreachable_agents(client):
    res = client.get("/", headers=HEADERS)
    assert res.status_code == 200
    assert "smb01 に接続できませんでした" in res.text
    assert res.headers["Cache-Control"] == "private, no-store"


def test_post_from_other_origin_is_rejected(client):
    res = client.post(
        "/smb/enable", headers=HEADERS | {"Origin": "https://evil.example"}
    )
    assert res.status_code == 403


def test_rdp_page_shows_shared_password(client):
    res = client.get("/rdp", headers=HEADERS)
    assert res.status_code == 200
    assert "S3cret!" in res.text


def test_rdp_file(client):
    res = client.get("/rdp/file?host=CX01", headers=HEADERS)
    assert res.status_code == 200
    assert res.mimetype == "application/x-rdp"
    assert res.headers["Content-Disposition"] == 'attachment; filename="cx01.rdp"'
    body = res.data.decode("utf-16")
    assert body.startswith("full address:s:cx01.os1.example:3389\n")
    assert "password" not in body.replace("prompt for credentials", "")


@pytest.mark.parametrize(
    "host", ["cx01%0Afoo:s:x", "a:3390", "", "-x.example", "a..b", "a" * 64]
)
def test_rdp_file_rejects_bad_hosts(client, host):
    assert client.get(f"/rdp/file?host={host}", headers=HEADERS).status_code == 400
