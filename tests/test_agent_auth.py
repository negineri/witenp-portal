"""エージェントの認証 (共有鍵とアクセストークン) の検査。"""

from __future__ import annotations

import types

import pytest

from conftest import ROOT, load_script

smb_agent = load_script("smb_agent", ROOT / "smb-agent/smb-agent.py")
inference_key_agent = load_script(
    "inference_key_agent", ROOT / "inference-key-agent/inference-key-agent.py"
)


@pytest.fixture
def agent(issuer, tmp_path):
    config = {
        "portal_key": "portal-key",
        "jwks_url": "https://idp.example/jwks/",
        "audience": issuer.audience,
        "issuer": issuer.issuer,
        "required_group": "tamesareru-members",
    }
    a = smb_agent.Agent(config)
    issuer.patch(a)
    return a


def headers(token, key="portal-key"):
    return {"X-Portal-Key": key, "Authorization": f"Bearer {token}"}


def test_valid_token(agent, issuer):
    assert agent.authenticate(headers(issuer.token())) == "alice"


def test_wrong_portal_key(agent, issuer):
    with pytest.raises(smb_agent.ApiError) as exc:
        agent.authenticate(headers(issuer.token(), key="nope"))
    assert exc.value.code == "invalid_portal_key"


@pytest.mark.parametrize(
    "claims,code",
    [
        ({"aud": "other"}, "invalid_token"),
        ({"iss": "https://evil.example/"}, "invalid_token"),
        ({"exp": 1}, "invalid_token"),
        ({"groups": []}, "not_allowed"),
        ({"preferred_username": ""}, "no_username"),
    ],
)
def test_rejected_tokens(agent, issuer, claims, code):
    with pytest.raises(smb_agent.ApiError) as exc:
        agent.authenticate(headers(issuer.token(**claims)))
    assert exc.value.code == code


def test_inference_key_agent_module_loads():
    assert hasattr(inference_key_agent, "Agent")


class Stop(Exception):
    pass


@pytest.mark.parametrize(
    "reads, sleeps, errors, pruned",
    [
        # 起動の直後だけ読めない: 10 秒後に読み直し、何も出さない
        ([KeyError(), ["alice"]], [10, 300], 0, 1),
        # 読めないまま: 2 回目から毎回出し、鍵は消さない
        ([KeyError(), KeyError(), OSError()], [10, 300, 300], 2, 0),
    ],
)
def test_prune_retries_before_reporting(
    monkeypatch, tmp_path, reads, sleeps, errors, pruned
):
    module = inference_key_agent
    agent = module.Agent(
        {
            "portal_key": "portal-key",
            "jwks_url": "https://idp.example/jwks/",
            "required_group": "tamesareru-members",
            "prune_interval": 300,
            "state_file": str(tmp_path / "keys.json"),
            "map_file": str(tmp_path / "keys.map"),
        }
    )
    results, slept, logged, calls = iter(reads), [], [], []

    def getgrnam(group):
        result = next(results)
        if isinstance(result, Exception):
            raise result
        return types.SimpleNamespace(gr_mem=result)

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == len(sleeps):
            raise Stop

    monkeypatch.setattr(module.grp, "getgrnam", getgrnam)
    monkeypatch.setattr(module.time, "sleep", sleep)
    monkeypatch.setattr(module, "log", lambda level, message: logged.append(level))
    monkeypatch.setattr(agent.keys, "prune", calls.append)
    with pytest.raises(Stop):
        agent.prune_forever()
    assert slept == sleeps
    assert logged == [3] * errors
    assert len(calls) == pruned
