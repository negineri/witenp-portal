"""エージェントの認証 (共有鍵とアクセストークン) の検査。"""

from __future__ import annotations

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
