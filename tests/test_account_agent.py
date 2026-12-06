"""account-agent: 公開鍵の検査と、IPA への書き込みの中身。IPA は手元の偽物にする。"""

from __future__ import annotations

import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from conftest import ROOT, load_script

agent = load_script("account_agent", ROOT / "account-agent/account-agent.py")
ApiError = agent.ApiError


def openssh(private_key, comment="alice@laptop") -> str:
    line = (
        private_key.public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode()
    )
    return f"{line} {comment}" if comment else line


ED = openssh(ed25519.Ed25519PrivateKey.generate())
ED2 = openssh(ed25519.Ed25519PrivateKey.generate(), "second")
ECDSA = openssh(ec.generate_private_key(ec.SECP256R1()), "")
RSA = openssh(rsa.generate_private_key(public_exponent=65537, key_size=3072))
RSA_WEAK = openssh(rsa.generate_private_key(public_exponent=65537, key_size=1024))


@pytest.mark.parametrize("line", [ED, ECDSA, RSA])
def test_parse_accepts_keys(line):
    key = agent.parse_key(line + "\n")
    assert key["line"] == line
    assert key["fingerprint"].startswith("SHA256:")


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen が無い")
def test_fingerprint_matches_ssh_keygen(tmp_path):
    path = tmp_path / "k.pub"
    path.write_text(ED + "\n")
    out = subprocess.run(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out.split()[1] == agent.parse_key(ED)["fingerprint"]


@pytest.mark.parametrize(
    "line,code",
    [
        ("", "invalid_key"),
        ("ssh-ed25519", "invalid_key"),
        ("ssh-ed25519 not-base64!!", "invalid_key"),
        (ED.replace("ssh-ed25519", "ssh-rsa", 1), "invalid_key"),  # 本体の種類と違う
        ("ssh-dss AAAAB3NzaC1kc3MAAACBAP", "unsupported_key_type"),
        ('command="/bin/sh" ' + ED, "unsupported_key_type"),
        (ED + "\n" + ED2, "invalid_key"),
        (RSA_WEAK, "key_too_weak"),
        (ED.split(" alice")[0] + " bad\x01comment", "invalid_comment"),
        (12345, "invalid_key"),
    ],
)
def test_parse_rejects(line, code):
    with pytest.raises(ApiError) as exc:
        agent.parse_key(line)
    assert exc.value.code == code


class FakeIpa:
    def __init__(self):
        self.users = {
            "alice": {"loginshell": ["/bin/sh"], "ipasshpubkey": [ED]},
            "bob": {"loginshell": ["/bin/bash"]},
        }
        self.calls = []

    def call(self, method, args, options):
        self.calls.append((method, args, options))
        user = self.users.get(args[0])
        if user is None:
            return {"error": {"name": "NotFound", "message": "not found"}}
        if method == "user_show":
            # 本物の IPA と同じく、鍵の本体は all のときだけ返し、指紋はいつも返す
            shown = dict(user)
            keys = shown.pop("ipasshpubkey", None)
            if keys:
                shown["sshpubkeyfp"] = [
                    agent.fingerprint_of_line(k) + " (x)" for k in keys
                ]
                if options.get("all"):
                    shown["ipasshpubkey"] = keys
            return {"result": shown}
        if method == "user_mod":
            for k, v in options.items():
                if v is None:
                    user.pop(k, None)
                else:
                    user[k] = v if isinstance(v, list) else [v]
            return {"result": dict(user)}
        raise AssertionError(method)


@pytest.fixture
def ipa():
    return FakeIpa()


@pytest.fixture
def accounts(ipa):
    return agent.Accounts({"shells": ["/bin/bash", "/bin/zsh"], "max_keys": 2}, ipa)


def test_status(accounts):
    s = accounts.status("alice")
    assert s["shell"] == "/bin/sh"
    assert s["shells"] == ["/bin/bash", "/bin/zsh"]
    assert [k["comment"] for k in s["keys"]] == ["alice@laptop"]
    assert accounts.status("bob")["keys"] == []


def test_add_delete_keys(accounts, ipa):
    s = accounts.add_key("alice", {"key": ED2})
    assert len(s["keys"]) == 2
    with pytest.raises(ApiError) as exc:
        accounts.add_key("alice", {"key": ED2})
    assert exc.value.code == "key_exists"
    with pytest.raises(ApiError) as exc:
        accounts.add_key("alice", {"key": RSA})
    assert exc.value.code == "too_many_keys"
    fp = agent.parse_key(ED)["fingerprint"]
    s = accounts.delete_key("alice", {"fingerprint": fp})
    assert [k["comment"] for k in s["keys"]] == ["second"]
    # 最後の 1 本は属性ごと消す
    accounts.delete_key("alice", {"fingerprint": s["keys"][0]["fingerprint"]})
    assert ipa.calls[-2] == ("user_mod", ["alice"], {"ipasshpubkey": None})
    with pytest.raises(ApiError) as exc:
        accounts.delete_key("alice", {"fingerprint": fp})
    assert exc.value.code == "key_not_found"


def test_only_own_account_is_touched(accounts, ipa):
    accounts.add_key("bob", {"key": ED2})
    accounts.set_shell("bob", {"shell": "/bin/zsh"})
    assert {c[1][0] for c in ipa.calls} == {"bob"}
    assert ipa.users["alice"]["loginshell"] == ["/bin/sh"]


def test_shell(accounts, ipa):
    assert accounts.set_shell("alice", {"shell": "/bin/zsh"})["shell"] == "/bin/zsh"
    for bad in ("/bin/sh", "/usr/bin/fish", "/bin/zsh; rm -rf /", None):
        with pytest.raises(ApiError) as exc:
            accounts.set_shell("alice", {"shell": bad})
        assert exc.value.code == "invalid_shell"


def test_unknown_user(accounts):
    with pytest.raises(ApiError) as exc:
        accounts.status("carol")
    assert exc.value.code == "user_not_found"


def test_aci_error_is_not_allowed(accounts, ipa, monkeypatch):
    monkeypatch.setattr(
        ipa,
        "call",
        lambda m, a, o: (
            {"result": {}}
            if m == "user_show"
            else {"error": {"name": "ACIError", "message": "denied"}}
        ),
    )
    with pytest.raises(ApiError) as exc:
        accounts.set_shell("alice", {"shell": "/bin/bash"})
    assert exc.value.code == "not_allowed"


def test_routes(issuer, accounts):
    config = {
        "portal_key": "k",
        "jwks_url": "https://idp.example/jwks/",
        "audience": issuer.audience,
        "issuer": issuer.issuer,
        "required_group": "tamesareru-members",
    }
    a = agent.Agent(config, accounts)
    issuer.patch(a)
    user = a.authenticate(
        {"X-Portal-Key": "k", "Authorization": f"Bearer {issuer.token('bob')}"}
    )
    assert (
        a.handle("PUT", "/v1/account/shell", user, {"shell": "/bin/zsh"})["shell"]
        == "/bin/zsh"
    )
    with pytest.raises(ApiError):
        a.handle("PUT", "/v1/account/../shell", user, {})


def test_refuses_to_write_when_keys_are_not_readable(accounts, ipa, monkeypatch):
    """指紋はあるのに本体が無ければ、書かずに止める (登録済みの鍵を消さない)。"""
    real = ipa.call

    def call(method, args, options):
        if method == "user_show":
            options = options | {"all": False}
        return real(method, args, options)

    monkeypatch.setattr(ipa, "call", call)
    with pytest.raises(ApiError) as exc:
        accounts.add_key("alice", {"key": ED2})
    assert exc.value.code == "ipa_failed"
    assert not any(c[0] == "user_mod" for c in ipa.calls)
