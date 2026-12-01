"""vm-agent の依頼 (PR の中身と決まりの検査)。GitHub は手元の偽物にする。"""

from __future__ import annotations

import datetime

import pytest
import yaml

from conftest import ROOT, load_script

vm_agent = load_script("vm_agent", ROOT / "vm-agent/vm-agent.py")
ApiError = vm_agent.ApiError
DIR = "terraform/os1/vm-member/vms"

CONFIG = {
    "vms_dir": DIR,
    "domain": "os1.example",
    "public_domain": "example",
    "labels": ["member-vm"],
    "limits": {"max_vms": 2, "max_days": 90},
    "options": {
        "os": {
            "debian13": {"label": "Debian 13", "kind": "server"},
            "ubuntu-desktop2604": {"label": "Ubuntu Desktop 26.04", "kind": "desktop"},
        },
        "sizes": {
            "server": {"small": {"label": "2 コア"}, "large": {"label": "8 コア"}},
            "desktop": {"small": {"label": "4 コア / 16 GiB"}},
        },
    },
}


class FakeGitHub:
    def __init__(self):
        self.files: dict[str, str] = {}
        self.pulls: list[dict] = []
        self.next_number = 1

    def list_dir(self, path):
        return {
            p.rsplit("/", 1)[1]: "sha" for p in self.files if p.startswith(path + "/")
        }

    def read(self, path):
        return self.files.get(path)

    def open_pulls(self):
        return self.pulls

    def propose(self, branch, path, content, message, title, body, labels):
        number = self.next_number
        self.next_number += 1
        self.pulls.append(
            {
                "number": number,
                "html_url": f"https://github.example/pull/{number}",
                "title": title,
                "head": {"ref": branch},
                "path": path,
                "content": content,
                "body": body,
                "labels": labels,
            }
        )
        return {"number": number, "url": f"https://github.example/pull/{number}"}

    def merge(self, number):
        """管理者がマージしたことにする。"""
        pull = self.pulls.pop([p["number"] for p in self.pulls].index(number))
        if pull["content"] is None:
            del self.files[pull["path"]]
        else:
            self.files[pull["path"]] = pull["content"]


@pytest.fixture
def gh():
    return FakeGitHub()


@pytest.fixture
def req(gh):
    return vm_agent.Requests(CONFIG, gh, None)


def body(**kw):
    return {"name": "dev01", "os": "debian13", "size": "small", "days": 30} | kw


def test_create_opens_pr_with_rendered_file(req, gh):
    result = req.create("alice", body(public_port=8080))
    assert result["pull_request"]["number"] == 1
    pull = gh.pulls[0]
    assert pull["path"] == f"{DIR}/alice-dev01.yaml"
    assert pull["head"]["ref"].startswith("member-vm/alice/alice-dev01/create-")
    assert pull["labels"] == ["member-vm"]
    vm = yaml.safe_load(pull["content"])
    expires = vm_agent.today() + datetime.timedelta(days=30)
    assert vm == {
        "name": "alice-dev01",
        "owner": "alice",
        "os": "debian13",
        "size": "small",
        "expires": expires.isoformat(),
        "public_port": 8080,
        "created_by": "alice",
    }
    assert "https://alice-dev01.example/" in pull["body"]


@pytest.mark.parametrize(
    "kw,code",
    [
        ({"name": "Dev"}, "invalid_name"),
        ({"name": "-dev"}, "invalid_name"),
        ({"name": "a" * 21}, "invalid_name"),
        ({"name": "x\nowner: bob"}, "invalid_name"),
        ({"os": "windows"}, "invalid_os"),
        ({"size": "huge"}, "invalid_size"),
        ({"os": "ubuntu-desktop2604", "size": "large"}, "invalid_size"),
        ({"days": 0}, "invalid_days"),
        ({"days": 91}, "invalid_days"),
        ({"days": "30"}, "invalid_days"),
        ({"days": True}, "invalid_days"),
        ({"public_port": 0}, "invalid_port"),
        ({"public_port": 65536}, "invalid_port"),
        ({"public_port": "80"}, "invalid_port"),
    ],
)
def test_create_rejects(req, gh, kw, code):
    with pytest.raises(ApiError) as exc:
        req.create("alice", body(**kw))
    assert exc.value.code == code
    assert gh.pulls == []


def test_name_taken_and_limit_count_pending_requests(req, gh):
    req.create("alice", body())
    with pytest.raises(ApiError) as exc:
        req.create("alice", body())
    assert exc.value.code == "name_taken"
    req.create("alice", body(name="dev02"))
    with pytest.raises(ApiError) as exc:
        req.create("alice", body(name="dev03"))
    assert exc.value.code == "too_many_vms"
    # ほかの人の上限とは別
    req.create("bob", body())


def test_owner_only_and_one_request_per_vm(req, gh):
    req.create("alice", body())
    gh.merge(1)
    with pytest.raises(ApiError) as exc:
        req.delete("bob", "alice-dev01")
    assert exc.value.code == "not_found"
    req.extend("alice", "alice-dev01", {"days": 60})
    with pytest.raises(ApiError) as exc:
        req.delete("alice", "alice-dev01")
    assert exc.value.code == "pending_request"


def test_extend_public_delete(req, gh):
    req.create("alice", body())
    gh.merge(1)
    req.extend("alice", "alice-dev01", {"days": 90})
    expires = (vm_agent.today() + datetime.timedelta(days=90)).isoformat()
    assert yaml.safe_load(gh.pulls[0]["content"])["expires"] == expires
    gh.merge(2)

    with pytest.raises(ApiError) as exc:
        req.set_public("alice", "alice-dev01", {"public_port": None})
    assert exc.value.code == "no_change"
    req.set_public("alice", "alice-dev01", {"public_port": 3000})
    assert yaml.safe_load(gh.pulls[0]["content"])["public_port"] == 3000
    gh.merge(3)

    req.delete("alice", "alice-dev01")
    assert gh.pulls[0]["content"] is None
    gh.merge(4)
    assert gh.files == {}


def test_status_lists_own_vms_and_requests(req, gh):
    req.create("alice", body())
    gh.merge(1)
    req.create("alice", body(name="dev02"))
    req.create("bob", body())
    req.extend("alice", "alice-dev01", {"days": 10})
    status = req.status("alice")
    assert [v["name"] for v in status["vms"]] == ["alice-dev01"]
    assert status["vms"][0]["pending"]["action"] == "extend"
    assert status["vms"][0]["fqdn"] == "alice-dev01.os1.example"
    assert [r["name"] for r in status["requested"]] == ["alice-dev02"]


def test_sweep_removes_expired_once(req, gh, monkeypatch):
    req.create("alice", body(days=1))
    gh.merge(1)
    assert req.sweep() == 0
    later = vm_agent.today() + datetime.timedelta(days=2)
    monkeypatch.setattr(vm_agent, "today", lambda: later)
    assert req.sweep() == 1
    assert gh.pulls[0]["content"] is None
    assert gh.pulls[0]["head"]["ref"].startswith("member-vm/alice/alice-dev01/expire-")
    assert req.sweep() == 0


def test_render_matches_terraform_rules():
    text = vm_agent.render(
        {
            "name": "alice-dev01",
            "owner": "alice",
            "os": "debian13",
            "size": "small",
            "expires": "2027-01-31",
            "public_port": None,
        }
    )
    assert yaml.safe_load(text)["expires"] == "2027-01-31"
    assert "public_port" not in text


def test_agent_routes(issuer):
    gh = FakeGitHub()
    config = CONFIG | {
        "portal_key": "k",
        "jwks_url": "https://idp.example/jwks/",
        "audience": issuer.audience,
        "issuer": issuer.issuer,
        "required_group": "tamesareru-members",
    }
    agent = vm_agent.Agent(config, vm_agent.Requests(config, gh, None))
    issuer.patch(agent)
    user = agent.authenticate(
        {"X-Portal-Key": "k", "Authorization": f"Bearer {issuer.token('alice')}"}
    )
    agent.handle("POST", "/v1/vms", user, body())
    gh.merge(1)
    agent.handle("PUT", "/v1/vms/alice-dev01/public", user, {"public_port": 80})
    assert gh.pulls[-1]["head"]["ref"].startswith("member-vm/alice/alice-dev01/public-")
    with pytest.raises(ApiError) as exc:
        agent.handle("DELETE", "/v1/vms/../../etc", user, {})
    assert exc.value.code == "not_found"


def test_github_404_is_an_error_not_an_empty_list(monkeypatch):
    """権限の無いトークンは private のリポジトリに 404 を返す。0 台と取り違えない。"""
    gh = vm_agent.GitHub({"repo": "o/r", "token": "t"})
    monkeypatch.setattr(gh, "request", lambda *a, **kw: None)
    for call in (lambda: gh.list_dir(DIR), gh.open_pulls):
        with pytest.raises(ApiError) as exc:
            call()
        assert exc.value.code == "github_failed"
    req = vm_agent.Requests(CONFIG, gh, None)
    with pytest.raises(ApiError):
        req.status("alice")
