#!/usr/bin/python3
"""ポータル (portal01) から、メンバーが自分の VM を頼むための API。

VM そのものは作らない。ansible-witenp の terraform/os1/vm-member/vms/<name>.yaml を
足す・変える・消す PR を作り、管理者がマージすると CI が apply する
(ansible-witenp の docs/member-vm.md)。

リクエストには smb-agent と同じ 2 つの資格情報を要求する。

  X-Portal-Key           ポータルとの共有鍵
  Authorization: Bearer  利用者が Authentik から受け取ったアクセストークン (JWT)

持ち主はトークンの preferred_username (= FreeIPA の uid) で決め、ポータルからは受け取らない。

  GET    /healthz                    死活監視用 (認証なし)
  GET    /v1/vms                     自分の VM と、承認待ちの依頼
  POST   /v1/vms                     作る {"name", "os", "size", "days", "public_port"}
  POST   /v1/vms/<name>/extend       期限を延ばす {"days"} (今日から数え直す)
  PUT    /v1/vms/<name>/public       公開を変える {"public_port": <番号> | null}
  DELETE /v1/vms/<name>              消す
  PUT    /v1/vms/<name>/password     Windows のパスワードを決める {"password"}

依頼はどれも PR になり、応答には PR の番号と URL を返す。1 台に開いている依頼は 1 本だけ。

Windows の VM は IPA に参加できないので、持ち主はローカルのアカウント (uid と同じ名前) で
ログインする。そのパスワードは PR にせず、vm-agent が VM に SSH (Administrator、鍵) で入って
決める。アカウントが無ければ作り、Administrators と Remote Desktop Users に入れる。

  vm-agent --config <path> sweep

期限 (expires) が過ぎた VM を消す PR を出す (systemd の timer から毎日流す)。

ログは標準出力に書き、行頭の <N> で journald に syslog の重要度を伝える。
利用者の依頼は 1 件ごとに info で出す (監査ログ)。
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hmac
import json
import re
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

import jwt
import yaml

MAX_BODY_BYTES = 4096
TZ = ZoneInfo("Asia/Tokyo")
# PR のブランチ名の頭。一覧で自分の依頼を見分けるのに使う
BRANCH_PREFIX = "member-vm/"
SUFFIX_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,18}[a-z0-9])?")
USERNAME_RE = re.compile(r"[a-z][a-z0-9]*")


def log(level: int, message: str) -> None:
    """journald が解釈する <N> 付きで 1 行ずつ出す (3=err, 4=warning, 6=info)。"""
    for line in message.splitlines() or [""]:
        print(f"<{level}>{line}", flush=True)


def today() -> datetime.date:
    return datetime.datetime.now(TZ).date()


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


# --- GitHub ---------------------------------------------------------------- #


class GitHub:
    """ansible-witenp の読み書き。トークンは contents と pull requests の書き込みだけを持つ。"""

    def __init__(self, config: dict):
        self.api = config.get("api", "https://api.github.com").rstrip("/")
        self.repo = config["repo"]
        self.base = config.get("base", "main")
        self.token = config["token"]

    def request(self, method: str, path: str, body: dict | None = None):
        url = path if path.startswith("https://") else f"{self.api}{path}"
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "witenp-vm-agent",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as res:
                data = res.read()
                return json.loads(data) if data else None
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            detail = exc.read()[:500].decode(errors="replace")
            log(3, f"GitHub {method} {path} failed: {exc.code} {detail}")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "github_failed") from exc
        except (urllib.error.URLError, OSError) as exc:
            log(3, f"cannot reach GitHub: {exc}")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "github_unreachable") from exc

    def list_dir(self, path: str) -> dict[str, str]:
        """main の path にあるファイル名 → sha。"""
        quoted = urllib.parse.quote(path)
        items = self.request(
            "GET", f"/repos/{self.repo}/contents/{quoted}?ref={self.base}"
        )
        if items is None:
            # 置き場所はいつもある。404 はトークンからリポジトリが見えないとき (private の
            # リポジトリは権限が無いと 404 になる)。「0 台」と取り違えないよう失敗にする
            log(
                3,
                f"GitHub: {self.repo}/{path} not found; check the token's repository access",
            )
            raise ApiError(HTTPStatus.BAD_GATEWAY, "github_failed")
        return {i["name"]: i["sha"] for i in items if i.get("type") == "file"}

    def read(self, path: str) -> str | None:
        quoted = urllib.parse.quote(path)
        item = self.request(
            "GET", f"/repos/{self.repo}/contents/{quoted}?ref={self.base}"
        )
        if item is None:
            return None
        return base64.b64decode(item["content"]).decode()

    def open_pulls(self) -> list[dict]:
        pulls = []
        for page in range(1, 11):
            batch = self.request(
                "GET",
                f"/repos/{self.repo}/pulls?state=open&base={self.base}&per_page=100&page={page}",
            )
            if batch is None:
                log(
                    3,
                    f"GitHub: cannot list pull requests of {self.repo}; check the token",
                )
                raise ApiError(HTTPStatus.BAD_GATEWAY, "github_failed")
            pulls += batch
            if not batch or len(batch) < 100:
                break
        return [p for p in pulls if p["head"]["ref"].startswith(BRANCH_PREFIX)]

    def propose(
        self,
        branch: str,
        path: str,
        content: str | None,
        message: str,
        title: str,
        body: str,
        labels: list[str],
    ) -> dict:
        """main から branch を作り、path を書く (content が None なら消す) PR を開く。"""
        head = self.request("GET", f"/repos/{self.repo}/git/ref/heads/{self.base}")
        if head is None:
            log(3, f"GitHub: {self.repo} branch {self.base} not found; check the token")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "github_failed")
        self.request(
            "POST",
            f"/repos/{self.repo}/git/refs",
            {"ref": f"refs/heads/{branch}", "sha": head["object"]["sha"]},
        )
        quoted = urllib.parse.quote(path)
        current = self.request(
            "GET", f"/repos/{self.repo}/contents/{quoted}?ref={branch}"
        )
        change: dict = {"message": message, "branch": branch}
        if current is not None:
            change["sha"] = current["sha"]
        if content is None:
            self.request("DELETE", f"/repos/{self.repo}/contents/{quoted}", change)
        else:
            change["content"] = base64.b64encode(content.encode()).decode()
            self.request("PUT", f"/repos/{self.repo}/contents/{quoted}", change)
        pull = self.request(
            "POST",
            f"/repos/{self.repo}/pulls",
            {"title": title, "head": branch, "base": self.base, "body": body},
        )
        if labels:
            self.request(
                "POST",
                f"/repos/{self.repo}/issues/{pull['number']}/labels",
                {"labels": labels},
            )
        return {"number": pull["number"], "url": pull["html_url"]}


# --- NetBox ---------------------------------------------------------------- #


class NetBox:
    """VM ができたか (NetBox にあるか) と IP を見る。読み取り専用のトークンで足りる。"""

    def __init__(self, config: dict):
        self.url = config["url"].rstrip("/")
        self.token = config["token"]

    def vm(self, fqdn: str) -> dict | None:
        query = urllib.parse.urlencode({"name": fqdn})
        req = urllib.request.Request(
            f"{self.url}/api/virtualization/virtual-machines/?{query}",
            headers={
                "Authorization": f"Token {self.token}",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as res:
                results = json.load(res).get("results") or []
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log(4, f"cannot read NetBox for {fqdn}: {exc}")
            return None
        if not results:
            return {}
        ip = (results[0].get("primary_ip4") or {}).get("address", "")
        return {"id": results[0].get("id"), "ip": ip.split("/")[0] or None}


# --- Windows --------------------------------------------------------------- #

# Windows に渡す PowerShell。パスワードは base64 にして埋め、コマンドラインに出さない
# (標準入力で渡す)。グループは表示名ではなく既知の SID で指す
WINDOWS_PASSWORD_SCRIPT = """\
$ErrorActionPreference = 'Stop'
$u = '{username}'
$p = ConvertTo-SecureString ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{password}'))) -AsPlainText -Force
try {{ if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) {{ Set-LocalUser -Name $u -Password $p -PasswordNeverExpires $true }} else {{ New-LocalUser -Name $u -Password $p -PasswordNeverExpires -AccountNeverExpires | Out-Null }} }} catch [Microsoft.PowerShell.Commands.InvalidPasswordException] {{ 'WITENP-REJECTED'; exit 0 }}
foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555') {{ if (-not (Get-LocalGroupMember -SID $sid | Where-Object {{ $_.Name -like "*\\$u" }})) {{ Add-LocalGroupMember -SID $sid -Member $u }} }}
'WITENP-OK'
"""


class Windows:
    """持ち主の Windows の VM に SSH で入り、ローカルのアカウントのパスワードを決める。

    鍵は Terraform が cloud-init で Administrator に入れる (ansible-witenp の
    docs/windows-vm.md)。ホストの鍵は最初の接続で覚える。同じ名前で作り直した VM と
    取り違えないよう、NetBox の VM の ID を別名に含める。
    """

    def __init__(self, config: dict):
        self.ssh_key = config["ssh_key"]
        self.known_hosts = config["known_hosts"]
        self.user = config.get("user", "Administrator")
        self.timeout = config.get("timeout", 90)

    def set_password(self, alias: str, ip: str, username: str, password: str) -> None:
        script = WINDOWS_PASSWORD_SCRIPT.format(
            username=username,
            password=base64.b64encode(password.encode()).decode(),
        )
        command = [
            "ssh",
            "-i",
            self.ssh_key,
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"HostKeyAlias={alias}",
            "-o",
            "ConnectTimeout=10",
            f"{self.user}@{ip}",
            "powershell -NoProfile -NonInteractive -Command -",
        ]
        try:
            result = subprocess.run(
                command,
                input=script,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            log(3, f"{alias}: SSH timed out")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "vm_unreachable") from exc
        if "WITENP-REJECTED" in result.stdout:
            raise ApiError(HTTPStatus.BAD_REQUEST, "password_rejected")
        if result.returncode != 0 or "WITENP-OK" not in result.stdout:
            detail = (result.stderr or result.stdout)[-500:]
            log(
                3, f"{alias}: setting the password failed: {result.returncode} {detail}"
            )
            raise ApiError(HTTPStatus.BAD_GATEWAY, "vm_unreachable")


# --- VM の依頼 ------------------------------------------------------------- #


class Requests:
    """vms/<name>.yaml の読み書きと、決まりの検査 (Terraform の vms.tf と同じ)。"""

    def __init__(
        self,
        config: dict,
        github: GitHub,
        netbox: NetBox | None,
        windows: Windows | None = None,
    ):
        self.config = config
        self.github = github
        self.netbox = netbox
        self.windows = windows
        self.dir = config["vms_dir"].rstrip("/")
        self.limits = config["limits"]
        self.options = config["options"]

    # --- 読む ------------------------------------------------------------ #

    def all_vms(self) -> dict[str, dict]:
        vms = {}
        for file_name in self.github.list_dir(self.dir):
            if not file_name.endswith(".yaml"):
                continue
            text = self.github.read(f"{self.dir}/{file_name}")
            try:
                vm = yaml.safe_load(text or "")
            except yaml.YAMLError:
                log(4, f"cannot parse {file_name}")
                continue
            if isinstance(vm, dict) and vm.get("name"):
                vm["expires"] = str(vm.get("expires", ""))[:10]
                vms[vm["name"]] = vm
        return vms

    def pending(self, pulls: list[dict]) -> dict[str, dict]:
        """VM の名前 → 開いている依頼 (ブランチ member-vm/<owner>/<name>/<action>-<時刻>)。"""
        result = {}
        for p in pulls:
            parts = p["head"]["ref"][len(BRANCH_PREFIX) :].split("/")
            if len(parts) != 3:
                continue
            owner, name, action = parts
            result[name] = {
                "owner": owner,
                "action": action.split("-")[0],
                "number": p["number"],
                "url": p["html_url"],
                "title": p["title"],
            }
        return result

    def status(self, username: str) -> dict:
        vms = self.all_vms()
        pending = self.pending(self.github.open_pulls())
        domain = self.config["domain"]
        mine = []
        for name, vm in sorted(vms.items()):
            if vm.get("owner") != username:
                continue
            fqdn = f"{name}.{domain}"
            nb = self.netbox.vm(fqdn) if self.netbox else None
            mine.append(
                vm
                | {
                    "fqdn": fqdn,
                    "public_url": self.public_url(name, vm.get("public_port")),
                    "created": bool(nb) if nb is not None else None,
                    "ip": (nb or {}).get("ip"),
                    "pending": pending.get(name),
                }
            )
        requested = [
            {"name": name} | p
            for name, p in sorted(pending.items())
            if p["owner"] == username and name not in vms
        ]
        return {
            "username": username,
            "vms": mine,
            "requested": requested,
            "today": today().isoformat(),
            "limits": self.limits,
            "options": self.options,
            "domain": domain,
            "public_domain": self.config["public_domain"],
            "windows": {
                "min_password_length": self.windows_config().get(
                    "min_password_length", 12
                )
            },
        }

    def windows_config(self) -> dict:
        return self.config.get("windows") or {}

    def public_url(self, name: str, port) -> str | None:
        if port is None:
            return None
        return f"https://{name}.{self.config['public_domain']}/"

    # --- 検査 ------------------------------------------------------------ #

    def days(self, body: dict) -> int:
        days = body.get("days")
        if not isinstance(days, int) or isinstance(days, bool):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_days")
        if not 1 <= days <= self.limits["max_days"]:
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_days")
        return days

    def public_port(self, body: dict) -> int | None:
        port = body.get("public_port")
        if port is None:
            return None
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_port")
        return port

    def own(self, username: str, name: str) -> tuple[dict, dict]:
        """自分の VM を返す。開いている依頼があれば断る (1 台に 1 本)。"""
        vms = self.all_vms()
        vm = vms.get(name)
        if vm is None or vm.get("owner") != username:
            raise ApiError(HTTPStatus.NOT_FOUND, "not_found")
        pending = self.pending(self.github.open_pulls())
        if name in pending:
            raise ApiError(HTTPStatus.CONFLICT, "pending_request")
        return vm, vms

    # --- 書く ------------------------------------------------------------ #

    def create(self, username: str, body: dict) -> dict:
        if not USERNAME_RE.fullmatch(username):
            raise ApiError(HTTPStatus.FORBIDDEN, "username_not_allowed")
        suffix = body.get("name")
        if not isinstance(suffix, str) or not SUFFIX_RE.fullmatch(suffix):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_name")
        name = f"{username}-{suffix}"
        os_name = body.get("os")
        if os_name not in self.options["os"]:
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_os")
        size = body.get("size")
        if size not in self.options["sizes"][self.options["os"][os_name]["kind"]]:
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_size")
        days = self.days(body)
        port = self.public_port(body)

        vms = self.all_vms()
        pending = self.pending(self.github.open_pulls())
        if name in vms or name in pending:
            raise ApiError(HTTPStatus.CONFLICT, "name_taken")
        count = sum(1 for v in vms.values() if v.get("owner") == username)
        count += sum(
            1 for n, p in pending.items() if p["owner"] == username and n not in vms
        )
        if count >= self.limits["max_vms"]:
            raise ApiError(HTTPStatus.CONFLICT, "too_many_vms")

        vm = {
            "name": name,
            "owner": username,
            "os": os_name,
            "size": size,
            "expires": (today() + datetime.timedelta(days=days)).isoformat(),
            "public_port": port,
            "created_by": username,
        }
        return self.write(username, vm, "create", f"member-vm: {name} を作る")

    def extend(self, username: str, name: str, body: dict) -> dict:
        vm, _ = self.own(username, name)
        days = self.days(body)
        vm["expires"] = (today() + datetime.timedelta(days=days)).isoformat()
        return self.write(
            username,
            vm,
            "extend",
            f"member-vm: {name} の期限を {vm['expires']} に延ばす",
        )

    def set_public(self, username: str, name: str, body: dict) -> dict:
        vm, _ = self.own(username, name)
        port = self.public_port(body)
        if vm.get("public_port") == port:
            raise ApiError(HTTPStatus.CONFLICT, "no_change")
        vm["public_port"] = port
        title = (
            f"member-vm: {name} を公開する (ポート {port})"
            if port is not None
            else f"member-vm: {name} の公開をやめる"
        )
        return self.write(username, vm, "public", title)

    def delete(self, username: str, name: str, reason: str = "") -> dict:
        vm, _ = self.own(username, name)
        return self.write(
            username, vm, "delete", f"member-vm: {name} を消す{reason}", remove=True
        )

    def write(
        self, username: str, vm: dict, action: str, title: str, remove: bool = False
    ) -> dict:
        stamp = datetime.datetime.now(TZ).strftime("%Y%m%d%H%M%S")
        branch = f"{BRANCH_PREFIX}{vm['owner']}/{vm['name']}/{action}-{stamp}"
        path = f"{self.dir}/{vm['name']}.yaml"
        pull = self.github.propose(
            branch=branch,
            path=path,
            content=None if remove else render(vm),
            message=f"{title}\n\nRequested by {username} on the portal (vm-agent).",
            title=title,
            body=self.pull_body(username, vm, action),
            labels=self.config.get("labels", []),
        )
        log(6, f"{username}: {action} {vm['name']} -> PR #{pull['number']}")
        return {"pull_request": pull}

    def pull_body(self, username: str, vm: dict, action: str) -> str:
        what = {
            "create": "VM を作る",
            "extend": "期限を延ばす",
            "public": "公開を変える",
            "delete": "VM を消す (ディスクの中身も消える)",
            "expire": "期限が過ぎたので消す (ディスクの中身も消える)",
        }[action]
        spec = self.options["sizes"][self.options["os"][vm["os"]]["kind"]].get(
            vm["size"], {}
        )
        public = self.public_url(vm["name"], vm.get("public_port"))
        rows = [
            ("依頼", what),
            ("頼んだ人", f"`{username}`"),
            ("持ち主", f"`{vm['owner']}`"),
            ("FQDN", f"`{vm['name']}.{self.config['domain']}`"),
            ("OS", self.options["os"][vm["os"]]["label"]),
            ("大きさ", f"{vm['size']} ({spec.get('label', '')})"),
            ("期限", vm["expires"]),
            ("公開", f"{public} → ポート {vm['public_port']}" if public else "しない"),
        ]
        table = "\n".join(f"| {k} | {v} |" for k, v in rows)
        return (
            "portal (vm-agent) が作った依頼。中身を確かめてからマージすると、CI が apply する。\n\n"
            f"| 項目 | 内容 |\n| --- | --- |\n{table}\n\n"
            "確かめること (docs/member-vm.md の「管理者の確認」):\n\n"
            "- [ ] 大きさと台数が妥当で、クラスタのメモリに空きがある\n"
            "- [ ] 公開するなら、何を出すのか分かっている\n"
            "- [ ] plan コメントの中身がこの表のとおり\n"
        )

    # --- Windows のパスワード ------------------------------------------------ #

    def check_password(self, username: str, password) -> str:
        """Windows の既定の決まり (長さと、4 種の文字のうち 3 種、名前を含まない) を先に見る。"""
        if not isinstance(password, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "password_too_short")
        if len(password) < self.windows_config().get("min_password_length", 12):
            raise ApiError(HTTPStatus.BAD_REQUEST, "password_too_short")
        if len(password) > 128:
            raise ApiError(HTTPStatus.BAD_REQUEST, "password_too_long")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in password):
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "password_contains_control_characters"
            )
        kinds = [
            any(c.isupper() for c in password),
            any(c.islower() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
        if sum(kinds) < 3 or username.lower() in password.lower():
            raise ApiError(HTTPStatus.BAD_REQUEST, "password_too_simple")
        return password

    def set_password(self, username: str, name: str, body: dict) -> dict:
        vm = self.all_vms().get(name)
        if vm is None or vm.get("owner") != username:
            raise ApiError(HTTPStatus.NOT_FOUND, "not_found")
        kind = self.options["os"].get(vm.get("os"), {}).get("kind")
        if kind != "windows" or self.windows is None:
            raise ApiError(HTTPStatus.BAD_REQUEST, "not_windows")
        password = self.check_password(username, body.get("password"))
        nb = self.netbox.vm(f"{name}.{self.config['domain']}") if self.netbox else None
        if not nb or not nb.get("ip"):
            raise ApiError(HTTPStatus.CONFLICT, "not_ready")
        self.windows.set_password(f"{name}-{nb['id']}", nb["ip"], username, password)
        log(6, f"{username}: set the Windows password on {name}")
        return {"status": "ok"}

    # --- 期限切れ ---------------------------------------------------------- #

    def sweep(self) -> int:
        vms = self.all_vms()
        pending = self.pending(self.github.open_pulls())
        opened = 0
        for name, vm in sorted(vms.items()):
            try:
                expires = datetime.date.fromisoformat(vm["expires"])
            except ValueError:
                log(4, f"{name}: cannot read expires {vm['expires']!r}")
                continue
            if expires >= today():
                continue
            if name in pending:
                if pending[name]["action"] in ("delete", "expire"):
                    continue
                log(6, f"{name} expired on {expires} but has an open request")
                continue
            self.write(
                "vm-agent",
                vm,
                "expire",
                f"member-vm: {name} の期限 ({vm['expires']}) が過ぎたので消す",
                remove=True,
            )
            opened += 1
        log(6, f"sweep: {opened} expired VM(s)")
        return opened


def render(vm: dict) -> str:
    """vms/<name>.yaml。項目の順と書き方を揃え、PR の差分を読みやすくする。"""
    lines = [
        "# portal (vm-agent) が書いた。docs/member-vm.md",
        f"name: {vm['name']}",
        f"owner: {vm['owner']}",
        f"os: {vm['os']}",
        f"size: {vm['size']}",
        f'expires: "{vm["expires"]}"',
    ]
    if vm.get("public_port") is not None:
        lines.append(f"public_port: {int(vm['public_port'])}")
    lines.append(f"created_by: {vm.get('created_by') or vm['owner']}")
    return "\n".join(lines) + "\n"


# --- 認証と API ------------------------------------------------------------ #


class Agent:
    def __init__(self, config: dict, requests: Requests):
        self.config = config
        self.requests = requests
        self.portal_key = config["portal_key"].encode()
        # 鍵の取得結果はキャッシュされ、知らない kid が来たときだけ取り直す
        self.jwks = jwt.PyJWKClient(config["jwks_url"], cache_keys=True, timeout=10)
        self.jwks_lock = threading.Lock()
        # 同じ人の依頼を並べて処理しない (台数の上限を数えてから PR を作るまでの間に割り込ませない)
        self.write_lock = threading.Lock()

    def authenticate(self, headers) -> str:
        """2 つの資格情報を確かめ、操作する人のユーザー名を返す。"""
        key = headers.get("X-Portal-Key", "").encode()
        if not hmac.compare_digest(key, self.portal_key):
            raise ApiError(HTTPStatus.UNAUTHORIZED, "invalid_portal_key")

        scheme, _, token = headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "missing_token")
        try:
            with self.jwks_lock:
                signing_key = self.jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256", "ES256"],
                audience=self.config["audience"],
                issuer=self.config["issuer"],
                options={"require": ["exp", "iat", "iss", "aud"]},
                leeway=30,
            )
        except jwt.PyJWKClientConnectionError as exc:
            log(3, f"cannot fetch JWKS from {self.config['jwks_url']}: {exc}")
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE, "idp_unreachable") from exc
        except jwt.InvalidTokenError as exc:
            log(4, f"rejected token: {exc}")
            raise ApiError(HTTPStatus.UNAUTHORIZED, "invalid_token") from exc

        username = claims.get("preferred_username")
        if not isinstance(username, str) or not username:
            log(4, "rejected token without preferred_username")
            raise ApiError(HTTPStatus.FORBIDDEN, "no_username")
        groups = claims.get("groups") or []
        required = self.config["required_group"]
        if required and required not in groups:
            log(4, f"rejected {username}: not a member of {required}")
            raise ApiError(HTTPStatus.FORBIDDEN, "not_allowed")
        return username

    def handle(self, method: str, path: str, username: str, body: dict) -> dict:
        if method == "GET" and path == "/v1/vms":
            return self.requests.status(username)
        # SSH で VM に入るので時間がかかる。PR を作る依頼の順番待ちには入れない
        m = re.fullmatch(r"/v1/vms/([a-z0-9-]{1,63})/password", path)
        if m and method == "PUT":
            return self.requests.set_password(username, m.group(1), body)
        with self.write_lock:
            if method == "POST" and path == "/v1/vms":
                return self.requests.create(username, body)
            m = re.fullmatch(r"/v1/vms/([a-z0-9-]{1,63})(/extend|/public)?", path)
            if m:
                name, sub = m.groups()
                if method == "POST" and sub == "/extend":
                    return self.requests.extend(username, name, body)
                if method == "PUT" and sub == "/public":
                    return self.requests.set_public(username, name, body)
                if method == "DELETE" and sub is None:
                    return self.requests.delete(username, name)
        raise ApiError(HTTPStatus.NOT_FOUND, "not_found")


class Handler(BaseHTTPRequestHandler):
    server_version = "vm-agent"
    sys_version = ""
    agent: Agent

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self.reply(HTTPStatus.OK, {"status": "ok"})
            return
        self.dispatch()

    def do_POST(self) -> None:
        self.dispatch()

    def do_PUT(self) -> None:
        self.dispatch()

    def do_DELETE(self) -> None:
        self.dispatch()

    def dispatch(self) -> None:
        try:
            username = self.agent.authenticate(self.headers)
            body = self.read_body()
            result = self.agent.handle(self.command, self.path, username, body)
            self.reply(HTTPStatus.OK, result)
        except ApiError as exc:
            self.reply(exc.status, {"error": exc.code})
        except Exception as exc:  # noqa: BLE001 - 1 件の失敗でサーバーを落とさない
            log(3, f"{self.command} {self.path} failed: {exc!r}")
            self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal"})

    def read_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length == 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large")
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_json") from exc
        if not isinstance(body, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_json")
        return body

    def reply(self, status: HTTPStatus, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # アクセスログは出さない (依頼は Requests が監査ログとして出す)
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # IPv4 / IPv6 の両方で待ち受ける
    address_family = socket.AF_INET6

    def __init__(self, address, handler, context: ssl.SSLContext):
        super().__init__(address, handler)
        self.context = context

    def finish_request(self, request, client_address) -> None:
        # TLS のハンドシェイクは接続ごとのスレッドで行う
        request.settimeout(30)
        with self.context.wrap_socket(request, server_side=True) as tls:
            super().finish_request(tls, client_address)

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        # 外形監視 (blackbox の tcp_connect) は繋いですぐ切るので、通信路の失敗はログに出さない
        if isinstance(exc, OSError):
            return
        log(4, f"connection from {client_address[0]} failed: {exc!r}")


def build(config: dict) -> Requests:
    netbox = NetBox(config["netbox"]) if config.get("netbox") else None
    windows = Windows(config["windows"]) if config.get("windows") else None
    return Requests(config, GitHub(config["github"]), netbox, windows)


def serve(config: dict) -> None:
    Handler.agent = Agent(config, build(config))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config["tls_cert"], config["tls_key"])
    server = Server(("::", config["port"]), Handler, context)
    log(6, f"listening on port {config['port']}")
    server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", required=True)
    parser.add_argument(
        "command", nargs="?", choices=["serve", "sweep"], default="serve"
    )
    args = parser.parse_args()
    with open(args.config) as f:
        config = json.load(f)
    if args.command == "sweep":
        try:
            build(config).sweep()
        except ApiError as exc:
            log(3, f"sweep failed: {exc.code}")
            return 1
        return 0
    serve(config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
