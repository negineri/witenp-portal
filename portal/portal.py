"""witenp の利用者向けポータル (https://portal.witenp.com/)。

oauth2-proxy (Authentik) の後ろで動き、ログイン済みの利用者についての情報を
oauth2-proxy が付けるヘッダーから受け取る。

  X-Forwarded-Preferred-Username  FreeIPA の uid (画面の表示用)
  X-Forwarded-Access-Token        Authentik のアクセストークン

各サービスの操作は、そのサービスのホストに置いたエージェント (smb01 の smb-agent
など) に任せる。エージェントにはアクセストークンをそのまま渡し、エージェント側で
署名を検証して操作対象の利用者を決める。ポータルは利用者を自分で決めない。

ログは標準出力に書き、行頭の <N> で journald に syslog の重要度を伝える。
"""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from flask import (
    Flask,
    Response,
    abort,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

app = Flask(__name__)
with open(os.environ.get("PORTAL_CONFIG", "/etc/portal/portal.json")) as f:
    app.config["PORTAL"] = json.load(f)

# 操作の結果を画面に出す文言。エージェントのエラーコードもここで日本語にする
MESSAGES = {
    "created": ("ok", "smb01 のアカウントを作成しました。"),
    "password_changed": ("ok", "smb01 のパスワードを変更しました。"),
    "enabled": ("ok", "smb01 のアカウントを有効にしました。"),
    "disabled": ("ok", "smb01 のアカウントを無効にしました。"),
    "password_mismatch": ("error", "確認用のパスワードが一致しません。"),
    "password_too_short": ("error", "パスワードが短すぎます。"),
    "password_too_long": ("error", "パスワードが長すぎます。"),
    "password_contains_control_characters": (
        "error",
        "パスワードに使えない文字が含まれています。",
    ),
    "samba_account_already_exists": ("error", "smb01 のアカウントは既にあります。"),
    "samba_account_does_not_exist": ("error", "smb01 のアカウントがありません。"),
    "username_not_allowed": (
        "error",
        "このユーザー名では smb01 のアカウントを作れません。管理者に連絡してください。",
    ),
    "username_is_a_system_account": (
        "error",
        "このユーザー名は smb01 のシステムアカウントと重なっています。管理者に連絡してください。",
    ),
    "not_allowed": ("error", "smb01 を使う権限がありません。"),
    "invalid_token": (
        "error",
        "ログインの有効期限が切れました。ページを読み込み直してからやり直してください。",
    ),
    "unavailable": (
        "error",
        "smb01 に接続できませんでした。時間をおいてやり直してください。",
    ),
    "failed": (
        "error",
        "smb01 での処理に失敗しました。続くようなら管理者に連絡してください。",
    ),
}

# 推論 API の鍵の画面の文言。エージェント (gpu01 の inference-key-agent) のエラーコードも
INFERENCE_MESSAGES = {
    "revoked": ("ok", "API キーを削除しました。数秒で使えなくなります。"),
    "not_allowed": ("error", "推論 API を使う権限がありません。"),
    "username_not_allowed": (
        "error",
        "このユーザー名では API キーを発行できません。管理者に連絡してください。",
    ),
    "invalid_token": MESSAGES["invalid_token"],
    "unavailable": (
        "error",
        "gpu01 に接続できませんでした。時間をおいてやり直してください。",
    ),
    "failed": (
        "error",
        "gpu01 での処理に失敗しました。続くようなら管理者に連絡してください。",
    ),
}


# VM の依頼の画面の文言。エージェント (vm-agent) のエラーコードも
VM_MESSAGES = {
    "requested": (
        "ok",
        "依頼を出しました。管理者が確かめて承認すると反映されます (VM ができるまで数分、Windows は 20 分ほど、Desktop は 1 時間ほど)。",
    ),
    "password_set": (
        "ok",
        "Windows のパスワードを設定しました。リモートデスクトップで自分のユーザー名とこのパスワードで入れます。",
    ),
    "password_mismatch": MESSAGES["password_mismatch"],
    "password_too_short": MESSAGES["password_too_short"],
    "password_too_long": MESSAGES["password_too_long"],
    "password_contains_control_characters": MESSAGES[
        "password_contains_control_characters"
    ],
    "password_too_simple": (
        "error",
        "英大文字・英小文字・数字・記号のうち 3 種類以上を使い、ユーザー名を含めないでください (Windows の決まり)。",
    ),
    "password_rejected": (
        "error",
        "Windows がこのパスワードを受け付けませんでした。別のパスワードにしてください。",
    ),
    "not_windows": ("error", "この VM は Windows ではありません。"),
    "not_ready": (
        "error",
        "VM がまだできていません。作成済みになってからやり直してください。",
    ),
    "vm_unreachable": (
        "error",
        "VM に接続できませんでした。作ってすぐなら Windows の導入が終わっていません (20 分ほど)。時間をおいてやり直してください。",
    ),
    "invalid_name": (
        "error",
        "名前は英小文字・数字・- の 20 文字までで、先頭と末尾は英数字にしてください。",
    ),
    "invalid_os": ("error", "OS を選んでください。"),
    "invalid_size": ("error", "この OS では選べない大きさです。"),
    "invalid_days": ("error", "期限の日数が範囲の外です。"),
    "invalid_port": ("error", "公開するポートは 1 から 65535 の番号にしてください。"),
    "name_taken": ("error", "この名前の VM は既にあるか、依頼中です。"),
    "too_many_vms": (
        "error",
        "VM の台数の上限に達しています (依頼中のものも数えます)。",
    ),
    "pending_request": (
        "error",
        "この VM には承認待ちの依頼があります。承認されてからやり直してください。",
    ),
    "no_change": ("error", "今の設定と同じです。"),
    "confirm_mismatch": ("error", "確認のために入れた名前が違います。"),
    "not_found": ("error", "その VM はありません。"),
    "not_allowed": ("error", "VM を頼む権限がありません。"),
    "username_not_allowed": (
        "error",
        "このユーザー名では VM を頼めません。管理者に連絡してください。",
    ),
    "invalid_token": MESSAGES["invalid_token"],
    "unavailable": (
        "error",
        "VM の受付 (vm-agent) に接続できませんでした。時間をおいてやり直してください。",
    ),
    "failed": (
        "error",
        "依頼を出せませんでした。続くようなら管理者に連絡してください。",
    ),
}


# SSH 公開鍵とシェルの画面の文言。エージェント (account-agent) のエラーコードも
ACCOUNT_MESSAGES = {
    "key_added": (
        "ok",
        "SSH の公開鍵を登録しました。各サーバーに届くまで最大 90 分ほどかかります。",
    ),
    "key_deleted": (
        "ok",
        "SSH の公開鍵を削除しました。各サーバーに届くまで最大 90 分ほどかかります。",
    ),
    "shell_changed": (
        "ok",
        "ログインシェルを変えました。各サーバーに届くまで最大 90 分ほどかかります。",
    ),
    "invalid_key": (
        "error",
        "公開鍵の形が正しくありません。~/.ssh/id_ed25519.pub などの中身 (1 行) を貼ってください。",
    ),
    "unsupported_key_type": (
        "error",
        "この種類の鍵は登録できません (ed25519・ECDSA・RSA と、そのセキュリティキー版だけ)。オプション付きの行も受け付けません。",
    ),
    "key_too_weak": (
        "error",
        "RSA の鍵は 2048 ビット以上にしてください (ed25519 がおすすめです)。",
    ),
    "invalid_comment": ("error", "鍵のコメントに使えない文字が含まれています。"),
    "key_exists": ("error", "その鍵は既に登録されています。"),
    "too_many_keys": (
        "error",
        "登録できる鍵の数の上限です。使わない鍵を消してから登録してください。",
    ),
    "key_not_found": ("error", "その鍵は見つかりませんでした。"),
    "invalid_shell": ("error", "そのシェルは選べません。"),
    "not_allowed": ("error", "SSH の公開鍵とシェルを変える権限がありません。"),
    "user_not_found": (
        "error",
        "アカウントが見つかりません。管理者に連絡してください。",
    ),
    "invalid_token": MESSAGES["invalid_token"],
    "unavailable": (
        "error",
        "アカウントの受付 (account-agent) に接続できませんでした。時間をおいてやり直してください。",
    ),
    "failed": ("error", "変更できませんでした。続くようなら管理者に連絡してください。"),
}


def log(level: int, message: str) -> None:
    """journald が解釈する <N> 付きで 1 行ずつ出す (3=err, 4=warning, 6=info)。"""
    for line in message.splitlines() or [""]:
        print(f"<{level}>{line}", flush=True)


# --- エージェント --------------------------------------------------------- #


class AgentError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Agent:
    url: str
    key: str
    ca_file: str

    def call(
        self, method: str, path: str, token: str, body: dict | None = None
    ) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.url.rstrip("/") + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {token}",
                "X-Portal-Key": self.key,
                "Content-Type": "application/json",
            },
        )
        try:
            # 証明書がまだ無い (エージェントを入れる前に portal を構築した) ときも、接続できない扱いにする
            context = ssl.create_default_context(cafile=self.ca_file)
            with urllib.request.urlopen(req, timeout=60, context=context) as res:
                return json.load(res)
        except urllib.error.HTTPError as exc:
            try:
                code = json.load(exc).get("error", "internal")
            except ValueError:
                code = "internal"
            if exc.code >= 500:
                log(3, f"{self.url} {method} {path} failed: {exc.code} {code}")
            raise AgentError(code) from exc
        except (urllib.error.URLError, OSError) as exc:
            log(3, f"cannot reach {self.url}: {exc}")
            raise AgentError("unavailable") from exc


def smb_agent() -> Agent:
    c = app.config["PORTAL"]["smb_agent"]
    return Agent(url=c["url"], key=c["key"], ca_file=c["ca_file"])


def inference_agent() -> Agent:
    c = app.config["PORTAL"]["inference_agent"]
    return Agent(url=c["url"], key=c["key"], ca_file=c["ca_file"])


def account_agent() -> Agent | None:
    c = app.config["PORTAL"].get("account_agent")
    if not c:
        return None
    return Agent(url=c["url"], key=c["key"], ca_file=c["ca_file"])


def vm_agent() -> Agent | None:
    c = app.config["PORTAL"].get("vm_agent")
    if not c:
        return None
    return Agent(url=c["url"], key=c["key"], ca_file=c["ca_file"])


# --- リクエストの前処理 --------------------------------------------------- #


@app.before_request
def load_user() -> None:
    # oauth2-proxy を通っていれば必ず付いている。付いていないのは設定の誤り
    g.username = request.headers.get("X-Forwarded-Preferred-Username", "")
    g.token = request.headers.get("X-Forwarded-Access-Token", "")
    if not g.username or not g.token:
        log(3, "request without oauth2-proxy headers")
        abort(401)


@app.before_request
def check_origin() -> None:
    """他のサイトから POST させない (CSRF 対策)。

    Cookie は SameSite=Lax だが、それに加えてブラウザが付ける Origin
    (古いブラウザでは Sec-Fetch-Site) が自分自身であることを確かめる。
    """
    if request.method in ("GET", "HEAD"):
        return
    origin = request.headers.get("Origin")
    if origin is not None:
        if origin != app.config["PORTAL"]["base_url"]:
            abort(403)
    elif request.headers.get("Sec-Fetch-Site") != "same-origin":
        abort(403)


@app.after_request
def no_store(response):
    # 画面には利用者ごとの情報が載るので、Cloudflare などにキャッシュさせない
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.context_processor
def common() -> dict:
    c = app.config["PORTAL"]
    return {
        "username": g.get("username", ""),
        "logout_url": c["logout_url"],
        "account_url": c["account_url"],
    }


# --- 画面 ---------------------------------------------------------------- #


def smb_status() -> tuple[dict | None, str | None]:
    try:
        return smb_agent().call("GET", "/v1/samba/account", g.token), None
    except AgentError as exc:
        return None, exc.code


def inference_status() -> tuple[dict | None, str | None]:
    try:
        return inference_agent().call("GET", "/v1/inference/key", g.token), None
    except AgentError as exc:
        return None, exc.code


def vm_status() -> tuple[dict | None, str | None]:
    agent = vm_agent()
    if agent is None:
        return None, None
    try:
        return agent.call("GET", "/v1/vms", g.token), None
    except AgentError as exc:
        return None, exc.code


@app.get("/")
def index():
    status, error = smb_status()
    inference, inference_error = inference_status()
    vms, vm_error = vm_status()
    return render_template(
        "index.html",
        account_enabled=account_agent() is not None,
        vm_enabled=vm_agent() is not None,
        vms=vms,
        vm_error=VM_MESSAGES.get(vm_error, VM_MESSAGES["failed"]) if vm_error else None,
        services=app.config["PORTAL"]["services"],
        smb=status,
        smb_error=MESSAGES.get(error, MESSAGES["failed"]) if error else None,
        inference=inference,
        inference_error=(
            INFERENCE_MESSAGES.get(inference_error, INFERENCE_MESSAGES["failed"])
            if inference_error
            else None
        ),
    )


@app.get("/smb")
def smb():
    status, error = smb_status()
    result = request.args.get("result")
    message = MESSAGES.get(result, MESSAGES["failed"]) if result else None
    if error:
        message = MESSAGES.get(error, MESSAGES["failed"])
    c = app.config["PORTAL"]["smb_agent"]
    return render_template(
        "smb.html",
        smb=status,
        message=message,
        share=f"\\\\{c['server']}\\{g.username}",
        share_url=f"smb://{c['server']}/{g.username}",
        min_password_length=c["min_password_length"],
    )


def smb_action(method: str, path: str, done: str, with_password: bool):
    body = None
    if with_password:
        password = request.form.get("password", "")
        if password != request.form.get("password_confirm", ""):
            return redirect(url_for("smb", result="password_mismatch"))
        body = {"password": password}
    try:
        smb_agent().call(method, path, g.token, body)
    except AgentError as exc:
        return redirect(url_for("smb", result=exc.code))
    return redirect(url_for("smb", result=done))


@app.post("/smb/create")
def smb_create():
    return smb_action("POST", "/v1/samba/account", "created", True)


@app.post("/smb/password")
def smb_password():
    return smb_action("PUT", "/v1/samba/account/password", "password_changed", True)


@app.post("/smb/enable")
def smb_enable():
    return smb_action("POST", "/v1/samba/account/enable", "enabled", False)


@app.post("/smb/disable")
def smb_disable():
    return smb_action("POST", "/v1/samba/account/disable", "disabled", False)


# --- 推論 API の鍵 (gpu01) ------------------------------------------------ #


def render_inference(status: dict | None, message, key: str | None = None):
    c = app.config["PORTAL"]["inference_agent"]
    return render_template(
        "inference.html",
        inference=status,
        message=message,
        key=key,
        api_base=c["api_base"],
        models=c["models"],
        max_conns=c["max_conns"],
    )


@app.get("/inference")
def inference():
    status, error = inference_status()
    result = error or request.args.get("result")
    message = (
        INFERENCE_MESSAGES.get(result, INFERENCE_MESSAGES["failed"]) if result else None
    )
    return render_inference(status, message)


@app.post("/inference/key")
def inference_issue():
    # 鍵はこの応答でだけ見せる (エージェントも 2 度と返さない)。リダイレクトせずにそのまま描く
    try:
        status = inference_agent().call("POST", "/v1/inference/key", g.token)
    except AgentError as exc:
        return redirect(url_for("inference", result=exc.code))
    key = status.pop("key")
    return render_inference(status, None, key)


@app.post("/inference/revoke")
def inference_revoke():
    try:
        inference_agent().call("DELETE", "/v1/inference/key", g.token)
    except AgentError as exc:
        return redirect(url_for("inference", result=exc.code))
    return redirect(url_for("inference", result="revoked"))


# --- リモートデスクトップ (.rdp) ------------------------------------------ #

# ホスト名のラベル。.rdp は 1 行 1 設定なので、改行や : を混ぜさせない
RDP_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def rdp_host(value: str) -> str | None:
    """入力されたホスト名を正規化する。ドットが無ければ既定のドメインを付ける。"""
    host = value.strip().lower().rstrip(".")
    if host and "." not in host:
        host += "." + app.config["PORTAL"]["rdp"]["domain"]
    if len(host) > 253 or not all(RDP_LABEL.fullmatch(x) for x in host.split(".")):
        return None
    return host


def render_rdp(host: str = "", error: str | None = None):
    c = app.config["PORTAL"]["rdp"]
    return render_template(
        "rdp.html",
        host=host,
        error=error,
        domain=c["domain"],
        rdp_username=c["username"],
        rdp_password=c["password"],
    )


@app.get("/rdp")
def rdp():
    return render_rdp()


@app.get("/rdp/file")
def rdp_file():
    # パスワードは入れない (desktop-rdp.py file と同じ内容)。接続時にクライアントで入力させる
    value = request.args.get("host", "")
    host = rdp_host(value)
    if host is None:
        return render_rdp(value, "ホスト名の形が正しくありません。"), 400
    c = app.config["PORTAL"]["rdp"]
    content = (
        f"full address:s:{host}:{c['port']}\n"
        f"username:s:{c['username']}\n"
        "prompt for credentials:i:1\n"
        "prompt for credentials on client:i:1\n"
        "use redirection server name:i:1\n"
        "screen mode id:i:2\n"
        "dynamic resolution:i:1\n"
    )
    log(6, f"{g.username} downloaded an RDP file for {host}")
    return Response(
        content.encode("utf-16"),
        mimetype="application/x-rdp",
        headers={
            "Content-Disposition": f'attachment; filename="{host.split(".")[0]}.rdp"'
        },
    )


# --- VM の依頼 (vm-agent) ------------------------------------------------- #
# VM は作らず、ansible-witenp に PR を出す。管理者がマージすると CI が作る


def vm_message(code: str | None):
    return VM_MESSAGES.get(code, VM_MESSAGES["failed"]) if code else None


@app.get("/vm")
def vm():
    if vm_agent() is None:
        abort(404)
    status, error = vm_status()
    message = vm_message(error or request.args.get("result"))
    return render_template(
        "vm.html", status=status, message=message, pr=request.args.get("pr")
    )


def int_field(name: str) -> int | str | None:
    """フォームの数値。空なら None、数でなければ文字列のまま (エージェントが断る)。"""
    value = request.form.get(name, "").strip()
    if not value:
        return None
    return int(value) if value.isdigit() else value


def vm_action(method: str, path: str, body: dict | None):
    agent = vm_agent()
    if agent is None:
        abort(404)
    try:
        result = agent.call(method, path, g.token, body)
    except AgentError as exc:
        return redirect(url_for("vm", result=exc.code))
    number = (result.get("pull_request") or {}).get("number")
    return redirect(url_for("vm", result="requested", pr=number))


@app.post("/vm/create")
def vm_create():
    body = {
        "name": request.form.get("name", "").strip(),
        "os": request.form.get("os", ""),
        "size": request.form.get("size", ""),
        "days": int_field("days"),
        "public_port": int_field("public_port"),
    }
    return vm_action("POST", "/v1/vms", body)


VM_NAME = re.compile(r"[a-z0-9-]{1,63}")


def vm_path(name: str, suffix: str = "") -> str:
    if not VM_NAME.fullmatch(name):
        abort(404)
    return f"/v1/vms/{name}{suffix}"


@app.post("/vm/<name>/extend")
def vm_extend(name: str):
    return vm_action("POST", vm_path(name, "/extend"), {"days": int_field("days")})


@app.post("/vm/<name>/public")
def vm_public(name: str):
    port = None if request.form.get("disable") else int_field("public_port")
    if port is None and not request.form.get("disable"):
        return redirect(url_for("vm", result="invalid_port"))
    return vm_action("PUT", vm_path(name, "/public"), {"public_port": port})


@app.post("/vm/<name>/delete")
def vm_delete(name: str):
    if request.form.get("confirm", "").strip() != name:
        return redirect(url_for("vm", result="confirm_mismatch"))
    return vm_action("DELETE", vm_path(name), None)


@app.post("/vm/<name>/password")
def vm_password(name: str):
    # Windows のローカルのアカウントのパスワード。PR にはせず、vm-agent が VM に入って決める
    agent = vm_agent()
    if agent is None:
        abort(404)
    path = vm_path(name, "/password")
    password = request.form.get("password", "")
    if password != request.form.get("password_confirm", ""):
        return redirect(url_for("vm", result="password_mismatch"))
    try:
        agent.call("PUT", path, g.token, {"password": password})
    except AgentError as exc:
        return redirect(url_for("vm", result=exc.code))
    return redirect(url_for("vm", result="password_set"))


@app.get("/vm/<name>/rdp")
def vm_rdp(name: str):
    # Windows の VM へ、自分のユーザー名で直接入る .rdp。パスワードは入れない
    if vm_agent() is None or not VM_NAME.fullmatch(name):
        abort(404)
    host = f"{name}.{app.config['PORTAL']['rdp']['domain']}"
    content = (
        f"full address:s:{host}:3389\n"
        f"username:s:{g.username}\n"
        "prompt for credentials on client:i:1\n"
        "screen mode id:i:2\n"
        "dynamic resolution:i:1\n"
    )
    log(6, f"{g.username} downloaded an RDP file for {host}")
    return Response(
        content.encode("utf-16"),
        mimetype="application/x-rdp",
        headers={"Content-Disposition": f'attachment; filename="{name}.rdp"'},
    )


# --- SSH 公開鍵とシェル (account-agent) ----------------------------------- #


@app.get("/account")
def account():
    agent = account_agent()
    if agent is None:
        abort(404)
    status, error = None, None
    try:
        status = agent.call("GET", "/v1/account", g.token)
    except AgentError as exc:
        error = exc.code
    code = error or request.args.get("result")
    message = ACCOUNT_MESSAGES.get(code, ACCOUNT_MESSAGES["failed"]) if code else None
    return render_template("account.html", status=status, message=message)


def account_action(method: str, path: str, body: dict, done: str):
    agent = account_agent()
    if agent is None:
        abort(404)
    try:
        agent.call(method, path, g.token, body)
    except AgentError as exc:
        return redirect(url_for("account", result=exc.code))
    return redirect(url_for("account", result=done))


@app.post("/account/keys")
def account_add_key():
    body = {"key": request.form.get("key", "")}
    return account_action("POST", "/v1/account/keys", body, "key_added")


@app.post("/account/keys/delete")
def account_delete_key():
    body = {"fingerprint": request.form.get("fingerprint", "")}
    return account_action("POST", "/v1/account/keys/delete", body, "key_deleted")


@app.post("/account/shell")
def account_shell():
    body = {"shell": request.form.get("shell", "")}
    return account_action("PUT", "/v1/account/shell", body, "shell_changed")
