#!/usr/bin/python3
"""ポータル (portal01) から gpu01 の推論 API の利用者の鍵を発行させる API。

操作の対象は、リクエストに付いてきた利用者本人の鍵だけ。リクエストには
2 つの資格情報を要求する (smb01 の smb-agent と同じ)。

  X-Portal-Key           ポータルとの共有鍵 (ポータル以外から呼ばれないようにする)
  Authorization: Bearer  利用者が Authentik から受け取ったアクセストークン (JWT)

ユーザー名はポータルから受け取らず、Authentik の署名を検証したトークンの
preferred_username (= FreeIPA の uid) から決める。ポータルが乗っ取られても、
ログイン中の利用者のトークンが無ければその人の鍵は発行できない。

  GET    /healthz          死活監視用 (認証なし)
  GET    /v1/inference/key 状態 {"username", "exists", "created_at", "hint"}
  POST   /v1/inference/key 発行 (あれば作り直す)。鍵はこの応答でだけ返す {"key", ...}
  DELETE /v1/inference/key 削除

鍵は状態のファイル (keys.json) に置き、nginx の map に読ませるファイル
(nginx-users.map) を書き出す。nginx の reload は systemd の path unit
(inference-keys-reload.path) が書き出しを見て行う。

5 分ごとに sssd から required_group のメンバーを読み、外れた人の鍵を消す。
メンバーが読めないときと空のときは消さない (IPA や sssd の障害で全員の鍵を消さない)。

ログは標準出力に書き、行頭の <N> で journald に syslog の重要度を伝える。
利用者の操作は 1 件ごとに info で出す (監査ログ)。鍵は出さない。
"""

from __future__ import annotations

import argparse
import datetime
import grp
import hmac
import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt

MAX_BODY_BYTES = 4096
KEY_PREFIX = "wip-"
MEMBERS_RETRY_INTERVAL = 10


def log(level: int, message: str) -> None:
    """journald が解釈する <N> 付きで 1 行ずつ出す (3=err, 4=warning, 6=info)。"""
    for line in message.splitlines() or [""]:
        print(f"<{level}>{line}", flush=True)


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def write_atomic(path: str, text: str) -> None:
    """同じディレクトリに書いてから置き換える (読み手に書きかけを見せない)。"""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


class Keys:
    """uid ごとの鍵。書き換えはロックの中で行い、そのたびに nginx の map を書き出す。"""

    def __init__(self, state_file: str, map_file: str):
        self.state_file = state_file
        self.map_file = map_file
        self.lock = threading.Lock()
        try:
            with open(state_file) as f:
                self.keys: dict[str, dict] = json.load(f)
        except FileNotFoundError:
            self.keys = {}
        self.save()

    def save(self) -> None:
        write_atomic(self.state_file, json.dumps(self.keys, indent=2, sort_keys=True))
        lines = [
            "# inference-key-agent が書き出す。手で編集しないこと\n",
            *(
                f'"Bearer {entry["key"]}" "{uid}";\n'
                for uid, entry in sorted(self.keys.items())
            ),
        ]
        write_atomic(self.map_file, "".join(lines))

    def status(self, uid: str) -> dict:
        with self.lock:
            entry = self.keys.get(uid)
        if entry is None:
            return {"username": uid, "exists": False}
        return {
            "username": uid,
            "exists": True,
            "created_at": entry["created_at"],
            "hint": entry["key"][-4:],
        }

    def issue(self, uid: str) -> dict:
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        with self.lock:
            replaced = uid in self.keys
            self.keys[uid] = {"key": key, "created_at": now}
            self.save()
        log(6, f"{'reissued' if replaced else 'issued'} inference key for {uid}")
        return {**self.status(uid), "key": key}

    def revoke(self, uid: str, reason: str) -> bool:
        with self.lock:
            if self.keys.pop(uid, None) is None:
                return False
            self.save()
        log(6, f"revoked inference key for {uid} ({reason})")
        return True

    def prune(self, members: set[str]) -> None:
        with self.lock:
            gone = sorted(set(self.keys) - members)
        for uid in gone:
            self.revoke(uid, "no longer a member")


class Agent:
    def __init__(self, config: dict):
        self.config = config
        self.portal_key = config["portal_key"].encode()
        # 鍵の取得結果はキャッシュされ、知らない kid が来たときだけ取り直す
        self.jwks = jwt.PyJWKClient(config["jwks_url"], cache_keys=True, timeout=10)
        self.jwks_lock = threading.Lock()
        self.keys = Keys(config["state_file"], config["map_file"])

    # --- 認証 ------------------------------------------------------------ #

    def authenticate(self, headers) -> str:
        """2 つの資格情報を確かめ、操作対象のユーザー名を返す。"""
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
        # nginx の map にそのまま書くので、IPA の uid に使える文字だけを通す
        if not all(c.isascii() and (c.isalnum() or c in "._-") for c in username):
            log(4, f"rejected token with unexpected username {username!r}")
            raise ApiError(HTTPStatus.FORBIDDEN, "username_not_allowed")
        groups = claims.get("groups") or []
        required = self.config["required_group"]
        if required not in groups:
            log(4, f"rejected {username}: not a member of {required}")
            raise ApiError(HTTPStatus.FORBIDDEN, "not_allowed")
        return username

    # --- 操作 ------------------------------------------------------------ #

    def handle(self, method: str, path: str, username: str) -> dict:
        if path != "/v1/inference/key":
            raise ApiError(HTTPStatus.NOT_FOUND, "not_found")
        if method == "GET":
            return self.keys.status(username)
        if method == "POST":
            return self.keys.issue(username)
        if method == "DELETE":
            self.keys.revoke(username, "by the user")
            return self.keys.status(username)
        raise ApiError(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed")

    # --- メンバーから外れた人の鍵を消す ------------------------------------ #

    def prune_forever(self) -> None:
        group = self.config["required_group"]
        failed = False
        while True:
            try:
                members = set(grp.getgrnam(group).gr_mem)
            except Exception as exc:  # noqa: BLE001 - 次の回にやり直す
                # パッケージの更新では sssd と一緒に再起動され、起動の直後だけ読めない。
                # 1 回目は知らせずに読み直し、それでも読めないときだけ出す
                if not failed:
                    failed = True
                    time.sleep(MEMBERS_RETRY_INTERVAL)
                    continue
                reason = " (sssd)" if isinstance(exc, KeyError) else f": {exc!r}"
                log(3, f"cannot read the members of {group}{reason}; keeping all keys")
            else:
                failed = False
                if members:
                    self.keys.prune(members)
                else:
                    log(4, f"{group} has no members (sssd); keeping all keys")
            time.sleep(self.config["prune_interval"])


class Handler(BaseHTTPRequestHandler):
    server_version = "inference-key-agent"
    sys_version = ""
    agent: Agent

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self.reply(HTTPStatus.OK, {"status": "ok"})
            return
        self.dispatch()

    def do_POST(self) -> None:
        self.dispatch()

    def do_DELETE(self) -> None:
        self.dispatch()

    def dispatch(self) -> None:
        try:
            username = self.agent.authenticate(self.headers)
            self.discard_body()
            result = self.agent.handle(self.command, self.path, username)
            self.reply(HTTPStatus.OK, result)
        except ApiError as exc:
            self.reply(exc.status, {"error": exc.code})
        except Exception as exc:  # noqa: BLE001 - 1 件の失敗でサーバーを落とさない
            log(3, f"{self.command} {self.path} failed: {exc!r}")
            self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal"})

    def discard_body(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY_BYTES:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large")
        self.rfile.read(length)

    def reply(self, status: HTTPStatus, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # アクセスログは出さない (操作は Keys が監査ログとして出す)
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # IPv4 / IPv6 の両方で待ち受ける
    address_family = socket.AF_INET6

    def __init__(self, address, handler, context: ssl.SSLContext):
        super().__init__(address, handler)
        self.context = context

    def finish_request(self, request, client_address) -> None:
        # TLS のハンドシェイクは接続ごとのスレッドで行う (accept するスレッドで
        # 行うと、応答の遅い相手が 1 つあるだけで他の接続を受けられなくなる)
        request.settimeout(30)
        with self.context.wrap_socket(request, server_side=True) as tls:
            super().finish_request(tls, client_address)

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        # 外形監視 (blackbox の tcp_connect) は繋いですぐ切るので、TLS のハンドシェイクが
        # 毎回失敗する。通信路の失敗はログに出さない
        if isinstance(exc, OSError):
            return
        log(4, f"connection from {client_address[0]} failed: {exc!r}")


def serve(config: dict) -> None:
    Handler.agent = Agent(config)
    threading.Thread(target=Handler.agent.prune_forever, daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config["tls_cert"], config["tls_key"])
    server = Server(("::", config["port"]), Handler, context)
    log(6, f"listening on port {config['port']}")
    server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    with open(args.config) as f:
        config = json.load(f)
    serve(config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
