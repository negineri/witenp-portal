#!/usr/bin/python3
"""ポータル (portal01) から smb01 の Samba アカウントを操作させる API。

操作の対象は、リクエストに付いてきた利用者本人の Samba アカウントだけ。
リクエストには 2 つの資格情報を要求する。

  X-Portal-Key           ポータルとの共有鍵 (ポータル以外から呼ばれないようにする)
  Authorization: Bearer  利用者が Authentik から受け取ったアクセストークン (JWT)

ユーザー名はポータルから受け取らず、Authentik の署名を検証したトークンの
preferred_username (= FreeIPA の uid) から決める。ポータルが乗っ取られても、
ログイン中の利用者のトークンが無ければその人のアカウントは操作できない。

  GET  /healthz                    死活監視用 (認証なし)
  GET  /v1/samba/account           状態 {"username", "exists", "enabled", "home"}
  POST /v1/samba/account           作成 {"password": "..."}
  PUT  /v1/samba/account/password  パスワード変更 {"password": "..."}
  POST /v1/samba/account/enable    有効化
  POST /v1/samba/account/disable   無効化

実際の操作は sudo で smb-agent-helper (root) に任せる。

ログは標準出力に書き、行頭の <N> で journald に syslog の重要度を伝える。
利用者の操作は 1 件ごとに info で出す (監査ログ)。パスワードは出さない。
"""

from __future__ import annotations

import argparse
import hmac
import json
import socket
import ssl
import subprocess
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt

MAX_BODY_BYTES = 4096


def log(level: int, message: str) -> None:
    """journald が解釈する <N> 付きで 1 行ずつ出す (3=err, 4=warning, 6=info)。"""
    for line in message.splitlines() or [""]:
        print(f"<{level}>{line}", flush=True)


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


class Agent:
    def __init__(self, config: dict):
        self.config = config
        self.portal_key = config["portal_key"].encode()
        # 鍵の取得結果はキャッシュされ、知らない kid が来たときだけ取り直す
        self.jwks = jwt.PyJWKClient(config["jwks_url"], cache_keys=True, timeout=10)
        self.jwks_lock = threading.Lock()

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
        groups = claims.get("groups") or []
        required = self.config["required_group"]
        if required and required not in groups:
            log(4, f"rejected {username}: not a member of {required}")
            raise ApiError(HTTPStatus.FORBIDDEN, "not_allowed")
        return username

    # --- 操作 ------------------------------------------------------------ #

    def helper(self, action: str, username: str, password: str | None = None) -> str:
        result = subprocess.run(
            ["sudo", "-n", self.config["helper"], action, username],
            input=f"{password}\n" if password is not None else "",
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if result.returncode == 2:
            # 利用者に原因がある失敗 (既にある・無い・短すぎるなど)
            code = result.stderr.strip()
            log(4, f"{action} for {username} refused: {code}")
            raise ApiError(HTTPStatus.CONFLICT, code)
        if result.returncode != 0:
            log(3, f"{action} for {username} failed: {result.stderr.strip()}")
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "helper_failed")
        return result.stdout

    def handle(self, method: str, path: str, username: str, body: dict) -> dict:
        if method == "GET" and path == "/v1/samba/account":
            return json.loads(self.helper("status", username))
        if method == "POST" and path == "/v1/samba/account":
            self.helper("create", username, self.password(body))
            log(6, f"created samba account for {username}")
        elif method == "PUT" and path == "/v1/samba/account/password":
            self.helper("set-password", username, self.password(body))
            log(6, f"changed samba password for {username}")
        elif method == "POST" and path == "/v1/samba/account/enable":
            self.helper("enable", username)
            log(6, f"enabled samba account for {username}")
        elif method == "POST" and path == "/v1/samba/account/disable":
            self.helper("disable", username)
            log(6, f"disabled samba account for {username}")
        else:
            raise ApiError(HTTPStatus.NOT_FOUND, "not_found")
        return json.loads(self.helper("status", username))

    def password(self, body: dict) -> str:
        password = body.get("password")
        if not isinstance(password, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "missing_password")
        if len(password) < self.config["min_password_length"]:
            raise ApiError(HTTPStatus.BAD_REQUEST, "password_too_short")
        return password


class Handler(BaseHTTPRequestHandler):
    server_version = "smb-agent"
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
        # アクセスログは出さない (操作は Agent が監査ログとして出す)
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
