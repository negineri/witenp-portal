#!/usr/bin/python3
"""ポータル (portal01) から、本人の FreeIPA の SSH 公開鍵とログインシェルを変える API。

リクエストには smb-agent と同じ 2 つの資格情報を要求する。

  X-Portal-Key           ポータルとの共有鍵
  Authorization: Bearer  利用者が Authentik から受け取ったアクセストークン (JWT)

操作の対象はトークンの preferred_username (= FreeIPA の uid) だけで、ポータルからは受け取らない。
IPA にはサービスアカウントで書く。サービスアカウントの権限は ansible-witenp の
setup_account_agent が作り、tamesareru-members の人の ipasshpubkey と loginshell だけに絞る。

  GET    /healthz                      死活監視用 (認証なし)
  GET    /v1/account                   {"username", "shell", "shells", "keys", "max_keys"}
  POST   /v1/account/keys              鍵を足す {"key": "ssh-ed25519 AAAA... comment"}
  POST   /v1/account/keys/delete       鍵を消す {"fingerprint": "SHA256:..."}
  PUT    /v1/account/shell             シェルを変える {"shell": "/bin/bash"}

ログは標準出力に書き、行頭の <N> で journald に syslog の重要度を伝える。
利用者の操作は 1 件ごとに info で出す (監査ログ)。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import re
import socket
import ssl
import struct
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt

MAX_BODY_BYTES = 16384
# 受け付ける鍵の種類。DSA は OpenSSH が既定で使わなくなったので受けない
KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}
MIN_RSA_BITS = 2048
COMMENT_RE = re.compile(r"[\x21-\x7e][\x20-\x7e]{0,99}")


def log(level: int, message: str) -> None:
    """journald が解釈する <N> 付きで 1 行ずつ出す (3=err, 4=warning, 6=info)。"""
    for line in message.splitlines() or [""]:
        print(f"<{level}>{line}", flush=True)


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


# --- SSH の公開鍵 --------------------------------------------------------- #


def read_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise ValueError("truncated")
    (length,) = struct.unpack(">I", blob[offset : offset + 4])
    end = offset + 4 + length
    if end > len(blob):
        raise ValueError("truncated")
    return blob[offset + 4 : end], end


def fingerprint(blob: bytes) -> str:
    """OpenSSH と IPA が出すのと同じ形 (SHA256:<base64、= なし>)。"""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"SHA256:{digest}"


def parse_key(text: str) -> dict:
    """1 行の公開鍵を確かめて、種類・本体・コメント・指紋を返す。"""
    if not isinstance(text, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_key")
    text = text.strip()
    if not text or "\n" in text or "\r" in text or len(text) > 8192:
        raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_key")
    parts = text.split(None, 2)
    if len(parts) < 2:
        raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_key")
    key_type, data = parts[0], parts[1]
    comment = parts[2].strip() if len(parts) == 3 else ""
    if key_type not in KEY_TYPES:
        # 先頭にオプション (from= や command=) が付いた authorized_keys の行も、ここで断る
        raise ApiError(HTTPStatus.BAD_REQUEST, "unsupported_key_type")
    try:
        blob = base64.b64decode(data, validate=True)
        name, offset = read_string(blob, 0)
        if name.decode() != key_type:
            raise ValueError("type mismatch")
        if key_type == "ssh-rsa":
            _, offset = read_string(blob, offset)  # e
            n, _ = read_string(blob, offset)
            bits = int.from_bytes(n, "big").bit_length()
            if bits < MIN_RSA_BITS:
                raise ApiError(HTTPStatus.BAD_REQUEST, "key_too_weak")
    except (ValueError, UnicodeDecodeError, struct.error) as exc:
        raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_key") from exc
    if comment and not COMMENT_RE.fullmatch(comment):
        raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_comment")
    line = f"{key_type} {data}" + (f" {comment}" if comment else "")
    return {
        "type": key_type,
        "comment": comment,
        "fingerprint": fingerprint(blob),
        "line": line,
    }


def describe(lines: list[str]) -> list[dict]:
    """IPA に入っている鍵の一覧を画面用にする。読めない行も消せるように指紋だけは出す。"""
    keys = []
    for line in lines:
        try:
            k = parse_key(line)
            keys.append({kk: k[kk] for kk in ("type", "comment", "fingerprint")})
        except ApiError:
            parts = line.split()
            try:
                fp = fingerprint(base64.b64decode(parts[1]))
            except (IndexError, ValueError):
                fp = "SHA256:?" + hashlib.sha256(line.encode()).hexdigest()[:16]
            keys.append(
                {"type": parts[0] if parts else "?", "comment": "", "fingerprint": fp}
            )
    return keys


def fingerprint_of_line(line: str) -> str:
    try:
        return fingerprint(base64.b64decode(line.split()[1]))
    except (IndexError, ValueError):
        return "SHA256:?" + hashlib.sha256(line.encode()).hexdigest()[:16]


# --- IPA (JSON-RPC) --------------------------------------------------------- #


class Ipa:
    """IPA の JSON-RPC。サービスアカウントでセッションを張り、切れたら張り直す。"""

    def __init__(self, config: dict):
        self.servers = config["servers"]
        self.user = config["user"]
        self.password = config["password"]
        self.context = ssl.create_default_context(cafile=config.get("ca_file"))
        self.lock = threading.Lock()
        self.server: str | None = None
        self.opener: urllib.request.OpenerDirector | None = None

    def login(self) -> None:
        last = None
        for server in self.servers:
            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(jar),
                urllib.request.HTTPSHandler(context=self.context),
            )
            data = urllib.parse.urlencode(
                {"user": self.user, "password": self.password}
            )
            req = urllib.request.Request(
                f"https://{server}/ipa/session/login_password",
                data=data.encode(),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "text/plain",
                    "Referer": f"https://{server}/ipa",
                },
            )
            try:
                with opener.open(req, timeout=15):
                    pass
            except urllib.error.HTTPError as exc:
                log(3, f"IPA login to {server} failed: {exc.code}")
                last = exc
                continue
            except (urllib.error.URLError, OSError) as exc:
                log(4, f"cannot reach IPA {server}: {exc}")
                last = exc
                continue
            self.server, self.opener = server, opener
            return
        raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_unavailable") from last

    def call(self, method: str, args: list, options: dict) -> dict:
        with self.lock:
            for attempt in range(2):
                if self.opener is None:
                    self.login()
                body = json.dumps(
                    {"method": method, "params": [args, options]}
                ).encode()
                req = urllib.request.Request(
                    f"https://{self.server}/ipa/session/json",
                    data=body,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Referer": f"https://{self.server}/ipa",
                    },
                )
                try:
                    with self.opener.open(req, timeout=30) as res:
                        answer = json.load(res)
                except urllib.error.HTTPError as exc:
                    if exc.code == 401 and attempt == 0:
                        self.opener = None  # セッション切れ。張り直す
                        continue
                    log(3, f"IPA {method} failed: {exc.code}")
                    raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_failed") from exc
                except (urllib.error.URLError, OSError, ValueError) as exc:
                    log(4, f"IPA {method} on {self.server} failed: {exc}")
                    self.opener = None
                    if attempt == 0:
                        continue
                    raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_unavailable") from exc
                error = answer.get("error")
                if error:
                    return {"error": error}
                return answer["result"]
        raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_unavailable")


# --- アカウント ------------------------------------------------------------ #


class Accounts:
    def __init__(self, config: dict, ipa):
        self.ipa = ipa
        self.shells = config["shells"]
        self.max_keys = config["max_keys"]

    def show(self, username: str) -> dict:
        # 鍵の本体 (ipasshpubkey) は all を付けたときだけ返る。既定では指紋 (sshpubkeyfp) だけ
        result = self.ipa.call("user_show", [username], {"all": True})
        if "error" in result:
            if result["error"].get("name") == "NotFound":
                raise ApiError(HTTPStatus.NOT_FOUND, "user_not_found")
            log(3, f"user_show {username}: {result['error'].get('message')}")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_failed")
        user = result["result"]
        # 本体が読めないまま書くと、登録済みの鍵を消してしまう
        if len(user.get("ipasshpubkey") or []) != len(user.get("sshpubkeyfp") or []):
            log(3, f"user_show {username}: SSH keys and fingerprints do not match")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_failed")
        return user

    def status(self, username: str) -> dict:
        user = self.show(username)
        shell = (user.get("loginshell") or [""])[0]
        return {
            "username": username,
            "shell": shell,
            "shells": self.shells,
            "keys": describe(user.get("ipasshpubkey") or []),
            "max_keys": self.max_keys,
        }

    def modify(self, username: str, options: dict) -> None:
        result = self.ipa.call("user_mod", [username], options)
        if "error" in result:
            name = result["error"].get("name")
            if name == "EmptyModlist":
                return
            log(
                3,
                f"user_mod {username} {sorted(options)}: {name} {result['error'].get('message')}",
            )
            if name == "ACIError":
                raise ApiError(HTTPStatus.FORBIDDEN, "not_allowed")
            raise ApiError(HTTPStatus.BAD_GATEWAY, "ipa_failed")

    def add_key(self, username: str, body: dict) -> dict:
        key = parse_key(body.get("key"))
        lines = self.show(username).get("ipasshpubkey") or []
        if any(fingerprint_of_line(line) == key["fingerprint"] for line in lines):
            raise ApiError(HTTPStatus.CONFLICT, "key_exists")
        if len(lines) >= self.max_keys:
            raise ApiError(HTTPStatus.CONFLICT, "too_many_keys")
        self.modify(username, {"ipasshpubkey": lines + [key["line"]]})
        log(6, f"{username}: added SSH key {key['fingerprint']} ({key['type']})")
        return self.status(username)

    def delete_key(self, username: str, body: dict) -> dict:
        fp = body.get("fingerprint")
        if not isinstance(fp, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_fingerprint")
        lines = self.show(username).get("ipasshpubkey") or []
        rest = [line for line in lines if fingerprint_of_line(line) != fp]
        if len(rest) == len(lines):
            raise ApiError(HTTPStatus.NOT_FOUND, "key_not_found")
        # 最後の 1 本を消すときは、属性ごと消す (空のリストは IPA が受けない)
        self.modify(username, {"ipasshpubkey": rest if rest else None})
        log(6, f"{username}: deleted SSH key {fp}")
        return self.status(username)

    def set_shell(self, username: str, body: dict) -> dict:
        shell = body.get("shell")
        if shell not in self.shells:
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_shell")
        self.modify(username, {"loginshell": shell})
        log(6, f"{username}: set login shell to {shell}")
        return self.status(username)


# --- 認証と API ------------------------------------------------------------ #


class Agent:
    def __init__(self, config: dict, accounts: Accounts):
        self.config = config
        self.accounts = accounts
        self.portal_key = config["portal_key"].encode()
        # 鍵の取得結果はキャッシュされ、知らない kid が来たときだけ取り直す
        self.jwks = jwt.PyJWKClient(config["jwks_url"], cache_keys=True, timeout=10)
        self.jwks_lock = threading.Lock()
        # 読んでから書くまでの間に、同じ人の別の操作を割り込ませない
        self.write_lock = threading.Lock()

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

    def handle(self, method: str, path: str, username: str, body: dict) -> dict:
        if method == "GET" and path == "/v1/account":
            return self.accounts.status(username)
        with self.write_lock:
            if method == "POST" and path == "/v1/account/keys":
                return self.accounts.add_key(username, body)
            if method == "POST" and path == "/v1/account/keys/delete":
                return self.accounts.delete_key(username, body)
            if method == "PUT" and path == "/v1/account/shell":
                return self.accounts.set_shell(username, body)
        raise ApiError(HTTPStatus.NOT_FOUND, "not_found")


class Handler(BaseHTTPRequestHandler):
    server_version = "account-agent"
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
        # アクセスログは出さない (操作は Accounts が監査ログとして出す)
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


def serve(config: dict) -> None:
    Handler.agent = Agent(config, Accounts(config, Ipa(config["ipa"])))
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
