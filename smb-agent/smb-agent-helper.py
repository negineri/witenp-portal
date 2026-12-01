#!/usr/bin/python3 -I
"""smb01 の Samba アカウントを 1 人分だけ操作する root 用のヘルパー。

smb-agent (非特権) が sudo 経由で呼ぶ。sudo で許しているのはこのファイルだけなので、
引数はすべてここで検証し直す (smb-agent が乗っ取られても、このヘルパーにできる
ことしかできない)。

  smb-agent-helper status       <ユーザー>   … JSON で状態を返す
  smb-agent-helper create       <ユーザー>   … Unix ユーザー・home・Samba アカウント・Komga の置き場を作る
  smb-agent-helper set-password <ユーザー>   … Samba のパスワードを変える
  smb-agent-helper enable       <ユーザー>   … Samba アカウントを有効にする
  smb-agent-helper disable      <ユーザー>   … Samba アカウントを無効にする

パスワードは標準入力の 1 行目で受け取る (コマンドラインには出さない)。
設定 (パスや最小長) は root だけが書ける /etc/smb-agent/helper.json から読む。

終了コード: 0 成功 / 2 引数や状態が不正 (標準エラー出力にエラーコード) / 1 それ以外の失敗
"""

from __future__ import annotations

import fcntl
import json
import os
import pwd
import re
import subprocess
import sys
from pathlib import Path

CONFIG_PATH = Path("/etc/smb-agent/helper.json")
LOCK_PATH = Path("/run/smb-agent-helper.lock")
# IPA の uid に使える文字 (setup_userweb の nginx の map と同じ)。長さは useradd の上限
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
# 改行は smbpasswd -s の区切りになるので、制御文字はまとめて拒否する
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_PASSWORD_LENGTH = 128
ACTIONS = ("status", "create", "set-password", "enable", "disable")


class UsageError(Exception):
    """呼び出し側 (利用者) に原因がある失敗。メッセージはエラーコード (英小文字と _)
    で、smb-agent がそのまま API の応答とポータルの文言の選択に使う。"""


def run(cmd: list[str], *, stdin: str | None = None) -> str:
    result = subprocess.run(
        cmd, input=stdin, capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        tail = " ".join(result.stderr.strip().splitlines()[-3:])
        raise RuntimeError(f"{cmd[0]} failed (rc={result.returncode}): {tail}")
    return result.stdout


def load_config() -> dict:
    return json.loads(CONFIG_PATH.read_text())


def check_username(config: dict, username: str) -> pwd.struct_passwd | None:
    """操作してよいユーザー名か確かめ、Unix ユーザーがいればその情報を返す。"""
    if not USERNAME_RE.match(username) or username in config["reserved_users"]:
        raise UsageError("username_not_allowed")
    try:
        entry = pwd.getpwnam(username)
    except KeyError:
        return None
    # 既存のシステムユーザー (root や komga など) は名前が IPA の uid と重なっても触らない
    if entry.pw_uid < config["min_uid"] or entry.pw_uid == 65534:
        raise UsageError("username_is_a_system_account")
    return entry


def read_password(config: dict) -> str:
    password = sys.stdin.readline().rstrip("\n")
    if len(password) < config["min_password_length"]:
        raise UsageError("password_too_short")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise UsageError("password_too_long")
    if CONTROL_CHARS_RE.search(password):
        raise UsageError("password_contains_control_characters")
    return password


def samba_flags(username: str) -> str | None:
    """pdbedit の Account Flags (例: "[U          ]")。アカウントが無ければ None。"""
    result = subprocess.run(
        ["pdbedit", "-L", "-v", "-u", username],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Account Flags":
            return value.strip()
    raise RuntimeError(f"pdbedit returned no Account Flags for {username}")


def home_dir(config: dict, username: str) -> Path:
    return Path(config["home_root"]) / username


def status(config: dict, username: str) -> dict:
    flags = samba_flags(username)
    return {
        "username": username,
        "exists": flags is not None,
        "enabled": flags is not None and "D" not in flags,
        "home": home_dir(config, username).is_dir(),
    }


def setup_komga(config: dict, username: str, home: Path) -> None:
    """install_samba の tasks/komga_library.yml を 1 人分だけ行う。

    Ansible の play を流し直したときに同じ結果になるよう、ディレクトリの持ち主・
    モードと fstab の書式 (ansible.posix.mount が書くもの) を揃えている。
    """
    komga = config["komga"]
    library = Path(komga["dir"]) / username
    for path in (library, library / "public", library / "private"):
        run(
            [
                "install",
                "-d",
                "-o",
                username,
                "-g",
                komga["group"],
                "-m",
                "0750",
                str(path),
            ]
        )

    mount_point = home / komga["home_dirname"]
    if not mount_point.exists():
        # bind mount が外れているときに書き込まれないよう root 所有の 0000 にする
        run(
            [
                "install",
                "-d",
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                "0000",
                str(mount_point),
            ]
        )

    fstab = Path("/etc/fstab")
    entry = (
        f"{library} {mount_point} none bind,x-systemd.requires=zfs-mount.service 0 0"
    )
    lines = fstab.read_text().splitlines()
    if not any(
        line.split()[1:2] == [str(mount_point)] for line in lines if line.strip()
    ):
        with fstab.open("a") as f:
            f.write(entry + "\n")
        run(["systemctl", "daemon-reload"])
    if (
        subprocess.run(["mountpoint", "-q", str(mount_point)], check=False).returncode
        != 0
    ):
        run(["mount", str(mount_point)])


def create(config: dict, username: str, entry: pwd.struct_passwd | None) -> None:
    if samba_flags(username) is not None:
        raise UsageError("samba_account_already_exists")
    password = read_password(config)
    home = home_dir(config, username)

    if entry is None:
        # smb01 にログインはさせない。UID は smb01 のローカルで振る (IPA とは揃わない)
        run(
            [
                "useradd",
                "--no-create-home",
                "--home-dir",
                str(home),
                "--shell",
                "/usr/sbin/nologin",
                "--user-group",
                username,
            ]
        )
    if not home.exists():
        run(["install", "-d", "-o", username, "-g", username, "-m", "0700", str(home)])

    # 既にある home に中身の入った komga/ があると bind mount で隠れてしまう。
    # Ansible の play と同じく止める (Samba アカウントを作る前に)
    komga_mount_point = home / config["komga"]["home_dirname"]
    if (
        config["komga"]["enabled"]
        and komga_mount_point.is_dir()
        and not os.path.ismount(komga_mount_point)
        and any(komga_mount_point.iterdir())
    ):
        raise RuntimeError(f"{komga_mount_point} is not empty; move its contents first")

    run(["smbpasswd", "-s", "-a", username], stdin=f"{password}\n{password}\n")

    if config["komga"]["enabled"]:
        setup_komga(config, username, home)


def set_password(config: dict, username: str) -> None:
    if samba_flags(username) is None:
        raise UsageError("samba_account_does_not_exist")
    password = read_password(config)
    run(["smbpasswd", "-s", username], stdin=f"{password}\n{password}\n")


def set_enabled(username: str, enabled: bool) -> None:
    if samba_flags(username) is None:
        raise UsageError("samba_account_does_not_exist")
    run(["smbpasswd", "-e" if enabled else "-d", username])


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ACTIONS:
        print(f"usage: {sys.argv[0]} {{{'|'.join(ACTIONS)}}} USER", file=sys.stderr)
        return 2
    action, username = sys.argv[1], sys.argv[2]
    os.umask(0o022)
    config = load_config()

    # 同じ人の操作が重なったとき (二重送信など) に useradd などが競合しないようにする
    with LOCK_PATH.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            entry = check_username(config, username)
            if action == "status":
                print(json.dumps(status(config, username)))
            elif action == "create":
                create(config, username, entry)
            elif action == "set-password":
                set_password(config, username)
            else:
                set_enabled(username, action == "enable")
        except UsageError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
