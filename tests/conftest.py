"""テストの共通部品。

アプリはファイル名にハイフンを含む単体のスクリプトなので、パスから読み込む。
"""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]


def load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class Issuer:
    """Authentik の代わりにアクセストークンを署名する。"""

    issuer = "https://idp.example/application/o/portal/"
    audience = "portal"

    def __init__(self):
        self.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )

    def token(self, username="alice", groups=("tamesareru-members",), **claims) -> str:
        now = int(time.time())
        payload = {
            "iss": self.issuer,
            "aud": self.audience,
            "iat": now,
            "exp": now + 3600,
            "preferred_username": username,
            "groups": list(groups),
        } | claims
        return jwt.encode(payload, self.private_key, algorithm="RS256")

    def patch(self, agent) -> None:
        """エージェントの JWKS の取得をこの鍵に差し替える。"""
        key = jwt.PyJWK.from_dict(
            json.loads(
                jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key.public_key())
            )
            | {"alg": "RS256"}
        )
        agent.jwks.get_signing_key_from_jwt = lambda token: key


@pytest.fixture(scope="session")
def issuer() -> Issuer:
    return Issuer()
