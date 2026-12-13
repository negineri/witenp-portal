# witenp-portal

witenp の利用者向けポータル (`https://portal.witenp.com/`) と、各サービスのホストに置くエージェントのコード。
配置の設定 (Ansible のロールと Terraform) は [negineri/ansible-witenp](https://github.com/negineri/ansible-witenp) にあり、
このリポジトリのリリース (tar.gz) を取って各ホストに置く。

| ディレクトリ | 置き場所 | 役割 |
| --- | --- | --- |
| `portal/` | portal01 (Flask / gunicorn) | 画面。操作は各エージェントに任せ、利用者を自分では決めない |
| `smb-agent/` | smb01 | 本人の Samba アカウントを操作する API と、root で動くヘルパー |
| `inference-key-agent/` | gpu01 | 本人の推論 API の鍵を発行・削除する API |
| `vm-agent/` | vma01 | 本人の VM の依頼を ansible-witenp の PR にする API。Windows の VM のパスワードも決める |
| `account-agent/` | vma01 | 本人の FreeIPA の SSH 公開鍵とログインシェルを変える API |

認証の流れ (oauth2-proxy → portal → エージェントがアクセストークンを検証する) と運用は
ansible-witenp の `docs/portal.md` を参照。

## 開発

依存はホストでは Debian のパッケージ (`python3-flask`、`python3-jwt` など) を使う。手元では uv で揃える。

```bash
uv run --group dev pytest
uv run --group dev black --check .
```

## リリース

`v<年>.<月>.<連番>` のタグを push すると、`.github/workflows/release.yml` が
`witenp-portal-<バージョン>.tar.gz` と `SHA256SUMS` を Release に載せる。ansible-witenp の
`fetch_witenp_portal` ロールのバージョンを上げると、CI が各ホストに配り直す
(Renovate が PR にする)。
