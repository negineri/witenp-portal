# AGENTS.md

コーディングエージェント向けの指示。

- 変更を出す前に `uv run --group dev pytest` と `uv run --group dev black --check .` を通す。
- ここに置くのはアプリのコードだけ。ホスト名・秘密・systemd ユニットなど配置の設定は
  ansible-witenp に置く。設定はロールが書く JSON (`--config` / `PORTAL_CONFIG`) で受け取る。
- 実行時の依存は Debian stable のパッケージにあるものに限る (pip を使わない)。
- エージェントは利用者をポータルから受け取らず、Authentik のアクセストークン (JWT) の
  `preferred_username` で決める。この形を崩さない。
- 本番に出る前に ansible-witenp の test-vm で試す (ansible-witenp の AGENTS.md)。
