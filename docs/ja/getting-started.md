# はじめに

[English](../en/getting-started.md) · [한국어](../ko/getting-started.md) · **日本語** · [简体中文](../zh-CN/getting-started.md)

数分で MOSAIC を自分のコンピューターで動かします。まず自分のマシンの中にネットワーク全体を立ち上げて試し、
次に実際のネットワークに接続します。

> ⚠️ MOSAIC は研究用のプロトタイプです。独立したセキュリティ監査を受けておらず、公開ネットワークもまだありません。
> 匿名性に身の安全がかかっている場合は Tor Browser を使ってください。
> 詳しい資料（ユーザーガイド、運用ガイド、プロトコル仕様、脅威モデル）は[英語](../en/)と[韓国語](../ko/)で提供しています。

## 1. インストール

MOSAIC は `mosaic` という一つのプログラムです。次のいずれかの方法で入手します。

**リリースをダウンロード**（Linux x86_64/aarch64、macOS Intel/Apple Silicon、Windows）：
[リリースページ](https://github.com/ljw097/MOSAIC/releases)から取得して展開し、`mosaic` を `PATH` に置きます。
同じリリースの `SHA256SUMS` でファイルを確認してください。

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/ljw097/MOSAIC/\.github/workflows/release\.yml@refs/(tags/v.+|heads/main)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf mosaic-v*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 mosaic-v*/mosaic /usr/local/bin/mosaic
```

**ソースからビルド**（Rust 1.88 以上）：

```bash
git clone https://github.com/ljw097/MOSAIC && cd MOSAIC
cargo build --release          # 実行ファイルは target/release/mosaic
```

**コンテナ**：

```bash
docker run --rm --network host ghcr.io/ljw097/mosaic demo --no-open
```

確認：`mosaic --version`

## 2. 試す：自分のマシンの中のネットワーク全体

```bash
mosaic demo
```

実際のネットワークと同じ構成（ディレクトリ権威サーバー 3 台、ゲートウェイ 3 台、3 層のミックス 15 台、出口 5 台）に、
デモ用の `.mosaic` サービス、デモ用のマルチエントリー・エンドポイント、そしてあなたのクライアントを一つのプロセスで起動します。
数秒後、普段のブラウザーで MOSAIC ブラウザーが開きます。

MOSAIC ブラウザーで試すこと：

1. ターミナルの **Try** に表示された `.mosaic` アドレスを開きます。このページは**出口ノードのない**サービスから、
   エンドツーエンド暗号化で届きました。
2. `http://demo-shop.example/` を開きます。リクエストは複数の異なる出口を通った断片としてサーバーに届きました。
3. 右上のグラフアイコンで**ネットワークパネル**を開くと、何もしていなくてもカバートラフィックが流れているのがわかります。
4. アドレスバー左のバッジをクリックすると、ページが通った経路が表示されます。

デモネットワークはあなたのマシンの中だけにあるため、**匿名性はありません**。MOSAIC の仕組みを見るためのものです。
**Ctrl+C** で止めます。

便利なオプション：`--no-open`（ブラウザーを開かない）、`--allow-private`（デモの出口が自分のマシン上のサーバーにも接続できるようにする）。
UI の言語は英語と韓国語です。

## 3. 実際のネットワークに接続する

MOSAIC ネットワークは**ディレクトリ権威サーバー**で識別されます。運営者が `ホスト:ポート:公開鍵` の形式で公開します。
それを使ってクライアントの設定を作ります。

```bash
mosaic init client --dir ~/.config/mosaic \
  --authority dir1.example.org:7000:6f1d…  \
  --authority dir2.example.org:7000:a9c4…  \
  --authority dir3.example.org:7000:1b77…
mosaic client --config ~/.config/mosaic/client.toml
```

ブラウザーが自動で開きます。実行中は次のコマンドが使えます。

| コマンド | 内容 |
|---|---|
| `mosaic status` | ブラウザーのアドレス、ネットワークの規模、ゲートウェイ、トラフィック、ループの状態 |
| `mosaic open` | MOSAIC ブラウザーをもう一度開く |
| Ctrl+C | 切断 |

## 4. 他のプログラムで使う

クライアントは `127.0.0.1:9050` の SOCKS5 プロキシでもあります。**socks5h**（ホスト名を出口側で解決）を使ってください。

```bash
curl --socks5-hostname 127.0.0.1:9050 https://example.com
```

*すべての*通信をプロキシに送るプログラムだけが安全です。通常のブラウザーは DNS、WebRTC、フィンガープリントなど
さまざまな経路で情報が漏れます。どうしても必要な場合は互換モード（`mosaic client --config … --chromium`）を使ってください。

## 5. 次に読むもの

- ユーザーガイド：[English](../en/user-guide.md) · [한국어](../ko/user-guide.md)
- 運用ガイド：[English](../en/operator-guide.md) · [한국어](../ko/operator-guide.md)
- なぜ MOSAIC か：[English](../en/why.md) · [한국어](../ko/why.md)
- 脅威モデル：[English](../en/threat-model.md) · [한국어](../ko/threat-model.md)
