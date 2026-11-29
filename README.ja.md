# MOSAIC

[English](README.md) · [한국어](README.ko.md) · **日本語** · [简体中文](README.zh-CN.md)

**M**ix-network **O**verlay with **S**phinx, **A**nonymous **I**nternet access and **C**over traffic

MOSAIC はブラウザーを内蔵した匿名通信ネットワークです。ネットワーク運営者、通信事業者、受動的な監視者、悪意ある中継ノード、
国家レベルの攻撃者でさえ、通信の**内容**と**誰が誰と通信しているか**を知ることができないように設計されています。

> ⚠️ **研究用プロトタイプです。** 独立したセキュリティ監査を受けておらず、公開ネットワークもまだありません。
> 匿名性に身の安全がかかっている場合は Tor Browser を使ってください。

![.mosaic サービスを開き、ネットワークパネルを表示した MOSAIC ブラウザー](docs/assets/browser.png)

## 何が違うのか

| | |
|---|---|
| **分割マルチパス（◇ ダイヤモンド）** | すべてのメッセージを、ノードを共有しない経路に k-of-n で分割します。どのノードもメッセージあたり 1 つを超える断片を見ることはなく、n−k 本の経路を失ってもメッセージは届きます |
| **すべての層で耐量子** | リンク、Sphinx パケットの全層、エンドツーエンド暗号化で X25519 と ML-KEM-768 を組み合わせます。どちらか一方が破られなければ、記録されたトラフィックは安全です |
| **ミキシングとカバートラフィック** | ホップごとのランダムな遅延と常に流れる Poisson カバートラフィックが、*いつ*、*どれだけ*通信しているかを隠します |
| **出口なし、または出口が一つに集中しない** | `.mosaic` サービスには出口がまったくなく、マルチエントリー・エンドポイントは複数の出口からの断片を自ら再構成します。通常のサイトは HTTPS のみで、サイトごとに別の出口を使います |
| **漏れないブラウザー** | ページのスクリプトを実行せず、全ユーザーが同じヘッダーを送り、サイトごとに出口と Cookie を分けます |
| **メモリ安全と相互検証** | `unsafe` を禁止し鍵をメモリから消去する Rust 実装、ファジング済みのパーサー、独立した Python 参照実装とのバイト単位の相互運用 |

## クイックスタート

```bash
cargo build --release                 # またはリリースのバイナリをダウンロード
./target/release/mosaic demo          # 自分のマシンの中にネットワーク全体。ブラウザーが自動で開きます
```

詳しくは[はじめに](docs/ja/getting-started.md)をご覧ください。

## ドキュメント

[はじめに（日本語）](docs/ja/getting-started.md)。その他のドキュメントは英語と韓国語で提供しています：

| English | 한국어 | |
|---|---|---|
| [User guide](docs/en/user-guide.md) | [사용자 가이드](docs/ko/user-guide.md) | ブラウザー、セキュリティレベル、匿名性を守るには |
| [Operator guide](docs/en/operator-guide.md) | [운영 가이드](docs/ko/operator-guide.md) | 権威サーバー、ノード、サービスの本番運用 |
| [Configuration](docs/en/configuration.md) | [설정 레퍼런스](docs/ko/configuration.md) | すべてのコマンドと設定 |
| [Hosting standard](docs/en/hosting-standard.md) | [호스팅 표준](docs/ko/hosting-standard.md) | `.mosaic` サイトの規則（MHS-1） |
| [Why MOSAIC](docs/en/why.md) | [왜 MOSAIC인가](docs/ko/why.md) | VPN、Tor、Nym との比較 |
| [Threat model](docs/en/threat-model.md) | [위협 모델](docs/ko/threat-model.md) | 何を誰から守るか、既知の限界 |
| [Protocol](docs/en/protocol.md) | [프로토콜 명세](docs/ko/protocol.md) | プロトコル仕様 |
| [Architecture](docs/en/architecture.md) | [구조](docs/ko/architecture.md) | コード構成とテスト |
| [FAQ](docs/en/faq.md) | [자주 묻는 질문](docs/ko/faq.md) | よくある質問 |

セキュリティ上の問題は [SECURITY.md](SECURITY.md) に従って非公開で報告してください。
