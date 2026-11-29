# MOSAIC

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · **简体中文**

**M**ix-network **O**verlay with **S**phinx, **A**nonymous **I**nternet access and **C**over traffic

MOSAIC 是一个内置浏览器的匿名通信网络。它的设计目标是：即使是网络运营者、电信运营商、被动监听者、恶意中继节点乃至国家级攻击者，
也无法得知通信的**内容**以及**谁在与谁通信**。

> ⚠️ **研究原型。** 尚未经过独立的安全审计，也还没有公共网络。如果你的人身安全取决于匿名性，请使用 Tor Browser。

![打开 .mosaic 服务并展开网络面板的 MOSAIC 浏览器](docs/assets/browser.png)

## 有何不同

| | |
|---|---|
| **分片多路径（◇ 菱形）** | 每条消息以 k-of-n 方式拆分到互不共享节点的路径上。任何节点在每条消息中最多只能看到一个碎片；即使丢失 n−k 条路径，消息仍能送达 |
| **每一层都抗量子** | 链路、Sphinx 数据包的每一层以及端到端加密都同时使用 X25519 和 ML-KEM-768：只要其中之一未被攻破，被记录的流量就是安全的 |
| **混合与掩护流量** | 每一跳的随机延迟和持续的泊松掩护流量隐藏了你*何时*以及*多少*在通信 |
| **没有出口，或不集中于单一出口** | `.mosaic` 服务完全没有出口；多入口端点自行重组来自多个出口的碎片；普通网站仅限 HTTPS，且每个网站使用独立的出口 |
| **不泄露的浏览器** | 从不执行页面脚本；所有用户发送相同的请求头；每个网站使用独立的出口和 Cookie |
| **内存安全，交叉验证** | 禁止 `unsafe`、会从内存中清除密钥的 Rust 实现，经过模糊测试的解析器，并与独立的 Python 参考实现逐字节互通 |

## 快速开始

```bash
cargo build --release                 # 或下载发行版二进制文件
./target/release/mosaic demo          # 在本机运行完整网络，浏览器会自动打开
```

详见[快速开始](docs/zh-CN/getting-started.md)。

## 文档

[快速开始（中文）](docs/zh-CN/getting-started.md)。其他文档提供英文和韩文版本：

| English | 한국어 | |
|---|---|---|
| [User guide](docs/en/user-guide.md) | [사용자 가이드](docs/ko/user-guide.md) | 浏览器、安全级别、如何保持匿名 |
| [Operator guide](docs/en/operator-guide.md) | [운영 가이드](docs/ko/operator-guide.md) | 在生产环境运行权威服务器、节点和服务 |
| [Configuration](docs/en/configuration.md) | [설정 레퍼런스](docs/ko/configuration.md) | 全部命令与配置 |
| [Hosting standard](docs/en/hosting-standard.md) | [호스팅 표준](docs/ko/hosting-standard.md) | `.mosaic` 网站规范（MHS-1） |
| [Why MOSAIC](docs/en/why.md) | [왜 MOSAIC인가](docs/ko/why.md) | 与 VPN、Tor、Nym 的比较 |
| [Threat model](docs/en/threat-model.md) | [위협 모델](docs/ko/threat-model.md) | 防护对象、已知局限 |
| [Protocol](docs/en/protocol.md) | [프로토콜 명세](docs/ko/protocol.md) | 协议规范 |
| [Architecture](docs/en/architecture.md) | [구조](docs/ko/architecture.md) | 代码结构与测试 |
| [FAQ](docs/en/faq.md) | [자주 묻는 질문](docs/ko/faq.md) | 常见问题 |

安全问题请按照 [SECURITY.md](SECURITY.md) 私下报告。
