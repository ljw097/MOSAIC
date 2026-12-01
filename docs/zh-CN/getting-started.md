# 快速开始

[English](../en/getting-started.md) · [한국어](../ko/getting-started.md) · [日本語](../ja/getting-started.md) · **简体中文**

几分钟内在你的电脑上运行 MOSAIC：先在本机启动一个完整的演示网络，然后连接到真实网络。

> ⚠️ MOSAIC 是研究原型。它尚未经过独立的安全审计，也还没有公共网络。
> 如果你的人身安全取决于匿名性，请使用 Tor Browser。
> 完整文档（用户指南、运维指南、协议规范、威胁模型）提供[英文](../en/)和[韩文](../ko/)版本。

## 1. 安装

MOSAIC 只有一个程序：`mosaic`。任选一种方式获取。

**下载发行版**（Linux x86_64/aarch64、macOS Intel/Apple Silicon、Windows）：从
[发行页面](https://github.com/ljw097/MOSAIC/releases)下载并解压，把 `mosaic` 放到 `PATH` 中。
请用同一发行版中的 `SHA256SUMS` 校验文件。

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/ljw097/MOSAIC/\.github/workflows/release\.yml@refs/(tags/v.+|heads/main)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf mosaic-v*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 mosaic-v*/mosaic /usr/local/bin/mosaic
```

**从源码构建**（Rust 1.88 或更高版本）：

```bash
git clone https://github.com/ljw097/MOSAIC && cd MOSAIC
cargo build --release          # 可执行文件位于 target/release/mosaic
```

**容器**：

```bash
docker run --rm --network host ghcr.io/ljw097/mosaic demo --no-open
```

检查安装：`mosaic --version`

## 2. 体验：本机上的完整网络

```bash
mosaic demo
```

它在一个进程中启动真实网络的全部组成部分（3 台目录权威服务器、3 个网关、3 层共 15 个混合节点、5 个出口），
外加一个演示用的 `.mosaic` 服务、一个演示用的多入口端点，以及你的客户端。几秒钟后，你常用的浏览器会打开 MOSAIC 浏览器。

在 MOSAIC 浏览器中可以试试：

1. 打开终端中 **Try** 一行显示的 `.mosaic` 地址。这个页面来自一个**没有出口节点**的服务，全程端到端加密。
2. 打开 `http://demo-shop.example/`。你的请求被拆成碎片，经由多个不同的出口到达服务器。
3. 点击右上角的图表图标打开**网络面板**：即使你什么都不做，掩护流量也一直在流动。
4. 点击地址栏左侧的徽标，可以看到页面经过的路径。

演示网络只存在于你的电脑里，因此**不提供任何匿名性**，只用于了解 MOSAIC 的工作方式。按 **Ctrl+C** 停止。

常用选项：`--no-open`（不自动打开浏览器）、`--allow-private`（允许演示网络的出口访问本机上的服务器）。
界面语言支持英文和韩文。

## 3. 连接真实网络

MOSAIC 网络由其**目录权威服务器**标识。运营者以 `主机:端口:公钥` 的格式公布它们。用它们生成客户端配置：

```bash
mosaic init client --dir ~/.config/mosaic \
  --authority dir1.example.org:7000:6f1d…  \
  --authority dir2.example.org:7000:a9c4…  \
  --authority dir3.example.org:7000:1b77…
mosaic client --config ~/.config/mosaic/client.toml
```

浏览器会自动打开。客户端运行期间可以使用：

| 命令 | 作用 |
|---|---|
| `mosaic status` | 浏览器地址、网络规模、网关、流量、回环状态 |
| `mosaic open` | 再次打开 MOSAIC 浏览器 |
| Ctrl+C | 断开连接 |

## 4. 让其他程序也走 MOSAIC

客户端同时是 `127.0.0.1:9050` 上的 SOCKS5 代理。请使用 **socks5h**（主机名在出口处解析，而不是在你的电脑上）。

```bash
curl --socks5-hostname 127.0.0.1:9050 https://example.com
```

只有把*所有*连接都交给代理的程序才是安全的。普通浏览器会通过 DNS、WebRTC、指纹等多种途径泄露信息。
如确有需要，请使用兼容模式（`mosaic client --config … --chromium`）。

## 5. 接下来

- 用户指南：[English](../en/user-guide.md) · [한국어](../ko/user-guide.md)
- 运维指南：[English](../en/operator-guide.md) · [한국어](../ko/operator-guide.md)
- 为什么选择 MOSAIC：[English](../en/why.md) · [한국어](../ko/why.md)
- 威胁模型：[English](../en/threat-model.md) · [한국어](../ko/threat-model.md)
