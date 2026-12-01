# MOSAIC documentation

The English text is canonical; translations follow it. If a translation disagrees with English, English wins —
please report the difference.

| Document | English | 한국어 | 日本語 | 简体中文 |
|---|---|---|---|---|
| Quick start | [en](en/quickstart.md) | [ko](ko/quickstart.md) | | |
| Getting started | [en](en/getting-started.md) | [ko](ko/getting-started.md) | [ja](ja/getting-started.md) | [zh-CN](zh-CN/getting-started.md) |
| User guide | [en](en/user-guide.md) | [ko](ko/user-guide.md) | | |
| Operator guide | [en](en/operator-guide.md) | [ko](ko/operator-guide.md) | | |
| Configuration reference | [en](en/configuration.md) | [ko](ko/configuration.md) | | |
| Hosting standard (MHS-1) | [en](en/hosting-standard.md) | [ko](ko/hosting-standard.md) | | |
| Why MOSAIC | [en](en/why.md) | [ko](ko/why.md) | | |
| Threat model | [en](en/threat-model.md) | [ko](ko/threat-model.md) | | |
| Protocol specification | [en](en/protocol.md) | [ko](ko/protocol.md) | | |
| Architecture | [en](en/architecture.md) | [ko](ko/architecture.md) | | |
| FAQ | [en](en/faq.md) | [ko](ko/faq.md) | | |
| Public testnet | [en](en/testnet.md) | [ko](ko/testnet.md) | | |

**Who should read what**

- *Using MOSAIC*: quick start → getting started → user guide → FAQ.
- *Running nodes or sites*: operator guide → configuration reference → hosting standard.
- *Evaluating MOSAIC*: why MOSAIC → threat model → protocol specification.
- *Working on the code*: architecture → [CONTRIBUTING.md](../CONTRIBUTING.md).

## Translating

Each language has its own directory with the same file names as `en/`. To add or update a translation, copy the
English file, translate it, keep the headings' structure and code blocks, and add the language to the switcher line
at the top of every version of that document and to the table above. UI strings live in
`crates/mosaic-browser/i18n/*.json` (server pages) and `crates/mosaic-browser/static/i18n.js` (the shell).
