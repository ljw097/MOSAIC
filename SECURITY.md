# Security policy

**English** · 한국어는 아래에

## Status

MOSAIC is a research prototype. It has **not** been independently audited. Do not rely on it where your safety
depends on anonymity; see [docs/en/threat-model.md](docs/en/threat-model.md) for what it does and doesn't protect.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through GitHub's
[private vulnerability reporting](https://github.com/ljw097/MOSAIC/security/advisories/new) for this repository.

Include what you found, how to reproduce it, and what an attacker gains (deanonymization, content disclosure,
denial of service…). We aim to acknowledge reports within 7 days and to publish a fix and an advisory once it is
available, crediting you unless you prefer otherwise.

In scope: the protocol (anonymity, unlinkability, confidentiality, integrity), the Rust implementation
(`crates/`), the browser (sanitizer bypasses, leaks outside the mixnet, cookie or site-isolation flaws), the
reference implementation (`reference/python/`) and the deployment files (`deploy/`, `Dockerfile`).

Known limits listed in the threat model (no audit, small network, classical directory signatures, long-term
intersection attacks) are not vulnerabilities by themselves, but new attacks that make them worse are welcome.

## Verifying releases

Release binaries come with `SHA256SUMS`. Verify downloads with `sha256sum -c SHA256SUMS --ignore-missing`.

---

## 보안 정책 (한국어)

MOSAIC은 연구용 프로토타입이며 독립 감사를 받지 않았습니다. 안전이 걸린 일에는 쓰지 마십시오.

보안 문제는 **공개 이슈로 올리지 말고**, 이 저장소의 GitHub
[비공개 취약점 신고](https://github.com/ljw097/MOSAIC/security/advisories/new)로 알려 주십시오. 발견한 내용, 재현 방법,
공격자가 얻는 것(신원 노출, 내용 노출, 서비스 거부 등)을 적어 주시면 7일 안에 확인하고, 수정과 함께 권고문을 게시합니다.
릴리스 실행 파일은 함께 배포되는 `SHA256SUMS`로 확인하십시오.
