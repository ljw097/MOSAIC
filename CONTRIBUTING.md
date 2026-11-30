# Contributing

Thanks for your interest in MOSAIC. Start with [docs/en/architecture.md](docs/en/architecture.md) for the code
layout and how things are tested.

## Before you send a change

```bash
cargo fmt --all
cargo clippy --release --all-targets -- -D warnings
cargo test --release
cargo build --release -p mosaic-cli -p mosaic-core --bins
cd reference/python && pip install -e '.[test]' && pytest -q tests
```

CI runs the same checks, plus a build with the minimum Rust version (1.88), macOS and Windows builds, and the
container image.

## Rules of the codebase

- **No `unsafe`** (`#![forbid(unsafe_code)]`), no `unwrap()` outside tests, secrets in `Zeroizing` buffers.
- **Every randomness that matters comes from the OS CSPRNG** (`mosaic_core::crypto`).
- **Network input never panics.** New parsers get property tests in the style of
  `crates/mosaic-core/tests/robustness.rs`.
- **Behavior is tested in Rust on real networks.** Attacks and failures are injected through the `test-hooks`
  cargo feature of `mosaic-net` (enabled only for its tests; never in release builds). See
  `crates/mosaic-net/tests/scenarios.rs`.
- **Protocol changes change both implementations.** The Python reference must stay byte-compatible; extend
  `reference/python/tests/test_rust_interop.py` and update [docs/en/protocol.md](docs/en/protocol.md).
- **Privacy in logs.** Nodes never log client destinations; clients log destinations only at debug level.
- **Docs in English and Korean.** User-visible changes update `docs/en` and `docs/ko` (and UI strings in
  `crates/mosaic-browser/i18n/*.json` and `static/i18n.js`). See [docs/README.md](docs/README.md#translating).
- Add an entry to [CHANGELOG.md](CHANGELOG.md).

Security problems: please follow [SECURITY.md](SECURITY.md) instead of opening an issue.
