# MOSAIC Python reference implementation

The **reference implementation** of the MOSAIC protocol, kept byte-for-byte compatible with the Rust implementation
in [`crates/`](../../crates) (the `mosaic` binary you actually run). It exists to check the specification: the test
suite here exchanges every message format with the Rust code and runs networks that mix both implementations.

**Not for production.** Run the Rust `mosaic` binary for any node, authority, service or endpoint that others can
reach. The reference mirrors the Rust resource limits so tests behave alike, but it is not hardened, measured or
reviewed for public exposure.

```bash
cargo build --release -p mosaic-cli -p mosaic-core --bins   # from the repository root
pip install -e '.[test]'
pytest -q tests          # reference tests, Rust interop, mixed Python/Rust network
mosaic-py --help         # the Python CLI (same commands as the original prototype)
```

The browser shell (`mosaic/browser/static`) and UI strings (`mosaic/browser/i18n_data`) are symlinks to the files
owned by `crates/mosaic-browser`, so both implementations ship the same UI. Documentation: [docs/](../../docs/README.md).
