# Generators for the session vectors

`e2e_vectors.py` and `link_vectors.py` produced `e2e_session` and `link_handshake` in `../reference.json`. They run
the former Python reference implementation (removed in 0.4.8, still in git history) with recorded randomness, so the
Rust tests can recompute every secret and must match every byte of an independent implementation.

```bash
git archive 6a37264^ reference/python | tar -x -C /tmp/mosaic-ref     # the last commit that had it
python3 -I e2e_vectors.py /tmp/mosaic-ref/reference/python > e2e.json    # needs cryptography >= 47
python3 -I link_vectors.py /tmp/mosaic-ref/reference/python > link.json
```

Regenerating gives different bytes (the INIT timestamp and the KEM encapsulations are fresh); any run is valid.
