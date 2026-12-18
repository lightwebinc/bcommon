# groupseal Python cross-check

`check.py` reproduces every seal and every open in
`testdata/vectors/groupseal-v1.json` with coincurve (libsecp256k1) and
cryptography (OpenSSL) alone, so the envelope is checked by a second
language and a second curve and AEAD implementation, not only by Go.

It is not run in CI; run it after any change to the vectors:

```sh
uv venv --python 3.13 /var/tmp/gs-py
uv pip install --python /var/tmp/gs-py/bin/python coincurve cryptography
/var/tmp/gs-py/bin/python -I check.py ../../testdata/vectors/groupseal-v1.json
```

Output on 2026-12-18 (coincurve 21.0.0, cryptography 51.0.1):

```text
ok  seal: content key, ephemeral y even (80 bytes)
ok  seal: content key, ephemeral y odd (80 bytes)
ok  seal: content key, no aad (80 bytes)
ok  seal: content key, another context (80 bytes)
ok  seal: one byte (49 bytes)
ok  open: opens
ok  open: ephemeral y odd opens
ok  open: another receiving key (refused)
ok  open: another hall (refused)
ok  open: another origin (refused)
ok  open: another group (refused)
ok  open: another epoch (refused)
ok  open: another aad (refused)
ok  open: ephemeral byte changed (refused)
ok  open: ciphertext byte changed (refused)
ok  open: tag byte changed (refused)
ok  open: 79 bytes (refused)
ok  open: 48 bytes, empty plaintext (refused)
ok  open: ephemeral x not on the curve (refused)
ok  open: ephemeral x above the field prime (refused)
5 seals, 15 opens, 0 disagree
```
