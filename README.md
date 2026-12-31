# CAP-0087: independent check of the Soroban host functions

Runs `verify_sig_ml_dsa_{44,65,87}` from `soroban-env-host` 30.0.0 natively,
with `ml-dsa` pinned to 0.1.1 (same checksum as the `Cargo.lock` of
rs-soroban-env v30.0.0).

Test signatures come from `dilithium-py` 1.5.1, which shares no code with
RustCrypto, plus the Wycheproof verify vectors (C2SP/wycheproof `cb2308fa`,
Apache-2.0).

| Check | 44 | 65 | 87 |
| --- | --- | --- | --- |
| Wycheproof | 180 | 210 | 241 |
| Valid signature, every context length 0-255 | 256 | 256 | 256 |
| Same signature, one context bit changed | 255 | 255 | 255 |
| 256-byte context | 1 | 1 | 1 |
| One bit flipped in each signature byte | 2420 | 3309 | 4627 |
| One bit flipped in each public key byte | 1312 | 1952 | 2592 |
| One bit flipped in each message byte | 64 | 64 | 64 |
| Wrong signature / key length | 6 | 6 | 6 |

Result, x86_64 and arm64, 31 December 2026: 18,589 cases on each, 0 mismatches. Every rejection
is `Crypto/InvalidInput`, as CAP-0087 specifies.

Not covered: metering and cost calibration, calls from a Wasm contract
or on a live network. This is testing, not an audit.

    pip install dilithium-py==1.5.1
    python3 gen.py              # new random keys on each run
    cd h && cargo run --release --locked
