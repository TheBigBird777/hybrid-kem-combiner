# hybrid-kem-combiner

A small, readable demonstration of **hybrid key encapsulation** — the
pattern the world is actually deploying for post-quantum migration.

## Why hybrid?

`X25519MLKEM768`, the hybrid used by TLS (and the default in modern
browsers and OpenSSH's `mlkem768x25519-sha256`), runs a classical
algorithm and a post-quantum KEM side by side and combines both shared
secrets in one KDF. The result is secure if *either* component holds
up: the classical half covers you if the new math has a flaw, the PQ
half covers you against "harvest now, decrypt later" quantum attacks.

## What this code does

```python
import hybrid_kem as hk

sk, pk = hk.keygen()
ct, ss = hk.encaps(pk)
assert hk.decaps(sk, ct) == ss
```

- **Classical half:** Diffie-Hellman in the RFC 3526 group 14
  (2048-bit MODP) — real DH, the kind Shor's algorithm breaks.
- **Second half:** a toy hash-based KEM (`pk = SHAKE256(sk)`; the share
  is a hash preimage puzzle). It is *not* a real KEM — it fills the
  "independent second mechanism" slot so the combiner logic is the
  star of the show.
- **Combiner:** `ss = SHAKE256(ss_dh || ss_hash || ct_dh || ct_hash)`.
  Binding the ciphertexts into the KDF, as the real hybrid designs do,
  stops cross-session mix-and-match attacks.

The test suite demonstrates the point of the exercise: a party who
breaks *only one* component (say, DH via a quantum computer) and feeds
their share into the combiner still cannot reproduce the session key:

```
python3 test_hybrid_kem.py
```

## Honest limits

- Educational. The hash KEM is a stand-in, not ML-KEM; for the real
  pattern read RFC 10024-era hybrid TLS design and FIPS 203.
- The DH group check here is minimal (range check only); real code
  needs small-subgroup care.
- Not constant-time, not audited.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
