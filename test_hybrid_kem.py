"""Tests for hybrid_kem.py -- plain asserts, run: python3 test_hybrid_kem.py"""
import hybrid_kem as hk

sk, pk = hk.keygen()
ct, ss = hk.encaps(pk)

# roundtrip: decapsulated secret matches
assert hk.decaps(sk, ct) == ss

# fresh encapsulation gives a fresh secret
ct2, ss2 = hk.encaps(pk)
assert ss2 != ss and hk.decaps(sk, ct2) == ss2

# wrong private key -> different secret
sk2, _ = hk.keygen()
assert hk.decaps(sk2, ct) != ss

# tampered ciphertext (hash half) -> different secret
bad_ct = (ct[0], bytes([ct[1][0] ^ 1]) + ct[1][1:])
assert hk.decaps(sk, bad_ct) != ss

# tampered ciphertext (DH half) -> different secret
bad_ct2 = (ct[0] + 1, ct[1])
assert hk.decaps(sk, bad_ct2) != ss

# One component alone is not enough: an attacker who breaks the DH half
# (e.g. with a quantum computer) and learns ss_dh still cannot produce ss,
# and neither can one who somehow learns only the hash share.
_, eph_pk = hk.dh_keygen()  # dummy to keep linters quiet about imports
ss_dh = hk.dh_share(sk[0], ct[0])
assert hk.combine_partial(ss_dh=ss_dh, ct=ct) != ss
ss_hash = hk.hash_decaps(sk[1], ct[1])
assert hk.combine_partial(ss_hash=ss_hash, ct=ct) != ss
# both shares together do reproduce it (combiner is deterministic)
both = hk.combine_partial(ss_dh=ss_dh, ss_hash=ss_hash, ct=ct)
assert both == ss

print("all tests passed")
