"""Hybrid key encapsulation: classical DH + a hash-based KEM, combined.

Demonstrates the pattern used by real post-quantum migration:
X25519MLKEM768 (TLS, RFC 10024-style hybrid design) runs a classical
and a post-quantum KEM in parallel and feeds *both* shared secrets
(and both ciphertexts) into one KDF, so the session key is safe if
EITHER component survives.

Here the two components are educational stand-ins:

* Classical: finite-field Diffie-Hellman in the RFC 3526 group 14
  (2048-bit MODP) -- the thing Shor's algorithm breaks.
* "Hash KEM": a toy one-way KEM. sk is a random seed, pk = SHAKE256(sk);
  encapsulation picks a random r, sends ct = r, and derives the share
  as SHAKE256(r || pk); decapsulation recomputes SHAKE256(r || SHAKE256(sk)).
  It is a preimage puzzle, not a real KEM -- it only stands in for the
  "independent second mechanism" slot in the combiner.

Combiner (the part worth studying):

    ss = SHAKE256(ss_dh || ss_hash || ct_dh || ct_hash, 32)

Binding the ciphertexts in stops mix-and-match attacks between
sessions. Educational code only.
"""

import hashlib
import secrets

# RFC 3526 group 14 prime (2048-bit MODP), generator 2.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2


def _shake(data, out=32):
    return hashlib.shake_256(data).digest(out)


def _i2b(x):
    return x.to_bytes((P.bit_length() + 7) // 8, "big")


# ------------------------------------------------------------ DH half ----

def dh_keygen():
    sk = secrets.randbelow(P - 3) + 2
    return sk, pow(G, sk, P)


def dh_share(sk, peer_pk):
    if not 2 <= peer_pk <= P - 2:
        raise ValueError("invalid DH public value")
    return _i2b(pow(peer_pk, sk, P))


# --------------------------------------------------------- hash half -----

def hash_keygen():
    sk = secrets.token_bytes(32)
    return sk, _shake(b"hashkem-pk" + sk)


def hash_encaps(pk):
    r = secrets.token_bytes(32)
    return r, _shake(b"hashkem-ss" + r + pk)


def hash_decaps(sk, ct):
    pk = _shake(b"hashkem-pk" + sk)
    return _shake(b"hashkem-ss" + ct + pk)


# ------------------------------------------------------------ combiner ---

def keygen():
    """Returns (sk, pk); each is a (dh, hash) pair."""
    dh_sk, dh_pk = dh_keygen()
    h_sk, h_pk = hash_keygen()
    return (dh_sk, h_sk), (dh_pk, h_pk)


def encaps(pk):
    """Returns (ct, ss). ct = (dh_pk_eph, hash_r)."""
    dh_pk, h_pk = pk
    eph_sk, eph_pk = dh_keygen()
    ss_dh = dh_share(eph_sk, dh_pk)
    ct_hash, ss_hash = hash_encaps(h_pk)
    ct = (eph_pk, ct_hash)
    ss = _shake(b"hybrid-ss" + ss_dh + ss_hash + _i2b(eph_pk) + ct_hash)
    return ct, ss


def decaps(sk, ct):
    """Returns ss; equals encaps's ss for the matching key."""
    dh_sk, h_sk = sk
    eph_pk, ct_hash = ct
    ss_dh = dh_share(dh_sk, eph_pk)
    ss_hash = hash_decaps(h_sk, ct_hash)
    return _shake(b"hybrid-ss" + ss_dh + ss_hash + _i2b(eph_pk) + ct_hash)


def combine_partial(ss_dh=None, ss_hash=None, ct=None):
    """What an attacker who breaks only ONE component can compute:
    the combiner output with the other share missing. Exposed for the
    test-suite demonstration that one share alone is not enough."""
    eph_pk, ct_hash = ct
    return _shake(b"hybrid-ss" + (ss_dh or b"") + (ss_hash or b"")
                  + _i2b(eph_pk) + ct_hash)
