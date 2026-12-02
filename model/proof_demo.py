"""Toy models of the cryptographic cores used by the proof systems.

Everything here is REAL code run locally with the standard library
only — no network, no production prover:

1. SHA-256 Merkle tree: the commitment core shared by STARK, Ligero
   and Aurora (hash-based commitments + Merkle openings). Build,
   prove inclusion, verify; tamper tests flip a leaf byte and a proof
   sibling and must fail verification.
2. Polynomial commitment toy: commit to a polynomial by Merkle-tree
   over its evaluations, open at a Fiat-Shamir challenge point, verify
   the opening. A miniature of the FRI / KZG opening mechanics.
3. Toy elliptic curve over F_p (p = 2**31 - 1): point arithmetic and
   a brute-force discrete-log recovery. The curve is deliberately
   tiny so the discrete log IS computable in milliseconds — that is
   the point: the same mathematics, at production field sizes, is
   what Groth16 / PLONK / Bulletproofs rely on, and Shor's algorithm
   is what breaks it at any size.
4. Fiat-Shamir challenge derivation from a transcript hash.

All inputs are seeded/deterministic; the only non-determinism is
wall-clock timing, which run.py records separately in timings.json
and never in results.json.
"""

from __future__ import annotations

import hashlib
import random

# ---------------------------------------------------------------------------
# 1. Merkle tree (SHA-256)
# ---------------------------------------------------------------------------

def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def merkle_leaves(n: int) -> list[bytes]:
    """Deterministic leaves: SHA-256 of the leaf index."""
    return [_h(b"leaf:%d" % i) for i in range(n)]


def merkle_root(leaves: list[bytes]) -> bytes:
    level = list(leaves)
    if not level:
        return _h(b"")
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_h(left + right))
        level = nxt
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[bytes]:
    """Sibling hashes from leaf to root."""
    proof = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sib = level[idx + 1] if idx + 1 < len(level) else level[idx]
        else:
            sib = level[idx - 1]
        proof.append(sib)
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_h(left + right))
        level = nxt
        idx //= 2
    return proof


def merkle_verify(leaf: bytes, index: int, proof: list[bytes],
                  root: bytes) -> bool:
    cur = leaf
    idx = index
    for sib in proof:
        if idx % 2 == 0:
            cur = _h(cur + sib)
        else:
            cur = _h(sib + cur)
        idx //= 2
    return cur == root


def merkle_demo(n_leaves: int, index: int = 0) -> dict:
    leaves = merkle_leaves(n_leaves)
    root = merkle_root(leaves)
    proof = merkle_proof(leaves, index)
    ok = merkle_verify(leaves[index], index, proof, root)
    # Tamper 1: flip a byte in the leaf.
    bad_leaf = bytes([leaves[index][0] ^ 0x01]) + leaves[index][1:]
    tamper_leaf = merkle_verify(bad_leaf, index, proof, root)
    # Tamper 2: flip a byte in the first proof sibling.
    bad_proof = list(proof)
    bad_proof[0] = bytes([bad_proof[0][0] ^ 0x01]) + bad_proof[0][1:]
    tamper_proof = merkle_verify(leaves[index], index, bad_proof, root)
    # Tamper 3: wrong root.
    wrong_root = merkle_verify(leaves[index], index, proof,
                               _h(b"wrong root"))
    return {
        "n_leaves": n_leaves,
        "proof_len": len(proof),
        "proof_bytes": len(proof) * 32,
        "root_hex": root.hex(),
        "verify_ok": ok,
        "tamper_leaf_verifies": tamper_leaf,
        "tamper_proof_verifies": tamper_proof,
        "wrong_root_verifies": wrong_root,
    }


# ---------------------------------------------------------------------------
# 2. Polynomial commitment toy (Merkle over evaluations + Fiat-Shamir)
# ---------------------------------------------------------------------------

POLY_FIELD = 998244353  # NTT prime, convenient small field


def poly_eval(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % POLY_FIELD
    return acc


def fiat_shamir_challenge(transcript: bytes) -> int:
    """Deterministic challenge from a transcript hash."""
    return int.from_bytes(_h(transcript)[:8], "big")


def poly_commit_demo(n_evals: int = 1024, degree: int = 64) -> dict:
    rng = random.Random(42)
    coeffs = [rng.randrange(POLY_FIELD) for _ in range(degree + 1)]
    evals = [poly_eval(coeffs, x) for x in range(n_evals)]
    leaves = [_h(v.to_bytes(8, "big")) for v in evals]
    root = merkle_root(leaves)
    challenge = fiat_shamir_challenge(root + b"|open") % n_evals
    proof = merkle_proof(leaves, challenge)
    claimed = evals[challenge]
    leaf_ok = merkle_verify(leaves[challenge], challenge, proof, root)
    # The verifier recomputes the polynomial value at the challenge
    # point from the committed coefficients in this toy (a real
    # system checks the evaluation against the constraint system
    # instead); the opening mechanics — commitment, challenge,
    # Merkle path — are the part under test.
    eval_ok = poly_eval(coeffs, challenge) == claimed
    bad_claimed = (claimed + 1) % POLY_FIELD
    bad_leaf = _h(bad_claimed.to_bytes(8, "big"))
    tamper_eval = merkle_verify(bad_leaf, challenge, proof, root)
    return {
        "n_evals": n_evals,
        "degree": degree,
        "challenge_point": challenge,
        "commitment_root_hex": root.hex(),
        "opening_verifies": bool(leaf_ok and eval_ok),
        "tampered_evaluation_verifies": tamper_eval,
    }


# ---------------------------------------------------------------------------
# 3. Toy elliptic curve + brute-force discrete log
# ---------------------------------------------------------------------------
# Curve: y^2 = x^3 + a*x + b over F_p, p = 2**31 - 1 (p = 3 mod 4, so
# square roots are a^((p+1)/4)). Generator: first valid point found
# scanning x from 0. Deliberately small: the discrete log is
# brute-forceable, which is exactly the assumption demonstration.

def _mod_sqrt(a: int, p: int) -> int | None:
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    return pow(a, (p + 1) // 4, p)


class ToyCurve:
    def __init__(self, p: int, a: int, b: int):
        self.p, self.a, self.b = p, a, b

    def on_curve(self, pt) -> bool:
        if pt is None:
            return True
        x, y = pt
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        p = self.p
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if p1 == p2:
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, p) % p
        else:
            lam = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def mul(self, k: int, pt):
        result = None
        addend = pt
        while k:
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return result

    def generator(self):
        for x in range(self.p):
            rhs = (x * x * x + self.a * x + self.b) % self.p
            y = _mod_sqrt(rhs, self.p)
            if y is not None:
                return (x, y)
        raise ValueError("no point found")


def dlp_bruteforce(curve: ToyCurve, gen, target, bound: int) -> int | None:
    """Recover k with k*gen == target by repeated addition.

    Returns the discrete log, or None if it exceeds the bound.
    """
    cur = None
    for k in range(1, bound + 1):
        cur = curve.add(cur, gen)
        if cur == target:
            return k
    return None


def dlp_demo(p: int, a: int, b: int, secret: int, bound: int) -> dict:
    curve = ToyCurve(p, a, b)
    gen = curve.generator()
    assert curve.on_curve(gen)
    target = curve.mul(secret, gen)
    # Commutativity / consistency checks (group law sanity).
    comm = curve.add(curve.mul(3, gen), curve.mul(5, gen)) == curve.mul(8, gen)
    found = dlp_bruteforce(curve, gen, target, bound)
    beyond = dlp_bruteforce(curve, gen, curve.mul(bound + 5000, gen), bound)
    return {
        "field_prime": p,
        "generator": list(gen),
        "secret": secret,
        "target": list(target),
        "group_law_commutativity_ok": comm,
        "dlp_recovered": found,
        "dlp_recovered_equals_secret": found == secret,
        "dlp_beyond_bound_found": beyond,
    }
