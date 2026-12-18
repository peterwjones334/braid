"""
Private message exchange via braid-group conjugacy.

Protocol (Ko-Lee style, adapted for bidirectional messaging):
  - Public: braid index n, public base braid x ∈ B_n
  - Left subgroup  LB = <σ_1, ..., σ_{m-1}>
  - Right subgroup RB = <σ_{m+1}, ..., σ_{n-1}>   (m = n//2)
  - Every element of LB commutes with every element of RB (gap ≥ 2)

Each party holds one LB secret and one RB secret:
  - Sender   uses their LB secret
  - Recipient uses their RB secret
  Shared braid = (a_LB · b_RB) · x · (a_LB · b_RB)⁻¹

Security rests on the Conjugacy Search Problem (CSP) in B_n.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field
from typing import Iterable, Sequence

# ------------------------------------------------------------------
# Braid group algebra
# ------------------------------------------------------------------

def _cancel(word: list[int]) -> list[int]:
    """Free-reduce adjacent inverse pairs: σ_i σ_i⁻¹ → ε."""
    stack: list[int] = []
    for g in word:
        if stack and stack[-1] == -g:
            stack.pop()
        else:
            stack.append(g)
    return stack


def _commute_sort(word: list[int]) -> list[int]:
    """Sort adjacent commuting generators (|i − j| ≥ 2) by |index|."""
    w = word[:]
    changed = True
    while changed:
        changed = False
        for i in range(len(w) - 1):
            a, b = w[i], w[i + 1]
            # σ_i commutes with σ_j^±1 iff |i − j| ≥ 2
            if abs(a) != abs(b) and abs(abs(a) - abs(b)) >= 2:
                if abs(a) > abs(b):
                    w[i], w[i + 1] = b, a
                    changed = True
    return w


def _braid_relation(word: list[int]) -> list[int]:
    """One-directional braid rewrite:
         σ_i σ_{i+1} σ_i  →  σ_{i+1} σ_i σ_{i+1}
       and the all-inverse version.
    """
    w = word[:]
    changed = True
    while changed:
        changed = False
        for i in range(len(w) - 2):
            a, b, c = w[i], w[i + 1], w[i + 2]
            if a > 0 and a == c and b == a + 1:
                w[i:i + 3] = [a + 1, a, a + 1]
                changed = True
                break
            if a < 0 and a == c and b == a - 1:
                w[i:i + 3] = [a - 1, a, a - 1]
                changed = True
                break
    return w


def reduce_word(word: Sequence[int], max_iters: int = 500) -> tuple[int, ...]:
    """Deterministic reduction to a canonical-ish form.

    Production note: use Garside normal form (or Dehornoy handle
    reduction) for a provably confluent canonical form.
    """
    w = list(word)
    for _ in range(max_iters):
        before = tuple(w)
        w = _cancel(w)
        w = _commute_sort(w)
        w = _braid_relation(w)
        w = _cancel(w)
        if tuple(w) == before:
            break
    return tuple(w)


@dataclass(frozen=True)
class Braid:
    n: int
    word: tuple[int, ...]

    def __mul__(self, other: "Braid") -> "Braid":
        if self.n != other.n:
            raise ValueError("braid index mismatch")
        return Braid(self.n, reduce_word(self.word + other.word))

    def inverse(self) -> "Braid":
        return Braid(self.n, reduce_word(tuple(-g for g in reversed(self.word))))

    def __pow__(self, k: int) -> "Braid":
        if k < 0:
            return self.inverse() ** (-k)
        acc, base = Braid(self.n, ()), self
        while k:
            if k & 1:
                acc = acc * base
            base = base * base
            k >>= 1
        return acc

    def conjugate(self, by: "Braid") -> "Braid":
        return by * self * by.inverse()

    def kdf_bytes(self, length: int = 32) -> bytes:
        """Derive key material from the *secret* braid word."""
        h = hashlib.sha256(repr(self.word).encode()).digest()
        out = h
        while len(out) < length:
            out += hashlib.sha256(out).digest()
        return out[:length]


# ------------------------------------------------------------------
# Authenticated symmetric layer (demo only; use AEAD in production)
# ------------------------------------------------------------------

def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out, ctr = b"", 0
    while len(out) < length:
        out += hmac.new(key, nonce + ctr.to_bytes(8, "big"),
                        hashlib.sha256).digest()
        ctr += 1
    return out[:length]


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt-then-MAC with HMAC-SHA256. Demo only."""
    nonce = os.urandom(16)
    ks = _keystream(key, nonce, len(plaintext))
    ct = bytes(p ^ k for p, k in zip(plaintext, ks))
    tag = hmac.new(key, nonce + aad + ct, hashlib.sha256).digest()
    return nonce + ct + tag


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    expected = hmac.new(key, nonce + aad + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed")
    ks = _keystream(key, nonce, len(ct))
    return bytes(c ^ k for c, k in zip(ct, ks))


# ------------------------------------------------------------------
# Party and protocol
# ------------------------------------------------------------------

@dataclass
class Party:
    name: str
    n: int
    lb_word: tuple[int, ...]   # secret Left  subgroup element
    rb_word: tuple[int, ...]   # secret Right subgroup element
    lb: Braid = field(init=False)
    rb: Braid = field(init=False)

    def __post_init__(self):
        self.lb = Braid(self.n, reduce_word(self.lb_word))
        self.rb = Braid(self.n, reduce_word(self.rb_word))

    # Public keys — both are the same fixed x, conjugated by the
    # corresponding secret. These are what a directory would publish.
    def lb_public(self, x: Braid) -> Braid:
        return self.lb * x * self.lb.inverse()

    def rb_public(self, x: Braid) -> Braid:
        return self.rb * x * self.rb.inverse()


def random_element(indices: Iterable[int], length: int,
                   rng: secrets.SystemRandom) -> tuple[int, ...]:
    indices = list(indices)
    return tuple(rng.choice(indices) * rng.choice((1, -1))
                 for _ in range(length))


def setup(n: int = 12, x_length: int = 16) -> tuple[Braid, range, range]:
    """Public protocol parameters."""
    rng = secrets.SystemRandom()
    m = n // 2
    lb_idx = range(1, m)            # generators 1 .. m−1
    rb_idx = range(m + 1, n)        # generators m+1 .. n−1   (gap ≥ 2)
    x_word = random_element(range(1, n), x_length, rng)
    x = Braid(n, reduce_word(x_word))
    return x, lb_idx, rb_idx


# --- Core protocol steps -----------------------------------------

def _shared_sender(sender: Party, recipient_rb_pub: Braid) -> bytes:
    shared = sender.lb * recipient_rb_pub * sender.lb.inverse()
    return shared.kdf_bytes()


def _shared_receiver(recipient: Party, sender_lb_pub: Braid) -> bytes:
    shared = recipient.rb * sender_lb_pub * recipient.rb.inverse()
    return shared.kdf_bytes()


def encrypt_message(sender: Party, recipient: Party,
                    x: Braid, message: bytes) -> bytes:
    recipient_rb_pub = recipient.rb_public(x)
    key = _shared_sender(sender, recipient_rb_pub)
    return aead_encrypt(key, message)


def decrypt_message(recipient: Party, sender: Party,
                    x: Braid, blob: bytes) -> bytes:
    sender_lb_pub = sender.lb_public(x)
    key = _shared_receiver(recipient, sender_lb_pub)
    return aead_decrypt(key, blob)


# --- Convenience for "two recipients" (unicast fan-out) ----------

def encrypt_to_many(sender: Party, recipients: Sequence[Party],
                    x: Braid, message: bytes) -> list[bytes]:
    """One sender → many recipients; each gets its own ciphertext,
    derived from its own RB secret. Recipients cannot read each
    other's ciphertext."""
    return [encrypt_message(sender, r, x, message) for r in recipients]


# ------------------------------------------------------------------
# Demo
# ------------------------------------------------------------------

if __name__ == "__main__":
    rng = secrets.SystemRandom()
    n = 12
    x, lb_idx, rb_idx = setup(n)

    alice = Party("alice", n,
                  random_element(lb_idx, 12, rng),
                  random_element(rb_idx, 12, rng))
    bob = Party("bob", n,
                random_element(lb_idx, 12, rng),
                random_element(rb_idx, 12, rng))
    carol = Party("carol", n,
                  random_element(lb_idx, 12, rng),
                  random_element(rb_idx, 12, rng))

    # 1. Alice → Bob
    m1 = b"hello bob, this is alice"
    c1 = encrypt_message(alice, bob, x, m1)
    assert decrypt_message(bob, alice, x, c1) == m1

    # 2. Bob → Alice (reverse direction)
    m2 = b"hi alice, bob here"
    c2 = encrypt_message(bob, alice, x, m2)
    assert decrypt_message(alice, bob, x, c2) == m2

    # 3. Alice → {Bob, Carol} (one sender, two recipients)
    m3 = b"group note from alice"
    cts = encrypt_to_many(alice, [bob, carol], x, m3)
    assert decrypt_message(bob, alice, x, cts[0]) == m3
    assert decrypt_message(carol, alice, x, cts[1]) == m3

    # 4. Bob cannot read Carol's ciphertext
    try:
        decrypt_message(bob, alice, x, cts[1])
        raise AssertionError("cross-recipient read should fail")
    except ValueError:
        pass

    print("All protocol assertions passed.")
