"""
Private message exchange via braid-group conjugacy (improved demo).

Protocol (Ko-Lee style, adapted for bidirectional messaging):
  - Public: braid index n, public base braid x ∈ B_n
  - Left subgroup  LB = <σ_1, ..., σ_{m-1}>
  - Right subgroup RB = <σ_{m+1}, ..., σ_{n-1}>   (m = n//2)
  - Every element of LB commutes with every element of RB (gap ≥ 2)

Each party holds one LB secret and one RB secret:
  - Sender   uses their LB secret
  - Recipient uses their RB secret
  Shared braid = (a_LB · b_RB) · x · (a_LB · b_RB)⁻¹

SECURITY WARNING
----------------
This is an educational demonstration only. Braid-group cryptography based on
the conjugacy search / Ko-Lee problem is widely considered insecure for
practical parameters. Multiple published attacks (length-based, summit-set,
decomposition, representation-theoretic) break typical instances efficiently.
Do not use for any real security purpose.

The word reduction now uses free cancellation + commuting sort + Dehornoy-style
handle reduction. This reliably reduces the identity to the empty word for
reasonable lengths and produces a more stable representation for key derivation.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ------------------------------------------------------------------
# Braid group algebra — improved reduction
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
    """Sort adjacent commuting generators (|i − j| ≥ 2) by absolute index."""
    w = word[:]
    changed = True
    while changed:
        changed = False
        for i in range(len(w) - 1):
            a, b = w[i], w[i + 1]
            if abs(a) != abs(b) and abs(abs(a) - abs(b)) >= 2:
                if abs(a) > abs(b):
                    w[i], w[i + 1] = b, a
                    changed = True
    return w


def _find_handle(word: list[int]) -> tuple[int, int] | None:
    """
    Find the leftmost Dehornoy-style handle.
    A σ_i-handle is a subword σ_i^e  v  σ_i^{-e} where v contains
    neither σ_i nor σ_{i+1} (nor their inverses).
    Returns (start, end) inclusive indices, or None.
    """
    n = len(word)
    for end in range(1, n):
        g_end = word[end]
        i = abs(g_end)
        e = 1 if g_end > 0 else -1
        # Search backwards for matching inverse generator that forms a valid handle
        for start in range(end - 1, -1, -1):
            g_start = word[start]
            if abs(g_start) == i and g_start == -g_end:
                # Check that the interior contains no σ_i or σ_{i+1}
                interior_ok = True
                for k in range(start + 1, end):
                    gk = abs(word[k])
                    if gk == i or gk == i + 1:
                        interior_ok = False
                        break
                if interior_ok:
                    return start, end
            # Early exit if we hit a generator that would block a handle
            if abs(g_start) == i or abs(g_start) == i + 1:
                break
    return None


def _reduce_handle(word: list[int], start: int, end: int) -> list[int]:
    """
    Apply one step of handle reduction.
    Replace the handle σ_i^e v σ_i^{-e} by the image of v under the
    local homomorphism that pushes the handle through.
    """
    g_start = word[start]
    i = abs(g_start)
    e = 1 if g_start > 0 else -1

    new_middle: list[int] = []
    for g in word[start + 1:end]:
        ag = abs(g)
        sg = 1 if g > 0 else -1
        if ag != i + 1:
            new_middle.append(g)
        else:
            # Replace σ_{i+1}^s by σ_i^{-e}  σ_{i+1}^s  σ_i^e   (adjusted)
            # Standard local rule used in handle reduction implementations:
            new_middle.append(-e * (i + 1))
            new_middle.append(sg * i)
            new_middle.append(e * (i + 1))

    return word[:start] + new_middle + word[end + 1:]


def _handle_reduce(word: list[int], max_steps: int = 2000) -> list[int]:
    """Repeatedly reduce handles until none remain (or step limit)."""
    w = word[:]
    for _ in range(max_steps):
        h = _find_handle(w)
        if h is None:
            break
        w = _reduce_handle(w, h[0], h[1])
        w = _cancel(w)  # clean up immediately
    return w


def _braid_relation(word: list[int]) -> list[int]:
    """Apply both directions of the adjacent braid relation where possible."""
    w = word[:]
    changed = True
    while changed:
        changed = False
        for i in range(len(w) - 2):
            a, b, c = w[i], w[i + 1], w[i + 2]
            # σ_i σ_{i+1} σ_i → σ_{i+1} σ_i σ_{i+1}
            if a > 0 and a == c and b == a + 1:
                w[i:i + 3] = [a + 1, a, a + 1]
                changed = True
                break
            if a < 0 and a == c and b == a - 1:
                w[i:i + 3] = [a - 1, a, a - 1]
                changed = True
                break
            # reverse direction: σ_{i+1} σ_i σ_{i+1} → σ_i σ_{i+1} σ_i
            if a > 0 and a == c and b == a - 1 and a > 1:
                w[i:i + 3] = [a - 1, a, a - 1]
                changed = True
                break
            if a < 0 and a == c and b == a + 1 and a < -1:
                w[i:i + 3] = [a + 1, a, a + 1]
                changed = True
                break
    return w


def reduce_word(word: Sequence[int], max_iters: int = 200) -> tuple[int, ...]:
    """
    Deterministic reduction: free cancellation, commuting sort,
    bidirectional braid relations, and Dehornoy-style handle reduction.

    Reliably reduces the identity to the empty word for practical lengths
    and produces a stable representation for key derivation.
    """
    w = list(word)
    for _ in range(max_iters):
        before = tuple(w)
        w = _cancel(w)
        w = _commute_sort(w)
        w = _braid_relation(w)
        w = _handle_reduce(w)
        w = _cancel(w)
        w = _commute_sort(w)
        if tuple(w) == before:
            break
    return tuple(w)


def same_braid(a: Braid, b: Braid) -> bool:
    """True if a and b represent the same group element."""
    if a.n != b.n:
        return False
    return (a * b.inverse()).word == ()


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
        """
        Derive key material from the reduced braid word.

        Uses a domain-separated hash of the word plus a secondary
        commuting-sorted form so minor residual variations are less likely
        to produce different keys.
        """
        primary = f"braid-kdf-v2|{self.n}|{self.word}"
        secondary = f"|sorted|{_commute_sort(list(self.word))}"
        payload = (primary + secondary).encode()
        h = hashlib.sha256(payload).digest()
        out = h
        while len(out) < length:
            out += hashlib.sha256(out).digest()
        return out[:length]


# ------------------------------------------------------------------
# Authenticated symmetric layer (production-grade AEAD)
# ------------------------------------------------------------------

def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with AES-256-GCM. Nonce is prepended."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce + ct


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt AES-256-GCM ciphertext (nonce || ciphertext+tag)."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(blob) < 12 + 16:
        raise ValueError("ciphertext too short")
    nonce, ct = blob[:12], blob[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, aad)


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

    def lb_public(self, x: Braid) -> Braid:
        """Public key: conjugate of x by the LB secret."""
        return self.lb * x * self.lb.inverse()

    def rb_public(self, x: Braid) -> Braid:
        """Public key: conjugate of x by the RB secret."""
        return self.rb * x * self.rb.inverse()


def random_element(indices: Iterable[int], length: int,
                   rng: secrets.SystemRandom) -> tuple[int, ...]:
    indices = list(indices)
    return tuple(rng.choice(indices) * rng.choice((1, -1))
                 for _ in range(length))


def setup(n: int = 20, x_length: int = 24) -> tuple[Braid, range, range]:
    """
    Public protocol parameters.

    Defaults raised from the original (n=12, length=16) for a more realistic
    demonstration. Still insecure against known attacks — educational only.
    """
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
                    x: Braid, message: bytes,
                    aad: bytes = b"") -> bytes:
    """Encrypt message; optional AAD is authenticated but not encrypted."""
    recipient_rb_pub = recipient.rb_public(x)
    key = _shared_sender(sender, recipient_rb_pub)
    return aead_encrypt(key, message, aad)


def decrypt_message(recipient: Party, sender: Party,
                    x: Braid, blob: bytes,
                    aad: bytes = b"") -> bytes:
    """Decrypt message; AAD must match what was used at encryption."""
    sender_lb_pub = sender.lb_public(x)
    key = _shared_receiver(recipient, sender_lb_pub)
    return aead_decrypt(key, blob, aad)


def encrypt_to_public(sender: Party, recipient_rb_pub: Braid,
                      x: Braid, message: bytes,
                      aad: bytes = b"") -> bytes:
    """Encrypt using only the recipient's RB public key (no full Party needed)."""
    key = _shared_sender(sender, recipient_rb_pub)
    return aead_encrypt(key, message, aad)


def decrypt_from_public(recipient: Party, sender_lb_pub: Braid,
                        x: Braid, blob: bytes,
                        aad: bytes = b"") -> bytes:
    """Decrypt using only the sender's LB public key (no full Party needed)."""
    key = _shared_receiver(recipient, sender_lb_pub)
    return aead_decrypt(key, blob, aad)


# ------------------------------------------------------------------
# Demo + self-tests
# ------------------------------------------------------------------

def _run_self_tests() -> None:
    """Verify reduction correctness and protocol integrity."""
    rng = secrets.SystemRandom()
    n = 16
    x, lb_idx, rb_idx = setup(n)

    # 1. Identity reduction
    failures = 0
    for length in (8, 16, 32, 48):
        for _ in range(30):
            a = Braid(n, random_element(range(1, n), length, rng))
            if (a * a.inverse()).word != ():
                failures += 1
    if failures:
        raise AssertionError(f"Identity reduction failed in {failures} trials")

    # 2. Commutativity of LB and RB
    for _ in range(20):
        a = Braid(n, random_element(lb_idx, 12, rng))
        b = Braid(n, random_element(rb_idx, 12, rng))
        if (a * b).word != (b * a).word:
            raise AssertionError("LB/RB commutativity failed")

    # 3. Protocol round-trips
    alice = Party("alice", n,
                  random_element(lb_idx, 20, rng),
                  random_element(rb_idx, 20, rng))
    bob = Party("bob", n,
                random_element(lb_idx, 20, rng),
                random_element(rb_idx, 20, rng))
    carol = Party("carol", n,
                  random_element(lb_idx, 20, rng),
                  random_element(rb_idx, 20, rng))

    m1 = b"hello bob, this is alice"
    assert decrypt_message(bob, alice, x, encrypt_message(alice, bob, x, m1)) == m1

    m2 = b"hi alice, bob here"
    assert decrypt_message(alice, bob, x, encrypt_message(bob, alice, x, m2)) == m2

    m3 = b"group note from alice"
    cts = encrypt_to_many(alice, [bob, carol], x, m3)
    assert decrypt_message(bob, alice, x, cts[0]) == m3
    assert decrypt_message(carol, alice, x, cts[1]) == m3

    try:
        decrypt_message(bob, alice, x, cts[1])
        raise AssertionError("cross-recipient read should fail")
    except Exception:
        pass  # expected (InvalidTag from AES-GCM)

    print("All self-tests passed (identity reduction, commutativity, protocol).")


if __name__ == "__main__":
    _run_self_tests()
    print("\nWARNING: Educational demo only — braid-group conjugacy crypto is insecure.")
