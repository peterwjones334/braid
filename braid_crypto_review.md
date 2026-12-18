# Code Review: Private Message Exchange via Braid-Group Conjugacy

**File reviewed:** Pasted Python implementation of a Ko-Lee-style braid group key-exchange protocol for bidirectional private messaging.  
**Date:** 2025-12-18  
**Status:** Demo / educational only. **Not suitable for production use.**

## Executive Summary

The code correctly implements a bidirectional adaptation of the classic Ko-Lee conjugacy-based key exchange over the braid group \(B_n\). The protocol math is sound given the commuting left/right subgroups, the demo assertions pass for the chosen parameters, and the structure is clean and readable.

However:

- The braid-word reduction is incomplete and not a normal form. It is a heuristic “canonical-ish” rewrite that can fail to fully reduce even the identity for longer words.
- Key derivation depends on the exact reduced word representation. While the protocol happened to produce matching keys in testing, this is fragile.
- Braid-group cryptography based on the conjugacy search problem (CSP) / Ko-Lee problem is widely considered insecure for practical parameters. Multiple published attacks (length-based, summit-set, representation-theoretic, decomposition attacks) break typical instances efficiently.
- The symmetric layer is a simple encrypt-then-MAC demo, not a real AEAD construction.
- No authentication of public keys (MITM possible), short random words, fixed small \(n=12\).

**Recommendation:** Useful as a teaching illustration of non-abelian group key exchange. Do not use for any real security purpose. Prefer well-studied post-quantum schemes (ML-KEM, etc.) or established classical cryptography.

## Protocol Overview

Public parameters:
- Braid index \(n\)
- Public base braid \(x \in B_n\)

Subgroups (with gap \(\ge 2\) so they commute elementwise):
- Left subgroup \(LB = \langle \sigma_1, \dots, \sigma_{m-1} \rangle\)
- Right subgroup \(RB = \langle \sigma_{m+1}, \dots, \sigma_{n-1} \rangle\) where \(m = n//2\)

Each party holds one secret in \(LB\) and one in \(RB\).

For a message from sender \(A\) to recipient \(B\):
- Sender uses their \(LB\) secret \(a\)
- Recipient uses their \(RB\) secret \(b\)
- Shared braid = \((a \cdot b) \cdot x \cdot (a \cdot b)^{-1}\)

Because \(a\) and \(b\) commute, both parties can compute the same conjugate:
- Sender: \(a \cdot (b x b^{-1}) \cdot a^{-1}\)
- Recipient: \(b \cdot (a x a^{-1}) \cdot b^{-1}\)

Key material is derived from the reduced word of the shared braid via SHA-256. A demo AEAD layer then encrypts the message.

The design supports bidirectional messaging (either party can be sender) and unicast fan-out (one sender → many recipients, each with their own ciphertext).

## Code Structure & Quality

### Strengths
- Clear separation of braid algebra, Party abstraction, protocol steps, and symmetric layer.
- Use of frozen dataclasses, type hints, and `secrets.SystemRandom`.
- Explicit comments on the commuting property and the production note about normal forms.
- Demo covers the interesting cases: A→B, B→A, A→{B,C}, and cross-recipient isolation.
- The AEAD layer correctly uses encrypt-then-MAC with constant-time comparison.

### Weaknesses / Bugs

1. **Incomplete braid reduction (critical for correctness)**  
   `reduce_word` applies free cancellation, a bubble-sort of commuting generators, and a one-directional braid relation rewrite. It is not confluent and does not implement Garside normal form, Dehornoy handle reduction, or even a complete set of relations.  
   Empirical observation: for random words of length 20–40, \(a \cdot a^{-1}\) fails to reduce to the empty word in a non-negligible fraction of trials.  
   Because `kdf_bytes` hashes `repr(self.word)`, any divergence in reduction produces different keys. The protocol works in the tested cases mainly because both parties perform the same sequence of operations on commuting elements, but this is not guaranteed in general.

2. **Key derivation from word representation**  
   Even if a better normal form were used, hashing the word is acceptable only if the normal form is unique. The current approach is sensitive to the quality of reduction.

3. **Symmetric layer is demo-only**  
   - Same key used for keystream generation and MAC.  
   - Custom HMAC-based stream cipher instead of a standard AEAD (AES-GCM, ChaCha20-Poly1305).  
   - No key separation, no proper nonce handling guarantees beyond randomness, no associated-data binding beyond the simple concatenation.  
   Acceptable for illustration; unacceptable for real use.

4. **Key generation**  
   Secrets are short random words in the subgroup generators. This distribution is known to be weak against length-based attacks. Real proposals historically required much longer, carefully distributed elements (and still often fell to attacks).

5. **No public-key authentication**  
   The protocol assumes an authenticated directory of public keys. Without it, an active attacker can perform a man-in-the-middle attack by substituting conjugates.

6. **Parameter choice**  
   Default \(n=12\), secret length 12. These are far too small. Historical proposals used larger \(n\) (often 80–100+) and still did not achieve convincing security against known attacks.

## Security Analysis

Security is claimed to rest on the Conjugacy Search Problem in \(B_n\) (more precisely, on the Ko-Lee / Diffie-Hellman-like conjugacy problem for commuting subgroups).

**Known results:**
- Practical heuristic attacks on the original Ko-Lee protocol achieve high success rates (e.g., >95% in ~150 minutes on modest hardware for typical parameters) via decomposition + handle reduction (Shpilrain & Ushakov and follow-ups).
- Length-based attacks, ultra-summit-set methods, and linear-algebraic attacks via representations (Burau, Lawrence-Krammer) have broken or severely weakened most braid-based proposals.
- The conjugacy search problem itself is solvable for many classes of braids in polynomial time or with efficient heuristics; generic hardness is not established at cryptographic sizes.
- Contemporary consensus in the cryptographic community is that braid groups are a poor platform for public-key cryptography based on conjugacy.

The implementation does not mitigate any of these attacks. It is educational only.

## Recommendations

### For correctness
- Replace `reduce_word` with a proper normal form (Garside left/right normal form, or a well-tested Dehornoy reduction). Libraries such as SageMath or specialized braid packages can be used for verification.
- Add unit tests that check \(a \cdot a^{-1} = e\) and that both parties always derive identical key bytes across many random trials and lengths.
- Consider deriving the key from a canonical invariant (e.g., a hash of the Garside form or of a matrix representation) rather than the raw word.

### For security (if exploring further)
- This platform is not recommended. If the goal is post-quantum non-abelian crypto, look at more recent proposals with better cryptanalysis records (or simply use standardized lattice-based KEMs).
- If kept as a demo, clearly label it as insecure and add comments pointing to the literature (Ko-Lee 2000, length-based attacks, Shpilrain-Ushakov attack, etc.).
- Increase \(n\) and secret length dramatically only for illustration; it will not make the scheme secure against known attacks.

### Code hygiene
- The AEAD functions should be replaced by a call to a standard library (`cryptography` package or `cryptography.hazmat`) if the demo is ever extended.
- Consider making the reduction strategy configurable so the effect of incomplete reduction can be measured.
- Add docstrings to the public protocol functions explaining the exact security assumptions and their status.

## Test Results

- Original demo assertions: **pass**.
- Commutativity of random LB/RB elements: **holds** (as expected from the generator gap).
- Identity reduction \(a \cdot a^{-1}\): fails for a non-trivial fraction of longer words.
- Protocol stress test (secret length 30, 20 trials): **0 failures** in the limited sample. Matching occurs because of the commuting structure, not because the reduction is complete.

## Conclusion

The code is a clean, working illustration of a classic non-commutative key-exchange idea. The protocol logic is correct, the demo is convincing, and the comments are honest about the reduction limitations.  

It should be treated strictly as educational material. The combination of an incomplete normal form and a cryptographically broken platform makes it unsuitable for any real deployment.

---

*Review generated from static analysis, dynamic testing of the provided implementation, and reference to the published cryptanalytic literature on braid-group cryptography.*
