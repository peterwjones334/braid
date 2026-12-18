# Braid

Educational demonstration of a Ko-Lee-style braid-group conjugacy key-exchange protocol and a simple messenger built on top of it.

**WARNING:** Braid-group cryptography based on the conjugacy search problem is widely considered insecure for practical parameters. Multiple published attacks break typical instances. This code is for teaching and experimentation only. Do not use for any real security purpose.

## Files

- `braid_crypto.py` — Original implementation (incomplete reduction, demo AEAD)
- `braid_crypto_improved.py` — Improved version with Dehornoy-style handle reduction, AES-256-GCM, and cleaner public-key API
- `braid_messenger.py` — Peering, authenticated send/receive, replay protection, and interactive CLI
- `braid_crypto_review.md` — Code review of the original implementation

## Quick start

```bash
pip install cryptography
python3 braid_crypto_improved.py   # run self-tests
python3 braid_messenger.py          # interactive messenger
```

## Protocol

Public parameters: braid index *n*, base braid *x*.

Left subgroup LB = <σ₁, …, σ_{m-1}>, right subgroup RB = <σ_{m+1}, …, σ_{n-1}> (gap ≥ 2 so they commute).

Each party holds one LB secret and one RB secret. The shared secret is the conjugate (a_LB · b_RB) · x · (a_LB · b_RB)⁻¹. Key material is derived from the reduced word and used with AES-256-GCM.

## Status

Educational demo only. See `braid_crypto_review.md` for a detailed analysis of the original code and known weaknesses of the platform.
