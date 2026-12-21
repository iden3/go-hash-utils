# go-hash-utils
Helpers for go-iden3-crypto and maybe other crypto libraries

## sponge

`sponge.Hash` and `sponge.HashBytes` accept `sponge.WithHasher(h)` to choose the
Poseidon instance, and so the field the sponge absorbs into:

- `sponge.PoseidonBN254` (default, unchanged behaviour)
- `sponge.PoseidonBLS12381`

Both use the same construction and the same 31-byte block size (a 248-bit block
is below both field moduli). Frame size is 2 to 16 for both. The BLS12-381
digests are produced by this repository's sponge; there is no external reference
for them.

Dependency note: `go-iden3-crypto/v2` is pinned to the head of the still-open
[iden3/go-iden3-crypto#83](https://github.com/iden3/go-iden3-crypto/pull/83),
which adds `bls12381`. Re-pin to a tagged release once that PR merges.
