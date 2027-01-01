# sml-random

[![CI](https://github.com/sjqtentacles/sml-random/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-random/actions/workflows/ci.yml)

A small, deterministic, splittable pseudo-random generator for Standard ML,
based on [SplitMix64](https://dl.acm.org/doi/10.1145/2714064.2660195).

`sml-random` gives reproducible randomness for test fixtures, simulation,
jitter, and sampling -- seeded, immutable, and identical across runs and
compilers. The state is a value (no mutation), so generators can be
copied, replayed, and `split` into independent streams.

> **Not cryptographically secure, however it is seeded.** The state is one
> 64-bit word and the output function is invertible, so a single `nextWord`
> output reveals every earlier and later value. Do not use it for session IDs,
> CSRF nonces, OAuth verifiers, keys, or any other secret: take those bytes
> directly from the operating system's entropy source, or use `SecureRandom`
> below.

For secrets the library also carries `HmacDrbg`, the HMAC_DRBG of NIST
SP 800-90A (SHA-256), and `SecureRandom`, which offers the same token and draw
functions over it. It stays pure: the caller reads 32 or more bytes of entropy
from the operating system and passes them in.

Pure Standard ML over the Basis library -- no dependencies. Verified on
**MLton** and **Poly/ML** against the SplitMix64 reference vectors, the
FIPS 180-4 and RFC 4231 examples, and a NIST CAVP HMAC_DRBG vector.

How this sits beside [sml-prng](https://github.com/sjqtentacles/sml-prng):
sml-prng owns generator families (xoshiro, PCG, ...) and distributions; this
library owns `split`, the byte and token layer, and the secure generator. Any
generator with a `nextWord : t -> Word64.word * t` gets the whole layer from
`functor RandomFn`.

## API

```sml
structure Random : sig
  type t
  val fromSeed : Word64.word -> t
  val fromInt  : int -> t
  val nextWord : t -> Word64.word * t
  val nextInt  : t -> int -> int * t      (* [0, bound), unbiased *)
  val nextReal : t -> real * t            (* [0.0, 1.0) *)
  val nextByte : t -> char * t
  val bytes    : t -> int -> string * t
  val token    : t -> string -> int -> string * t   (* from an alphabet *)
  val hexToken : t -> int -> string * t
  val split    : t -> t * t
end
```

Every operation returns the produced value *and* the advanced generator, so
threading state is explicit and replay is trivial.

`nextInt` raises `Domain` unless the bound is positive; `bytes` and `token`
raise `Domain` on a negative length, and `token` on an empty alphabet.
`nextInt` rejects exactly the top `2^64 mod bound` words, so every value is
equally likely. The number of words each operation consumes is part of the
contract and is listed in [`random.sig`](lib/github.com/sjqtentacles/sml-random/random.sig).

The functions above are unchanged from the first release, outputs included.
`Random` now also has the following (signature `RANDOM_PLUS`, a superset of
`RANDOM`):

```sml
  (* draws *)
  val nextBool     : t -> bool * t
  val nextWord32   : t -> Word32.word * t
  val nextLargeInt : t -> LargeInt.int -> LargeInt.int * t  (* [0, bound), any size *)
  val nextIntRange : t -> int * int -> int * t              (* [lo, hi) *)
  val choose       : t -> 'a vector -> 'a * t
  val shuffle      : t -> 'a list -> 'a list * t            (* Fisher-Yates *)
  val sample       : t -> int -> 'a list -> 'a list * t     (* k without replacement *)

  (* tokens *)
  val hexLower : string      val digits      : string
  val base62   : string      val base64url   : string
  val crockford32 : string
  val tokenLength : string -> int -> int              (* shortest length for n bits *)
  val tokenBits   : t -> string -> int -> string * t  (* token of at least n bits *)
  val numericCode : t -> int -> string * t            (* n decimal digits *)
  val packedBytes    : t -> int -> string * t         (* 8 bytes per word *)
  val packedHexToken : t -> int -> string * t         (* 16 digits per word *)

  (* state *)
  val toSeed     : t -> Word64.word      (* fromSeed (toSeed g) resumes g *)
  val eq         : t * t -> bool
  val fromString : string -> t           (* named streams *)
  val advance    : t -> LargeInt.int -> t  (* n steps in O(1); n may be negative *)
```

`bytes` and `hexToken` spend one 64-bit word per byte or digit and keep doing
so, because their output is pinned; `packedBytes` and `packedHexToken` use
every bit and give different output. `tokenLength` counts entropy assuming the
alphabet has no repeated characters, and no token from `Random` is harder to
guess than its 64-bit seed, whatever its length.

### Other generators

```sml
functor RandomFn (G : sig type t val nextWord : t -> Word64.word * t end)
  : RANDOM_DRAWS where type t = G.t
```

gives every function above except `fromSeed`, `fromInt`, `split` and the state
group, for any source of 64-bit words. Over `Random` it reproduces `Random`'s
own output exactly.

```sml
structure SplittableRandom : sig     (* SPLITTABLE_RANDOM *)
  include RANDOM_DRAWS
  val fromSeed   : Word64.word -> t
  val fromInt    : int -> t
  val fromString : string -> t
  val toWords    : t -> Word64.word * Word64.word   (* seed, gamma *)
  val fromWords  : Word64.word * Word64.word -> t
  val eq         : t * t -> bool
  val advance    : t -> LargeInt.int -> t
  val split      : t -> t * t             (* parent's continuation, child *)
  val splits     : t -> int -> t list * t
end
```

`Random.split` hands both children the one fixed increment, so every
`Random.t` walks the same cycle from a different offset. `SplittableRandom`
is SplitMix in the form of `java.util.SplittableRandom`, the JDK's version of
the paper's generator (the code follows the JDK's choice of mixers, and was
not checked against the paper's own listing): the state is a seed and an odd
increment, and `split` derives a fresh increment for the child with the JDK's
`mixGamma`. An unsplit
`SplittableRandom.fromSeed s` produces the same words as `Random.fromSeed s`.
`Random.split` itself is left as it was so that existing streams do not change.

### Secure tokens

```sml
structure HmacDrbg : sig             (* HMAC_DRBG *)
  type t
  exception ReseedRequired
  val instantiate : {entropy : string, nonce : string, personalization : string} -> t
  val reseed      : t -> {entropy : string, additional : string} -> t
  val generate    : t -> int -> string * t
  val generateWith : t -> {additional : string} -> int -> string * t
  val nextWord    : t -> Word64.word * t
  val reseedCounter  : t -> LargeInt.int
  val reseedInterval : t -> LargeInt.int
  val withReseedInterval : t -> LargeInt.int -> t
  val sha256     : string -> string
  val hmacSha256 : {key : string, data : string} -> string
end

structure SecureRandom = RandomFn (HmacDrbg)
```

`HmacDrbg` is HMAC_DRBG with SHA-256 from NIST SP 800-90A Rev. 1, section
10.1.2, in [`hmac-drbg.sml`](lib/github.com/sjqtentacles/sml-random/hmac-drbg.sml)
(with its own SHA-256 and HMAC, so there is still no dependency). `entropy`
must be at least 32 bytes, and `entropy` and `nonce` together at least 48
bytes, else `Domain`: that is the nonce rule of SP 800-90A section 8.6.7 (a
nonce of 16 bytes or more that is never repeated with the same entropy, or 16
more bytes of entropy and a nonce that may then be `""`). One `generate`
returns at most 65536 bytes; after 2^48 requests (or the shorter interval you
set) `generate` raises `ReseedRequired` until `reseed` is given fresh entropy.
There is no prediction resistance mode, since the library cannot fetch entropy
by itself. `generate g 0` counts as a request and moves the state on (OpenSSL's
HMAC-DRBG, for one, does not), so a stream matches another implementation's
only if no request is empty.

```sml
(* entropy: 32+ bytes you read from the OS, e.g. /dev/urandom; never a constant.
   nonce: 16+ bytes, never repeated with the same entropy (or "" with 48+ bytes
   of entropy). Always rebind `drbg`: a state must never be used twice. *)
val drbg = HmacDrbg.instantiate {entropy = entropy, nonce = nonce, personalization = "my-app sessions"}
val (sessionId, drbg) = SecureRandom.packedHexToken drbg 32
val (verifier, drbg)  = SecureRandom.tokenBits drbg SecureRandom.base64url 256
```

**Never use a DRBG state twice.** `HmacDrbg.t` is an immutable value, and
every call returns the only state that may be used next. Calling
`SecureRandom.hexToken drbg 32` twice with the same `drbg` returns the same
token twice. So always thread the returned state; do not keep a state in a
closure or a global that is read more than once, do not copy one to another
process (a `fork` included), and do not write one to disk and read it back.
Instantiate afresh from new entropy in every process.

**Not a validated module.** This is an implementation of the SP 800-90A
algorithm checked against one NIST CAVP vector and an independent emulation;
it has had no FIPS 140 or CAVP validation, and has no health tests. The
generator is only as unpredictable as the entropy you give it, the code is not
constant-time, and SML cannot wipe old state from memory.

Each `SecureRandom` draw of a word is one DRBG request (three HMACs), so
prefer `packedBytes` and `packedHexToken`, or `HmacDrbg.generate`, for long
outputs.

### Example

```sml
val g = Random.fromSeed 0w12345
val (fixtureId, g) = Random.hexToken g 32
val (dieRoll, g) = Random.nextInt g 6        (* 0..5 *)
val (left, right) = Random.split g           (* two independent streams *)

val g = Random.fromString "fixtures/users"   (* a named, reproducible stream *)
val (order, g) = Random.shuffle g [1, 2, 3, 4, 5]
val (three, g) = Random.sample g 3 ["a", "b", "c", "d", "e"]
val (delay, g) = Random.nextIntRange g (100, 200)   (* 100..199 *)
val (id, g)    = Random.tokenBits g Random.base62 128
```

## Build & test

Requires [MLton](http://mlton.org/) and/or [Poly/ML](https://polyml.org/).

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run the demo
make clean
```

## Demo

[`examples/demo.sml`](examples/demo.sml) creates generators from fixed seeds
and prints raw words in hex, integer draws, string tokens, and the first word
of each half of a `split`; then the draw and token helpers on a named stream,
a `SplittableRandom` split, and `SecureRandom` tokens from an HMAC_DRBG
instantiated with a constant (for the demo only; real entropy comes from the
operating system). Because the state is immutable and all arithmetic is
masked `Word64`, the output is identical on every run and on both compilers
(the seed-0 words match the SplitMix64 reference vectors). Run it with:

```
$ make example
first 3 words (seed 0): e220a8397b1dcdaf 6e789e6aa1b965f4 06c45d188009454f
10 nextInt 6 (seed 7):  3 0 0 3 4 3 4 0 5 5
hexToken 16 (seed 42):  532426d45efe67c2
token 12 (seed 123):    pwyvqcyvbrda
split (seed 999):       left=f374ee4c47c6faa8 right=482d8cc409c06222
shuffle 1..10:          10 8 2 5 6 1 7 9 3 4
sample 3 of 6:          cat ant eel
nextIntRange (~40, 50): ~8
tokenBits base62 128:   Wx8UxcZUcHofjFzXduPNft (22 chars)
numericCode 6:          355585
packedHexToken 24:      e220a8397b1dcdaf6e789e6a
advance = 1000 steps:   true
SplittableRandom child: gamma=f7cabb4a2d31eb6d first=59383e152abee6e5
three worker streams:   15d12060 46f535ce c40ca1cc
SecureRandom hex 32:    42e45342743a55f92c2be87d28ae6e5f
SecureRandom 256 bits:  USexc3UNEkFd7ZoNP4zOUW2Y2FylWmJfB5bN1mbAXDw
SecureRandom code:      224643
```

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-random
smlpkg sync
```

Reference `lib/github.com/sjqtentacles/sml-random/sml-random.mlb` from your
own `.mlb`, or feed `sources.mlb` to `tools/polybuild` (Poly/ML).

The sources are `random.sig`, `random.sml` and `hmac-drbg.sml`, in that order.
`hmac-drbg.sml` (`HmacDrbg`, `SecureRandom`) is optional: the first two files
build without it.

## Tests

223 deterministic checks, byte-identical on MLton and Poly/ML. The original
28: the SplitMix64 reference output for seed 0 (`0xe220a8397b1dcdaf`, ...),
seed reproducibility, unbiased `nextInt` range coverage, `nextReal` range,
token/byte generation, and that `split` yields independent yet reproducible
streams. The rest, in [`test/test-ext.sml`](test/test-ext.sml):

- pinned outputs for every original function, `RandomFn (Random)` against
  `Random` itself over 300 seeds, and `RandomFn` over a source that is not
  SplitMix;
- the draw helpers: golden values, range and permutation properties, bounds
  past 2^64 up to 6,400,000 bits (100,000 words a draw),
  `Int.minInt`/`Int.maxInt` ranges, and 100,000-element shuffles, samples and
  tokens;
- `tokenLength` against its definition for every alphabet size from 2 to 70;
- `SplittableRandom`: golden splits (including two whose raw gamma is weak and
  gets flipped), odd and well-mixed gammas for 3,000 children, and no shared
  word between parent and child streams;
- SHA-256 (the FIPS 180-4 "abc" and million-"a" examples, and every padding
  boundary), HMAC-SHA-256 (RFC 4231 cases 1 and 2), and HMAC_DRBG: the first
  SHA-256 no-reseed vector of the NIST CAVP `HMAC_DRBG.rsp` file, plus reseed,
  additional-input, entropy and nonce length, request-limit and
  reseed-interval cases.

Expected values other than the published vectors come from an independent
emulation (Python integers, `hashlib`, `hmac`) written for these tests.
`SplittableRandom.split` has not been compared against a running
`java.util.SplittableRandom`. Run `make all-tests`.

## License

MIT. See [LICENSE](LICENSE).
