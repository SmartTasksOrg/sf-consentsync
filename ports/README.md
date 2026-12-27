# Language ports — conformance

`sf-consentsync` is written in Python; the fleet it governs is polyglot. Three surfaces must be
identical across languages or the fleet gives different answers to "who may do what":

1. **`wins`** — the deterministic LWW resolution of two versions of one key (higher Lamport, then
   greater origin node, then greater content hash). If two languages pick different winners, nodes
   diverge.
2. **`effective`** — the fail-closed query → `(allowed, reason, level)`:
   unknown / revoked / expired / insufficient_level / granted.
3. **Signed hash-chained audit** — `sig = HMAC-SHA256(secret, canon)`, `hash = SHA-256(prev + sig)`,
   chained from a 64-zero genesis.

## How it works

`gen_vectors.py` runs the **reference Python implementation** and writes `conformance/vectors.tsv`
(tab-separated, no JSON parser needed) plus `conformance/vectors.json`.

- `WINS       aLam aOrigin aHash  bLam bOrigin bHash  =>  winner(A|B)`
- `EFFECTIVE  present revoked level expires now required  =>  allowed reason level`
- `AUDIT      secret_hex  canon  =>  sig  hash`  (rows in order; each port chains `prev` through `hash`)

The stdlib-crypto ports (node/go/java/php/ruby) use each platform's hash/HMAC; the systems ports
(c/cpp/rust) embed a compact SHA-256 + HMAC-SHA256 (`ports/c/sha256.h`, in-file in Rust) so they build
with only a compiler and no dependency.

## Run

```bash
./run.sh
```

Verified byte/bit-exact (15/15 vectors each): **node, go, java, php, ruby, c, cpp, rust**.
