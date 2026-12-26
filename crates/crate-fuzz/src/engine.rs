//! A small deterministic, dependency-free mutation engine.
//!
//! libFuzzer gives coverage-guided mutation; when the libFuzzer engine is not present (the
//! committed runner is std-only, see `scripts/fuzz.sh`) this engine feeds the same targets with a
//! reproducible stream of mutated seeds. Determinism is the point: a crash names its seed and
//! iteration, and re-running that seed and iteration reproduces the input.

/// Deterministic xorshift64 pseudo-random generator.
///
/// The state is never zero (`new` forces the low bit), so the generator has the full period. It is
/// deliberately not cryptographic; a fuzzer only needs reproducibility and reasonable spread.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    /// Create a generator from a seed. The low bit is forced set so the state is never zero.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed | 1 }
    }

    /// Next 64-bit value (xorshift64 with shifts 13, 7, 17).
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Uniform value in `0..n` (0 when `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    /// A random byte.
    pub fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// Bytes the grammars of all three inputs care about: JSON punctuation, INI section/key syntax and
/// the pack type-tag nibbles. Mutating toward these reaches parser branches that uniform bytes miss.
const INTERESTING: &[u8] = &[
    b'{', b'}', b'[', b']', b'"', b'\\', b':', b',', b'=', b'#', b'\n', b'\r', b'\t', b' ', b'/',
    b'n', b'u', b't', b'r', b'f', b'b', b'0', b'9', b'-', b'+', b'x', b'1', 0x00, 0x01, 0x7f, 0x80,
    0xff,
];

/// Produce a mutated copy of `base`.
///
/// One to three operations are applied; each is chosen from bit flips, byte replacement,
/// insertion, deletion, truncation, chunk duplication and byte-run insertion. Byte-run insertion
/// matters for the pack reader, whose field sizes are varints: a long run of `0xff` is how a size
/// larger than the buffer is reached.
#[must_use]
pub fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    let rounds = 1 + rng.below(3);

    for _ in 0..rounds {
        match rng.below(9) {
            // Flip one bit.
            0 => {
                if !out.is_empty() {
                    let idx = rng.below(out.len());
                    out[idx] ^= 1 << rng.below(8);
                }
            }
            // Replace one byte with a random byte.
            1 => {
                if !out.is_empty() {
                    let idx = rng.below(out.len());
                    out[idx] = rng.byte();
                }
            }
            // Replace one byte with an interesting byte.
            2 => {
                if !out.is_empty() {
                    let idx = rng.below(out.len());
                    out[idx] = INTERESTING[rng.below(INTERESTING.len())];
                }
            }
            // Insert one byte.
            3 => {
                let idx = rng.below(out.len() + 1);
                out.insert(idx, rng.byte());
            }
            // Delete one byte.
            4 => {
                if !out.is_empty() {
                    let idx = rng.below(out.len());
                    out.remove(idx);
                }
            }
            // Insert a run of interesting bytes (reaches oversized pack sizes and long JSON runs).
            5 => {
                let idx = rng.below(out.len() + 1);
                let len = 1 + rng.below(16);
                let byte = INTERESTING[rng.below(INTERESTING.len())];
                out.splice(idx..idx, std::iter::repeat_n(byte, len));
            }
            // Duplicate a chunk.
            6 => {
                if !out.is_empty() {
                    let start = rng.below(out.len());
                    let end = start + rng.below(out.len() - start + 1);
                    let chunk: Vec<u8> = out[start..end].to_vec();
                    let at = rng.below(out.len() + 1);
                    out.splice(at..at, chunk);
                }
            }
            // Truncate.
            7 => {
                if !out.is_empty() {
                    let len = rng.below(out.len());
                    out.truncate(len);
                }
            }
            // Append random bytes.
            _ => {
                let len = 1 + rng.below(8);
                for _ in 0..len {
                    out.push(rng.byte());
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn mutate_is_reproducible_and_changes_input() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        let base = b"{\"key\":[1,2,3]}".to_vec();
        let ma = mutate(&mut a, &base);
        let mb = mutate(&mut b, &base);
        assert_eq!(ma, mb, "same seed must give the same mutation");
        assert_ne!(ma, base, "a mutation should change the input");
    }
}
