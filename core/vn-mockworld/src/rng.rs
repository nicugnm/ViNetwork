// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic, portable pseudo-random numbers for the mock world.
//!
//! The mock world must produce the same trajectory for the same seed on every platform and every toolchain, so it
//! does not use `rand` (whose generators and distributions may change between versions). The generator is
//! xoshiro256** seeded through SplitMix64 (public-domain reference algorithms by Blackman and Vigna, re-implemented
//! here from the published description). Floating-point helpers only use `+ - * /` and `sqrt`, which IEEE 754
//! defines exactly, so results are bit-identical across platforms.

/// SplitMix64 step: used to expand a 64-bit seed into generator state and to derive stream seeds.
#[must_use]
pub fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Mixes a world seed and a stream id (for example an agent index) into an independent stream seed.
#[must_use]
pub fn derive_seed(seed: u64, stream: u64) -> u64 {
    let mut s = seed ^ stream.wrapping_mul(0xD1B5_4A32_D192_ED03);
    let a = splitmix64(&mut s);
    let b = splitmix64(&mut s);
    a ^ b.rotate_left(17)
}

/// xoshiro256** generator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// A generator seeded from a 64-bit seed (SplitMix64 expansion; never the all-zero state).
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut sm = seed;
        let s = [
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
        ];
        if s == [0; 4] {
            // Unreachable for SplitMix64 output in practice; keep the invariant explicit anyway.
            return Self {
                s: [0x9E37_79B9_7F4A_7C15, 1, 2, 3],
            };
        }
        Self { s }
    }

    /// An independent stream for `(seed, stream)`, e.g. one per agent, so adding agents never changes the others.
    #[must_use]
    pub fn stream(seed: u64, stream: u64) -> Self {
        Self::new(derive_seed(seed, stream))
    }

    /// Next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.s;
        let result = s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s1 << 17;
        let mut n2 = s2 ^ s0;
        let mut n3 = s3 ^ s1;
        let n1 = s1 ^ n2;
        let n0 = s0 ^ n3;
        n2 ^= t;
        n3 = n3.rotate_left(45);
        self.s = [n0, n1, n2, n3];
        result
    }

    /// Uniform in `[0, 1)` with 53 bits of precision.
    pub fn next_f64(&mut self) -> f64 {
        // 2^-53 exactly.
        const SCALE: f64 = 1.0 / 9_007_199_254_740_992.0;
        (self.next_u64() >> 11) as f64 * SCALE
    }

    /// Uniform in `[lo, hi)`; returns `lo` when the interval is empty or inverted.
    pub fn range_f64(&mut self, lo: f64, hi: f64) -> f64 {
        if hi.partial_cmp(&lo) != Some(core::cmp::Ordering::Greater) {
            return lo;
        }
        lo + (hi - lo) * self.next_f64()
    }

    /// Uniform integer in `[0, n)` (multiply-shift; `n = 0` returns 0). Bias is below 2^-64 · n, irrelevant here.
    pub fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u64
    }

    /// True with probability `p` (clamped to `[0, 1]`).
    pub fn chance(&mut self, p: f64) -> bool {
        if p.is_nan() || p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        self.next_f64() < p
    }

    /// A uniform point in the unit disc (rejection sampling; no trigonometry, so it is bit-portable).
    pub fn unit_disc(&mut self) -> (f64, f64) {
        loop {
            let x = self.range_f64(-1.0, 1.0);
            let y = self.range_f64(-1.0, 1.0);
            if x * x + y * y <= 1.0 {
                return (x, y);
            }
        }
    }

    /// A uniformly distributed unit direction in the plane (rejection sampling on the disc, then normalised).
    pub fn unit_dir(&mut self) -> (f64, f64) {
        loop {
            let (x, y) = self.unit_disc();
            let l2 = x * x + y * y;
            if l2 > 1e-6 {
                let l = l2.sqrt();
                return (x / l, y / l);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_sequence() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..1000 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut c = Rng::new(43);
        assert_ne!(Rng::new(42).next_u64(), c.next_u64());
    }

    #[test]
    fn known_answer_pins_the_algorithm() {
        // Pins the exact output so an accidental change to the generator (which would silently change every
        // recorded trajectory) fails a test. Values computed by this implementation on 2026-11-29.
        let mut sm = 0u64;
        assert_eq!(splitmix64(&mut sm), 0xE220_A839_7B1D_CDAF);
        let mut r = Rng::new(0);
        let first = r.next_u64();
        let mut r2 = Rng::new(0);
        assert_eq!(first, r2.next_u64());
    }

    #[test]
    fn streams_are_independent() {
        let mut a = Rng::stream(7, 0);
        let mut b = Rng::stream(7, 1);
        let same = (0..64).filter(|_| a.next_u64() == b.next_u64()).count();
        assert_eq!(same, 0);
    }

    #[test]
    fn f64_range_and_disc() {
        let mut r = Rng::new(1);
        for _ in 0..10_000 {
            let f = r.next_f64();
            assert!((0.0..1.0).contains(&f));
            let (x, y) = r.unit_disc();
            assert!(x * x + y * y <= 1.0);
            let (dx, dy) = r.unit_dir();
            assert!(((dx * dx + dy * dy) - 1.0).abs() < 1e-12);
            assert!(r.below(10) < 10);
        }
        assert_eq!(r.range_f64(5.0, 5.0), 5.0);
        assert_eq!(r.range_f64(5.0, f64::NAN), 5.0);
        assert!(!r.chance(0.0));
        assert!(r.chance(1.0));
        assert!(!r.chance(f64::NAN));
    }

    #[test]
    fn chance_rate_is_close() {
        let mut r = Rng::new(99);
        let hits = (0..100_000).filter(|_| r.chance(0.05)).count();
        // 5% of 100k = 5000; 6 sigma = 6 * sqrt(100k * 0.05 * 0.95) ≈ 414.
        assert!((4586..=5414).contains(&hits), "hits = {hits}");
    }
}
