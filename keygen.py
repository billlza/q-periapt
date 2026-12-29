from pathlib import Path

def load(name):
    p = Path.cwd() / "crates/q-periapt-sdk" / name
    assert p.resolve(strict=True) == p and p.is_file() and p.stat().st_nlink == 1
    return p, p.read_text(encoding="utf-8")

def sub(s, old, new):
    assert s.count(old) == 1, old
    return s.replace(old, new, 1)

mp, m = load("Cargo.toml")
lp, s = load("src/lib.rs")
tp, t = load("src/tests.rs")
assert "parallel-keygen" not in m
assert "fn generate_key_parallel(" not in s
assert "mod parallel_keygen_checks" not in t
assert t.count("fn runtime(limits: Limits) -> Runtime") == 1

m = sub(m, "[features]\n", '[features]\nparallel-keygen = ["dep:rayon"]\n')
m = sub(m, "[dependencies]\n",
        '[dependencies]\nrayon = { version = "=1.12.0", optional = true }\n')

s = sub(s, '''        self.generate_from_entropy(|out| getrandom::fill(out).map_err(|_| Error::Entropy))
    }''', '''        self.generate_from_entropy(Self::key_entropy)
    }

    /// Generate one hybrid key with platform randomness and a caller-owned pool.
    ///
    /// Use only trusted workers: both jobs handle secret material. Intended
    /// for callers already in a warm pool; startup, dispatch and join overhead
    /// can outweigh the overlap. One admitted operation may occupy two threads.
    /// Rayon may execute other work reentrantly while waiting. Hold no locks
    /// across this call. The SDK retains quota leases, not locks, across `join`.
    #[cfg(feature = "parallel-keygen")]
    pub fn generate_key_parallel(&self, pool: &rayon::ThreadPool) -> Result<HybridKey, Error> {
        self.generate_parallel_from_entropy(pool, Self::key_entropy)
    }

    fn key_entropy(out: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(out).map_err(|_| Error::Entropy)
    }

    #[cfg(feature = "parallel-keygen")]
    fn generate_parallel_from_entropy(&self, pool: &rayon::ThreadPool,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<HybridKey, Error> {
        self.generate_staged(
            fill,
            |seed, scalar| pool.join(
                || MlKem768::prepare(seed),
                || x25519_public(scalar),
            ),
            |ready, _| ready,
        )
    }''')

sig = '''    fn generate_from_entropy(
        &self,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<HybridKey, Error> {'''
s = sub(s, sig, sig + '''
        self.generate_staged(
            fill,
            |seed, _| (MlKem768::prepare(seed), ()),
            |(), scalar| x25519_public(scalar),
        )
    }

    // X is () for serial generation or the joined X25519 result.
    fn generate_staged<X>(
        &self,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
        run: impl FnOnce(&[u8; ML_KEM_768_KEYGEN_SEED_LEN], &[u8; 32])
            -> (Result<PreparedMlKem768Key, q_periapt_core::Error>, X),
        finish_x: impl FnOnce(X, &[u8; 32]) -> Result<[u8; 32], q_periapt_core::Error>,
    ) -> Result<HybridKey, Error> {''')

s = sub(s, "let pq = {\n            // A single platform draw",
           "let (pq, x) = {\n            // A single platform draw")

s = sub(s, '''            MlKem768::prepare(seed)?
        };
        let public = PublicKey {
            pq: *pq.encapsulation_key(),
            traditional: x25519_public(traditional.as_bytes())?,''',
'''            run(seed, traditional.as_bytes())
        };
        // Entropy is gone. Resolve ML-KEM first in both modes.
        let pq = pq?;
        let public = PublicKey {
            pq: *pq.encapsulation_key(),
            traditional: finish_x(x, traditional.as_bytes())?,''')

t += '''
#[cfg(feature = "parallel-keygen")]
mod parallel_keygen_checks {
    use super::*;

    fn workers() -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new().num_threads(2).build().expect("keygen workers")
    }

    #[test]
    fn deterministic_material_matches_serial() {
        let pool = workers();
        let owner = runtime(Limits { max_live_keys: 2, max_in_flight: 1 });
        let fill = |out: &mut [u8]| {
            assert_eq!(out.len(), 96);
            for (byte, value) in out.iter_mut().zip(0_u8..96) {
                *byte = value;
            }
            Ok(())
        };
        let serial = owner.generate_from_entropy(fill).expect("serial");
        let parallel = pool.install(|| owner.generate_parallel_from_entropy(&pool, fill))
            .expect("parallel");
        let public = serial.public_key().expect("open").to_bytes();
        assert!(public == parallel.public_key().expect("open").to_bytes());
        let a = expert::export_expanded(&serial).expect("serial test key");
        let b = expert::export_expanded(&parallel).expect("parallel test key");
        assert!(a.as_bytes() == b.as_bytes());
    }

    #[test]
    fn admission_precedes_entropy_and_leases_recover() {
        let pool = workers();
        let owner = runtime(Limits { max_live_keys: 1, max_in_flight: 1 });
        let mut draws = 0;
        let mut fill = |out: &mut [u8]| {
            draws += 1;
            assert_eq!(out.len(), 96);
            out.fill(8);
            Ok(())
        };
        {
            let _busy = owner.state.begin().expect("occupy operation quota");
            let denied = owner.generate_parallel_from_entropy(&pool, &mut fill);
            assert!(matches!(denied, Err(Error::ResourceLimit)));
        }
        let failed = owner.generate_parallel_from_entropy(&pool, |_| Err(Error::Entropy));
        assert!(matches!(failed, Err(Error::Entropy)));
        {
            let _live = owner.generate_parallel_from_entropy(&pool, &mut fill)
                .expect("both quotas released after failure");
            let denied = owner.generate_parallel_from_entropy(&pool, &mut fill);
            assert!(matches!(denied, Err(Error::ResourceLimit)));
            assert!(matches!(owner.generate_key_parallel(&pool), Err(Error::ResourceLimit)));
        }
        let _next = owner.generate_from_entropy(fill).expect("key lease released");
        assert_eq!(draws, 2);
    }
}
'''

for p, text in ((mp, m), (lp, s), (tp, t)):
    p.write_text(text, encoding="utf-8")