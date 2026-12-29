import sys
from pathlib import Path

if sys.argv[1:] not in (["pq"], ["trad"]):
    raise SystemExit("usage: install.py pq|trad")

local = sys.argv[1]
remote = "trad" if local == "pq" else "pq"
op = {"pq": "MlKem768::prepare(seed)", "trad": "x25519_public(scalar)"}
label = {"pq": "ML-KEM", "trad": "X25519"}
src = Path("crates/q-periapt-sdk/src")
pending = {}


def stage(name, *changes):
    path = src / name
    text = path.read_bytes().decode("utf-8")
    for old, new in changes:
        if text.count(old) != 1:
            raise SystemExit(f"{path}: missing or ambiguous anchor {old[:72]!r}")
        text = text.replace(old, new, 1)
    pending[path] = text.encode("utf-8")


# Existing rayon pin exposes the rayon-core 1.13 ThreadPool API.
def method(schedule):
    return f'''    #[cfg(feature = "parallel-keygen")]
    fn generate_parallel_from_entropy(
        &self,
        pool: &rayon::ThreadPool,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<HybridKey, Error> {{
        self.generate_staged(
            fill,
            |seed, scalar| {schedule},
            |ready, _| ready,
        )
    }}'''


join = "pool.join(|| MlKem768::prepare(seed), || x25519_public(scalar))"
schedule = f'''{{
                if pool.current_thread_index().is_some() {{
                    return {join};
                }}
                let mut slot = None;
                let {local} = pool.in_place_scope(|scope| {{
                    scope.spawn(|_| slot = Some({op[remote]}));
                    {op[local]}
                }});
                // A scoped panic propagates instead of returning an empty slot.
                let {remote} = slot.expect("scope must complete its spawned job");
                (pq, trad)
            }}'''

stage("lib.rs",
    ('''    /// Use only trusted workers: both jobs handle secret material. Intended
    /// for callers already in a warm pool; startup, dispatch and join overhead
    /// can outweigh the overlap. One admitted operation may occupy two threads.
    /// Rayon may execute other work reentrantly while waiting. Hold no locks
    /// across this call. The SDK retains quota leases, not locks, across `join`.''',
     f'''    /// Use only trusted workers: both jobs handle secret material. Workers
    /// of `pool` use `join`. Other callers run {label[local]} locally and submit
    /// {label[remote]} to `pool`. Both jobs finish before return. Dispatch overhead
    /// can outweigh the overlap. One admitted operation may occupy two threads.
    /// Rayon may execute other work reentrantly while waiting. Hold no locks
    /// across this call. The SDK retains quota leases, not locks, while waiting.'''),
    (method(join), method(schedule)),
)

stage("tests.rs",
    ('''    #[test]
    fn deterministic_material_matches_serial() {
        let pool = workers();''',
     '''    #[test]
    fn deterministic_material_matches_serial() {
        compare_material(true);
    }

    #[test]
    fn external_material_matches_serial() {
        compare_material(false);
    }

    fn compare_material(installed: bool) {
        let pool = workers();'''),
    ('''        let parallel = pool
            .install(|| owner.generate_parallel_from_entropy(&pool, fill))
            .expect("parallel");''',
     '''        let generate = || {
            assert_eq!(pool.current_thread_index().is_some(), installed);
            owner.generate_parallel_from_entropy(&pool, fill)
        };
        let parallel = if installed {
            pool.install(generate)
        } else {
            generate()
        }
        .expect("parallel");'''),
)

for path, data in pending.items():
    path.write_bytes(data)
