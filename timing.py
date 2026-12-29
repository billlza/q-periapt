# TEMPORARY local benchmark installer — do not ship.
from pathlib import Path

p = Path.cwd() / "crates/q-periapt-sdk/src/tests.rs"
assert p.resolve(strict=True) == p and p.is_file() and p.stat().st_nlink == 1
s = p.read_text(encoding="utf-8")
assert s.count("fn runtime(limits: Limits) -> Runtime") == 1
assert "fn local_keygen_abba_8a0b2664(" not in s

s += '''
#[cfg(feature = "parallel-keygen")]
#[test]
#[ignore = "temporary release-mode single-key latency benchmark"]
fn local_keygen_abba_8a0b2664() {
    use std::time::Instant;

    const N: usize = 256;

    fn timed(generate: impl FnOnce() -> Result<HybridKey, Error>) -> u128 {
        let start = Instant::now();
        let result = generate();
        let _ = std::hint::black_box(&result);
        let ns = start.elapsed().as_nanos();
        assert!(result.is_ok(), "key generation failed");
        drop(result);
        ns
    }

    fn p95(ns: &mut [u128]) -> u128 {
        let rank = (ns.len() * 95).div_ceil(100);
        ns.sort_unstable();
        *ns.get(rank - 1).expect("nonempty timing sample")
    }

    let owner = runtime(Limits { max_live_keys: 1, max_in_flight: 1 });
    let startup = Instant::now();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2).build().expect("two workers");
    let build_ns = startup.elapsed().as_nanos();

    let serial = || timed(|| owner.generate_key());
    let parallel = || timed(|| owner.generate_key_parallel(&pool));
    let first_external_ns = parallel();

    let run = || {
        let mut rows = Vec::with_capacity(128);
        for _ in 0..64 {
            serial();
            parallel();
        }
        for block in 0..32 {
            let first = (block & 1) != 0;
            for (position, joined) in [first, !first, !first, first]
                .into_iter().enumerate()
            {
                let mut ns = [0_u128; N];
                for sample in &mut ns {
                    *sample = if joined { parallel() } else { serial() };
                }
                rows.push((block, position, joined, ns));
            }
        }
        rows
    };

    let external = run();
    let installed = pool.install(run);

    // All sorting, aggregation and output occur after both measured runs.
    eprintln!("# pool_build_ns={build_ns} first_external_parallel_ns={first_external_ns}");
    eprintln!("caller,block,position,method,count,sum_generation_ns,p95_call_ns");
    for (caller, rows) in [("installed", installed), ("external", external)] {
        let mut serial_ns = Vec::with_capacity(64 * N);
        let mut parallel_ns = Vec::with_capacity(64 * N);
        for (block, position, joined, mut ns) in rows {
            let (method, samples) = if joined {
                ("parallel", &mut parallel_ns)
            } else {
                ("serial", &mut serial_ns)
            };
            samples.extend_from_slice(&ns);
            let sum = ns.iter().sum::<u128>();
            let tail = p95(&mut ns);
            eprintln!("{caller},{block},{position},{method},{N},{sum},{tail}");
        }
        let serial_tail = p95(&mut serial_ns);
        let parallel_tail = p95(&mut parallel_ns);
        eprintln!("# {caller} serial_p95_ns={serial_tail} parallel_p95_ns={parallel_tail}");
    }
}
'''
p.write_text(s, encoding="utf-8")