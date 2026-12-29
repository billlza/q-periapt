from pathlib import Path

# EPHEMERAL BENCHMARK CHECKOUTS ONLY.
# Apply independently to either the unchanged parent or the patched tree.
src = Path("crates/q-periapt-host-store/src")
policy_path = src / "policy.rs"
tests_path = src / "policy" / "tests.rs"

policy = policy_path.read_text(encoding="utf-8")
tests = tests_path.read_text(encoding="utf-8")

start_anchor = """        let enrollment = recovery_open.admit(&image)?;
        let owner = PolicyOwner::from_signed_policy(
            &image.policy,
            &image.signature,
            &image.root,
            Some(&image.state),
            limits,
        )?;
"""

stop_anchor = """    pub fn replace_policy(
        &mut self,
        expected: TrustedPolicyState,
        policy: &[u8],
        signature: &[u8],
    ) -> Result<Arc<Runtime>, StoreError> {
        let active = self.active.as_mut().ok_or(StoreError::Closed)?;
        if active.owner.trusted_state() != expected {
            return Err(StoreError::Stale);
        }
        let update = active.owner.prepare_policy_update(policy, signature)?;
        let (_, next) = update.states()?;
"""

start_hook = """        #[cfg(all(test, unix))]
        tests::begin_upgrade_admission();
"""

stop_hook = """        #[cfg(all(test, unix))]
        tests::finish_upgrade_admission();
"""

benchmark = """
#[derive(Clone, Copy)]
enum UpgradeTimer {
    Idle,
    Armed,
    Running(Instant),
    Complete(Duration),
}

std::thread_local! {
    static UPGRADE_TIMER: std::cell::Cell<UpgradeTimer> =
        const { std::cell::Cell::new(UpgradeTimer::Idle) };
}

pub(super) fn begin_upgrade_admission() {
    if matches!(UPGRADE_TIMER.get(), UpgradeTimer::Armed) {
        UPGRADE_TIMER.set(UpgradeTimer::Running(Instant::now()));
    }
}

pub(super) fn finish_upgrade_admission() {
    if let UpgradeTimer::Running(start) = UPGRADE_TIMER.get() {
        UPGRADE_TIMER.set(UpgradeTimer::Complete(start.elapsed()));
    }
}

#[test]
#[ignore = "isolated configured-upgrade performance measurement"]
fn benchmark_upgrade() -> Result<()> {
    use std::io::Write as _;

    const ITERATIONS: u32 = 4;

    let folder = directory()?;
    let path = folder.path().canonicalize()?.join("upgrade.redb");
    let initial = signed(1, true);
    let limits = Limits::default();
    drop(provision(&path, &initial)?);

    let mut stage_total_ns = 0_u128;
    let mut full_total_ns = 0_u128;

    // Iteration zero warms up exactly the same signed upgrade path.
    for iteration in 0..=ITERATIONS {
        let version = 2 + iteration;
        let candidate = signed(version, true);

        UPGRADE_TIMER.set(UpgradeTimer::Armed);
        let full_start = Instant::now();
        let opened = PolicyStore::open_configured(
            &path,
            &candidate.policy,
            &candidate.signature,
            &initial.root,
            limits,
        );
        let full = full_start.elapsed();
        let timing = UPGRADE_TIMER.replace(UpgradeTimer::Idle);

        let store = opened?;
        let UpgradeTimer::Complete(stage) = timing else {
            return Err("configured upgrade missed an admission timing boundary".into());
        };
        assert!(stage <= full);

        // Read the committed image outside both timers. Each iteration
        // releases its store before the next configured open.
        let image = stored_image(&store)?;
        assert_eq!(image.state.version(), version);
        assert_eq!(image.root, initial.root);
        assert_eq!(image.policy, candidate.policy);
        assert_eq!(image.signature, candidate.signature);

        if iteration != 0 {
            stage_total_ns += stage.as_nanos();
            full_total_ns += full.as_nanos();
        }
    }

    writeln!(
        std::io::stdout().lock(),
        "UPGRADE,{ITERATIONS},{stage_total_ns},{full_total_ns}"
    )?;
    Ok(())
}
"""

test_anchor = "type Result<T> = std::result::Result<T, Box<dyn StdError>>;\n"

assert policy.count(start_anchor) == 1, "Expected exactly one open_inner admission boundary"
assert policy.count(stop_anchor) == 1, "Expected exactly one replace_policy preparation boundary"
assert tests.count(test_anchor) == 1, "Expected exactly one test Result alias"
assert tests.endswith("\n"), "Unexpected tests.rs EOF"
assert start_hook not in policy, "Start instrumentation already installed"
assert stop_hook not in policy, "Stop instrumentation already installed"
assert "fn benchmark_upgrade(" not in tests, "Benchmark already installed"
assert "enum UpgradeTimer" not in tests, "Benchmark timer already installed"

instrumented_policy = policy.replace(start_anchor, start_hook + start_anchor, 1)
instrumented_policy = instrumented_policy.replace(stop_anchor, stop_anchor + stop_hook, 1)
instrumented_tests = tests + benchmark

assert instrumented_policy.count(start_hook + start_anchor) == 1
assert instrumented_policy.count(stop_anchor + stop_hook) == 1
assert instrumented_tests.count("fn benchmark_upgrade(") == 1

policy_path.write_text(instrumented_policy, encoding="utf-8")
tests_path.write_text(instrumented_tests, encoding="utf-8")