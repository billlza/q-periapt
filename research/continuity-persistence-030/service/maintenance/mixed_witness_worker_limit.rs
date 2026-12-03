// SPDX-License-Identifier: Apache-2.0 OR MIT
// Compiled only into an isolated Linux qualification process.
use super::*;

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !path.exists() {
        assert!(Instant::now() < deadline, "worker-limit parent timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn restrict(dir: &Path) {
    fs::write(dir.join("ready"), b"ready").expect("announce boundary");
    wait_for(&dir.join("restricted"));
    assert_eq!(
        std::thread::Builder::new()
            .spawn(|| ())
            .expect_err("kernel refusal")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn kernel_refusal_preserves_original_mixed_commands_and_receipts() {
    let dir = PathBuf::from(std::env::var_os("QP_MIXED_LIMIT_DIR").expect("coordinator directory"));
    let phase = std::env::var("QP_MIXED_LIMIT_PHASE").expect("selected phase");
    let mut c = case();
    let requests = mixed(&mut c);
    let frames = requests.each_ref().map(AnchorRequest::as_bytes);
    let revision = c.store.image().expect("old image").revision;
    let wires = if phase == "before-verification" {
        restrict(&dir);
        let mut admissions = 0;
        assert!(c
            .store
            .try_handle_ready_commands(&frames, 150, || {
                admissions += 1;
                Ok(())
            })
            .expect("individual dispatch")
            .is_none());
        assert_eq!(admissions, 0);
        assert_eq!(c.store.image().expect("predecessor").revision, revision);
        frames
            .iter()
            .map(|f| c.store.handle(f, 150).expect("original individual handler"))
            .collect()
    } else {
        assert_eq!(phase, "after-verification");
        let mut admissions = 0;
        let wires = c
            .store
            .try_handle_ready_commands(&frames, 150, || {
                admissions += 1;
                restrict(&dir);
                Ok(())
            })
            .expect("group selected")
            .expect("signed after selection");
        assert_eq!(admissions, 1);
        wires
    };
    assert_eq!(wires.len(), requests.len());
    for ((request, wire), outcome) in requests.iter().zip(&wires).zip([
        AnchorOutcome::Advanced,
        AnchorOutcome::Current,
        AnchorOutcome::Advanced,
        AnchorOutcome::AuthorityDenied,
    ]) {
        assert_eq!(
            c.pin
                .verify_reply(request, wire)
                .expect("both signatures on original attempt")
                .outcome(),
            outcome
        );
    }
    fs::write(dir.join("signed"), b"four verified replies").expect("signed under limit");
    wait_for(&dir.join("restored"));
    c.store.close();
    c.store = reopen(&c.server);
    let image = c.store.image().expect("reopened result");
    assert_eq!(image.revision, revision + 2);
    for (index, request) in requests.iter().enumerate() {
        let entry = image
            .entries
            .get(&request.subject.id(&image.namespace))
            .expect("enrolled");
        assert_eq!(
            entry.last,
            matches!(index, 0 | 2).then(|| request.command_id())
        );
    }
    fs::write(dir.join("complete"), b"two exact advances").expect("reopening verified");
}
