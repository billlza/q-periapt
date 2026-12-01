// SPDX-License-Identifier: Apache-2.0 OR MIT
//! File exchange for a disposable iPad installation of the public-owner workload.
use super::{store, Result};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

#[test]
fn prepare() -> Result<()> {
    let docs = PathBuf::from(std::env::var_os("HOME").ok_or("missing app home")?).join("Documents");
    let run = std::env::var("QPC_IPAD_RUN")?;
    if run.len() != 24 || !run.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid run identity".into());
    }
    let root = docs.join(format!("study-{run}"));
    let responder = root.join("responder");
    let phase = std::env::var("QPC_IPAD_STAGE")?;
    match phase.as_str() {
        "create" => {
            fs::DirBuilder::new().mode(0o700).create(&root)?;
            fs::DirBuilder::new().mode(0o700).create(&responder)?;
            store(&root, "run-id", run.as_bytes())?;
        }
        "locate" | "request" | "advertise" | "tls" => {
            if fs::read(root.join("run-id"))? != run.as_bytes() {
                return Err("original app container missing".into());
            }
            if phase != "locate" {
                let stage = docs.join(format!("input-{run}-{phase}"));
                for entry in fs::read_dir(stage)? {
                    let entry = entry?;
                    let name = entry
                        .file_name()
                        .into_string()
                        .map_err(|_| "invalid input name")?;
                    if name.is_empty()
                        || name.len() > 64
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                        || !entry.file_type()?.is_file()
                        || entry.metadata()?.len() > 1024 * 1024
                    {
                        return Err("incorrect fixture input".into());
                    }
                    store(&responder, &name, &fs::read(entry.path())?)?;
                }
            }
        }
        _ => return Err("unsupported iPad fixture stage".into()),
    }
    println!("QPC_IPAD_CONTAINER {}", root.canonicalize()?.display());
    Ok(())
}
