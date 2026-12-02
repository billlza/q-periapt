// SPDX-License-Identifier: Apache-2.0 OR MIT
use q_periapt_host_store::filesystem::OwnedDatabase;
use redb::{Durability, ReadableDatabase, TableDefinition};
use std::error::Error;
use std::path::PathBuf;

const TABLE: TableDefinition<u64, u64> = TableDefinition::new("maintenance-consumer");

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let file = PathBuf::from(args.next().ok_or("missing database path")?);
    let expected = match args.next().and_then(|v| v.into_string().ok()).as_deref() {
        Some("supported") => true,
        Some("fallback") => false,
        _ => return Err("expected supported or fallback".into()),
    };
    let owner = OwnedDatabase::provision::<Box<dyn Error>>(&file, |db| {
        let mut tx = db.begin_write()?;
        tx.set_durability(Durability::Immediate)?;
        tx.set_two_phase_commit(true);
        tx.open_table(TABLE)?.insert(17, 21)?;
        tx.commit()?;
        Ok(())
    })?;
    if owner.has_ordered_media_commit() != expected {
        return Err("default device selection differed at provisioning".into());
    }
    let owner = owner.write::<Box<dyn Error>>(|tx| {
        tx.open_table(TABLE)?.insert(17, 42)?;
        Ok(true)
    })?;
    drop(owner);
    let reopened = OwnedDatabase::open(&file)?;
    if reopened.has_ordered_media_commit() != expected {
        return Err("default device selection differed at reopen".into());
    }
    let read = reopened.begin_read()?;
    let table = read.open_table(TABLE)?;
    if table.get(17)?.map(|v| v.value()) != Some(42) {
        return Err("committed value did not survive reopening".into());
    }
    println!("verified selection={expected} reopened=42");
    Ok(())
}
