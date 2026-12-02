//! Read the component inventory in Cargo lockfile formats 1–4.
use serde::de::Error as _;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct Lockfile {
    version: Option<u32>,
    package: Option<Vec<Package>>,
    root: Option<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: semver::Version,
    source: Option<String>,
}

/// Parse the lockfile's package inventory and build a CycloneDX 1.6 SBOM.
/// Cargo can emit a version-only lockfile for an empty virtual workspace.
/// Legacy lockfiles may omit the format version and use a separate root table.
pub fn try_sbom(input: &str) -> Result<Value, toml::de::Error> {
    let lock: Lockfile = toml::from_str(input)?;
    if lock.version.is_some_and(|v| !(1..=4).contains(&v)) {
        return Err(toml::de::Error::custom(
            "unsupported Cargo.lock format version",
        ));
    }
    if lock.version.is_none() && lock.package.is_none() && lock.root.is_none() {
        return Err(toml::de::Error::custom(
            "missing Cargo.lock version or package inventory",
        ));
    }
    let mut components = Vec::new();
    let mut identities = BTreeSet::new();
    let mut references = BTreeSet::new();
    for pkg in lock
        .root
        .into_iter()
        .chain(lock.package.into_iter().flatten())
    {
        if pkg.name.trim().is_empty() {
            return Err(toml::de::Error::custom("empty Cargo package name"));
        }
        let purl = format!("pkg:cargo/{}@{}", pkg.name, pkg.version);
        if !identities.insert((purl.clone(), pkg.source)) {
            return Err(toml::de::Error::custom(format!(
                "duplicate Cargo package {purl}"
            )));
        }
        // Cargo can lock the same name and version from different sources.
        let reference = if references.insert(purl.clone()) {
            purl.clone()
        } else {
            format!("cargo-lock-entry-{}", components.len())
        };
        components.push(
            json!({"type":"library", "bom-ref":reference, "name":pkg.name,
            "version":pkg.version, "purl":purl}),
        );
    }
    Ok(json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": { "component": { "type": "application", "name": "q-periapt-hybrid-suite" } },
        "components": components,
    }))
}

/// Compatibility entry for callers consuming JSON. Invalid input returns an
/// error object with an `error` string and no BOM fields. New callers should
/// use [`try_sbom`] to handle the parse error before publishing a report.
#[must_use]
pub fn sbom(input: &str) -> Value {
    match try_sbom(input) {
        Ok(bom) => bom,
        Err(error) => json!({ "error": error.to_string() }),
    }
}
