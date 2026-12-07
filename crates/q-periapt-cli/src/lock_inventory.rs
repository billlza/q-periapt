//! Read the component inventory in Cargo lockfile formats 1–4.
use serde::de::Error as _;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fmt::Write;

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

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn registry_purl(pkg: &Package) -> String {
    let mut purl = String::from("pkg:cargo/");
    for byte in pkg.name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            purl.push(char::from(byte));
        } else {
            write!(purl, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    purl.push('@');
    // The plus introducing SemVer build metadata is data in a PURL version.
    purl.push_str(&pkg.version.to_string().replace('+', "%2B"));
    purl
}

/// Parse the lockfile's package inventory and build a CycloneDX 1.6 SBOM.
/// Cargo can emit a version-only lockfile for an empty virtual workspace.
/// Legacy lockfiles may omit the format version and use a separate root table.
pub fn try_sbom(input: &str) -> Result<Value, toml::de::Error> {
    try_sbom_with_subject(input, None)
}

/// Build a lockfile inventory for an explicitly named application, or leave the
/// application unspecified when only its lockfile is available.
pub fn try_sbom_with_subject(input: &str, subject: Option<&str>) -> Result<Value, toml::de::Error> {
    if subject.is_some_and(|name| name.trim().is_empty()) {
        return Err(toml::de::Error::custom("empty SBOM application name"));
    }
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
    let packages = lock.root.iter().chain(lock.package.iter().flatten());
    let mut components = Vec::new();
    let mut identities = BTreeSet::new();
    for pkg in packages {
        if pkg.name.trim().is_empty() {
            return Err(toml::de::Error::custom("empty Cargo package name"));
        }
        if !identities.insert((&pkg.name, &pkg.version, &pkg.source)) {
            return Err(toml::de::Error::custom(format!(
                "duplicate Cargo package {}@{}",
                pkg.name, pkg.version
            )));
        }
        let mut component = Map::from_iter([
            ("type".into(), json!("library")),
            ("name".into(), json!(pkg.name)),
            ("version".into(), json!(pkg.version)),
        ]);
        let source = pkg.source.as_deref();
        if let Some(source) = source {
            if source.trim().is_empty() {
                return Err(toml::de::Error::custom("empty Cargo package source"));
            }
            component.insert(
                "properties".into(),
                json!([{"name":"cargo:source", "value":source}]),
            );
        }
        let reference = match source {
            Some(CRATES_IO) => {
                let purl = registry_purl(pkg);
                component.insert("purl".into(), json!(purl));
                purl
            }
            Some(source) => format!("cargo-source:{}@{}#{source}", pkg.name, pkg.version),
            None => format!("cargo-local:{}@{}", pkg.name, pkg.version),
        };
        component.insert("bom-ref".into(), json!(reference));
        components.push(Value::Object(component));
    }
    let mut bom = Map::from_iter([
        ("bomFormat".into(), json!("CycloneDX")),
        ("specVersion".into(), json!("1.6")),
        ("version".into(), json!(1)),
        ("components".into(), Value::Array(components)),
    ]);
    if let Some(name) = subject {
        bom.insert(
            "metadata".into(),
            json!({"component":{"type":"application", "name":name}}),
        );
    }
    Ok(Value::Object(bom))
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
