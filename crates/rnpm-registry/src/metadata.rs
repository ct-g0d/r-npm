use crate::error::RegistryError;
use indexmap::IndexMap;
use rnpm_core::PlatformList;
use serde::{
    de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use url::Url;

/// Alias for [`AbbreviatedPackageMetadata`] representing packument metadata.
pub type PackageMetadata = AbbreviatedPackageMetadata;

/// Alias for [`AbbreviatedVersion`] representing version metadata within a packument.
pub type VersionMetadata = AbbreviatedVersion;

/// Parsing mode for packument deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackumentParseMode {
    /// Lean install packument: drops heavy fields (`readme`, `maintainers`, `contributors`,
    /// `users`, `bugs`, `homepage`, `keywords`, `repository`, etc.) while keeping all
    /// resolution, platform, lockfile, funding, scripts, license, engines, and shrinkwrap data.
    Install,
    /// Full packument: drops bloated `readme`, `maintainers`, `contributors`, `users`,
    /// but retains `repository`, `homepage`, `bugs`, etc. for CLI inspection (`npm repo`, `npm docs`).
    Full,
}

/// Identifies heavy unused fields that should be dropped during install packument parsing.
#[inline]
pub fn is_heavy_unused_install_field(key: &str) -> bool {
    matches!(
        key,
        "readme"
            | "readmeFilename"
            | "maintainers"
            | "contributors"
            | "users"
            | "bugs"
            | "homepage"
            | "keywords"
            | "repository"
            | "author"
            | "description"
            | "gitHead"
            | "directories"
            | "_id"
            | "_nodeVersion"
            | "_npmVersion"
            | "_npmUser"
            | "_npmOperationalInternal"
            | "_from"
            | "_resolved"
            | "_shasum"
            | "dist-tags"
            | "exports"
            | "imports"
            | "typesVersions"
            | "main"
            | "module"
            | "types"
            | "typings"
            | "files"
            | "sideEffects"
            | "browser"
            | "unpkg"
            | "jsdelivr"
            | "eslintConfig"
            | "prettier"
            | "jest"
            | "babel"
            | "nyc"
            | "publishConfig"
            | "man"
            | "preferGlobal"
            | "private"
            | "config"
            | "commitlint"
            | "husky"
            | "lint-staged"
            | "devEngines"
            | "release"
            | "standard"
            | "ava"
            | "xo"
            | "tap"
            | "mocha"
            | "c8"
            | "tsconfig"
    )
}

/// Identifies heavy bloated fields that should be dropped during full packument parsing.
#[inline]
pub fn is_heavy_unused_full_field(key: &str) -> bool {
    matches!(
        key,
        "readme"
            | "readmeFilename"
            | "maintainers"
            | "contributors"
            | "users"
            | "gitHead"
            | "directories"
            | "_id"
            | "_nodeVersion"
            | "_npmVersion"
            | "_npmUser"
            | "_npmOperationalInternal"
            | "_from"
            | "_resolved"
            | "_shasum"
            | "dist-tags"
            | "exports"
            | "imports"
            | "typesVersions"
            | "files"
            | "publishConfig"
            | "types"
            | "typings"
            | "sideEffects"
            | "unpkg"
            | "jsdelivr"
            | "man"
            | "preferGlobal"
            | "main"
            | "module"
            | "browser"
            | "eslintConfig"
            | "prettier"
            | "jest"
            | "babel"
            | "nyc"
            | "commitlint"
            | "husky"
            | "lint-staged"
            | "devEngines"
            | "release"
            | "standard"
            | "ava"
            | "xo"
            | "tap"
            | "mocha"
            | "c8"
            | "tsconfig"
    )
}

/// Deserializes a license string or legacy object `{ "type": "MIT" }`.
pub fn deserialize_license<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    deserializer.deserialize_any(LicenseVisitor)
}

/// Deserializes versions using full packument mode by default.
pub fn deserialize_unique_versions<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, AbbreviatedVersion>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_unique_versions_with_mode(deserializer, PackumentParseMode::Full)
}

/// Deserializes versions using lean install packument mode.
pub fn deserialize_unique_versions_install<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, AbbreviatedVersion>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_unique_versions_with_mode(deserializer, PackumentParseMode::Install)
}

/// Deserializes versions with a specified [`PackumentParseMode`].
pub fn deserialize_unique_versions_with_mode<'de, D>(
    deserializer: D,
    mode: PackumentParseMode,
) -> Result<BTreeMap<String, AbbreviatedVersion>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(VersionsVisitor {
        mode,
        root_name: None,
        validation: None,
    })
}

pub fn deserialize_vec_or_string<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_platform_list(deserializer).map(PlatformList::into_vec)
}

pub fn deserialize_platform_list<'de, D>(deserializer: D) -> Result<PlatformList, D::Error>
where
    D: Deserializer<'de>,
{
    struct VecOrStringVisitor;

    impl<'de> Visitor<'de> for VecOrStringVisitor {
        type Value = PlatformList;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a string or array of strings")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value.to_string().into())
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value.into())
        }

        fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
        where
            S: SeqAccess<'de>,
        {
            let mut list = Vec::new();
            while let Some(OptStringOrSkip(opt)) = seq.next_element()? {
                if let Some(s) = opt {
                    if list.is_empty() {
                        list.reserve(seq.size_hint().unwrap_or(4));
                    }
                    list.push(s);
                }
            }
            Ok(list.into())
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(PlatformList::default())
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(PlatformList::default())
        }
    }

    deserializer.deserialize_any(VecOrStringVisitor)
}

/// npm has published a small number of legacy packuments with `engines` as an
/// array instead of the usual string map. Engines are advisory metadata, so a
/// malformed legacy shape must not prevent installing an otherwise valid
/// package. Preserve normal maps and ignore unsupported array/scalar forms.
pub fn deserialize_engines<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(EnginesVisitor).map(|(m, _)| m)
}

/// Represents either a single string binary path or a map of command names to paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PackageBin {
    Single(String),
    Map(BTreeMap<String, String>),
}

impl PackageBin {
    /// Convert to a map of command names to relative executable paths.
    /// If single string, the command name is derived from package name
    /// (e.g. `@scope/foo` -> `foo`, or `foo` -> `foo`).
    pub fn into_map(self, package_name: &str) -> BTreeMap<String, String> {
        match self {
            PackageBin::Single(path) => {
                let bin_name = package_name
                    .split('/')
                    .next_back()
                    .unwrap_or(package_name)
                    .trim_start_matches('@');
                let mut map = BTreeMap::new();
                map.insert(bin_name.to_string(), path);
                map
            }
            PackageBin::Map(map) => map,
        }
    }
}

/// Distribution metadata for a package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DistInfo {
    #[serde(default)]
    pub tarball: String,
    #[serde(default)]
    pub shasum: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub signatures: Vec<DistSignature>,
    #[serde(default)]
    pub attestations: Option<DistAttestations>,
}

/// npm package signature in `dist.signatures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DistSignature {
    pub keyid: String,
    pub sig: String,
}

/// npm package attestations reference in `dist.attestations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DistAttestations {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub provenance: Option<AttestationProvenance>,
    #[serde(default)]
    pub bundle: Option<serde_json::Value>,
}

/// Provenance metadata summary in `dist.attestations.provenance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AttestationProvenance {
    #[serde(rename = "predicateType", default)]
    pub predicate_type: Option<String>,
}

/// Abbreviated version metadata matching `application/vnd.npm.install-v1+json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AbbreviatedVersion {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub dist: DistInfo,
    #[serde(default)]
    pub dependencies: IndexMap<String, String>,
    #[serde(rename = "devDependencies", default)]
    pub dev_dependencies: IndexMap<String, String>,
    #[serde(rename = "peerDependencies", default)]
    pub peer_dependencies: IndexMap<String, String>,
    #[serde(rename = "peerDependenciesMeta", default)]
    pub peer_dependencies_meta: HashMap<String, rnpm_core::manifest::PeerDependencyMeta>,
    #[serde(rename = "optionalDependencies", default)]
    pub optional_dependencies: IndexMap<String, String>,
    #[serde(rename = "bundleDependencies", alias = "bundledDependencies", default)]
    pub bundle_dependencies: Vec<String>,
    #[serde(default)]
    pub bin: Option<PackageBin>,
    #[serde(default, deserialize_with = "deserialize_license")]
    pub license: Option<String>,
    #[serde(default, deserialize_with = "deserialize_engines")]
    pub engines: HashMap<String, String>,
    /// Retain legacy engine shapes across the typed packument disk cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engines_raw: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_platform_list")]
    pub os: PlatformList,
    #[serde(default, deserialize_with = "deserialize_platform_list")]
    pub cpu: PlatformList,
    #[serde(default, deserialize_with = "deserialize_platform_list")]
    pub libc: PlatformList,
    #[serde(rename = "hasInstallScript", default)]
    pub has_install_script: bool,
    #[serde(default)]
    pub deprecated: Option<String>,
    /// Preserve package metadata that npm copies into package-lock entries
    /// (for example `funding`) even when it is not part of the abbreviated
    /// resolver schema.
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl<'de> Deserialize<'de> for AbbreviatedVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(VersionVisitor {
            mode: PackumentParseMode::Full,
            root_name: None,
            version_key: None,
        })
    }
}

/// Deserializes dist-tags tolerating `null`, arrays, or quirky shapes.
pub fn deserialize_dist_tags<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    DistTagsSeed.deserialize(deserializer)
}

/// Abbreviated package metadata document from the npm registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AbbreviatedPackageMetadata {
    pub name: String,
    #[serde(rename = "dist-tags", default, deserialize_with = "deserialize_dist_tags")]
    pub dist_tags: HashMap<String, String>,
    #[serde(default)]
    pub modified: Option<String>,
    #[serde(default, deserialize_with = "deserialize_unique_versions")]
    pub versions: BTreeMap<String, AbbreviatedVersion>,
    /// Publish times by version, present only in the full packument.
    #[serde(
        default,
        deserialize_with = "deserialize_publish_times",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub time: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for AbbreviatedPackageMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        PackageMetadataSeed {
            mode: PackumentParseMode::Full,
        }
        .deserialize(deserializer)
    }
}

/// Keeps string entries only: unpublished packuments carry an object or array there.
pub fn deserialize_publish_times<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    TimeSeed.deserialize(deserializer)
}

#[inline]
fn contains_crlf(s: &str) -> bool {
    s.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n')
}

const FAST_TARBALL_PATH_CHAR: [bool; 256] = {
    let mut t = [false; 256];
    let allowed = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/@+=,;:$&'()*!";
    let mut i = 0;
    while i < allowed.len() {
        t[allowed[i] as usize] = true;
        i += 1;
    }
    t
};

#[inline]
fn is_fast_tarball_path(path: &str) -> bool {
    path.as_bytes()
        .iter()
        .all(|&b| FAST_TARBALL_PATH_CHAR[b as usize])
}

/// Fast-path validation returning the validated scheme+authority prefix length (`"https://host/"`)
/// when `s` is a canonical lowercase ASCII `http://` or `https://` URL.
#[inline]
fn fast_http_tarball_origin_end(s: &str) -> Option<usize> {
    let scheme_len = if s.starts_with("https://") {
        8
    } else if s.starts_with("http://") {
        7
    } else {
        return None;
    };
    let rest = &s[scheme_len..];

    let (authority, path, origin_end) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..], scheme_len + idx + 1),
        None => (rest, "", s.len()),
    };

    if authority.is_empty() {
        return None;
    }

    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.len() > 5
                || port_str.contains(':')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port: u32 = port_str.parse().ok()?;
            if port == 0 || port > 65535 {
                return None;
            }
            h
        }
        None => authority,
    };

    if host.is_empty()
        || host.len() > 253
        || host
            .as_bytes()
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"xn--"))
    {
        return None;
    }

    let mut has_last_label_alpha = false;
    let mut label_count = 0usize;
    let mut all_valid_ipv4_octets = true;
    for label in host.split('.') {
        label_count += 1;
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        let mut label_alpha = false;
        let mut label_digits_only = label.len() <= 3;
        for &b in label.as_bytes() {
            if b.is_ascii_alphabetic() {
                label_alpha = true;
                label_digits_only = false;
            } else if b == b'-' {
                label_digits_only = false;
            } else if !b.is_ascii_digit() {
                return None;
            }
        }
        if label_digits_only {
            if (label.len() > 1 && label.starts_with('0')) || label.parse::<u8>().is_err() {
                all_valid_ipv4_octets = false;
            }
        } else {
            all_valid_ipv4_octets = false;
        }
        has_last_label_alpha = label_alpha;
    }
    if !has_last_label_alpha && !(all_valid_ipv4_octets && label_count == 4) {
        return None;
    }

    if is_fast_tarball_path(path) {
        Some(origin_end)
    } else {
        None
    }
}

#[inline]
fn validate_name_and_dist_tags(
    name: &str,
    dist_tags: &HashMap<String, String>,
) -> Result<(), RegistryError> {
    if name.is_empty() || name.trim().is_empty() {
        return Err(RegistryError::MalformedMetadata(
            "Package name is empty".into(),
        ));
    }

    if contains_crlf(name) {
        return Err(RegistryError::MalformedMetadata(format!(
            "Package name contains forbidden CR/LF characters: {name:?}"
        )));
    }

    for (tag_name, tag_ver) in dist_tags {
        if contains_crlf(tag_name) {
            return Err(RegistryError::MalformedMetadata(format!(
                "dist-tag name contains forbidden CR/LF characters: {tag_name:?}"
            )));
        }
        if contains_crlf(tag_ver) {
            return Err(RegistryError::MalformedMetadata(format!(
                "dist-tag version target for '{tag_name}' contains forbidden CR/LF characters: {tag_ver:?}"
            )));
        }
    }

    Ok(())
}

#[cold]
fn validate_tarball_url_slow(ver_key: &str, tarball: &str) -> Result<(), RegistryError> {
    if contains_crlf(tarball) {
        return Err(RegistryError::MalformedMetadata(format!(
            "Version '{ver_key}' tarball URL contains forbidden CR/LF characters: {tarball:?}"
        )));
    }
    match Url::parse(tarball) {
        Ok(parsed_tarball) => {
            let scheme = parsed_tarball.scheme();
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(RegistryError::MalformedMetadata(format!(
                    "Version '{ver_key}' tarball URL has forbidden scheme '{}' (only http and https are allowed): {tarball}",
                    scheme.to_ascii_lowercase()
                )));
            }
            Ok(())
        }
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            let lower = tarball.to_ascii_lowercase();
            if lower.starts_with("file:")
                || lower.starts_with("data:")
                || lower.starts_with("javascript:")
            {
                return Err(RegistryError::MalformedMetadata(format!(
                    "Version '{ver_key}' tarball URL has forbidden scheme: {tarball}"
                )));
            }
            Ok(())
        }
        Err(e) => Err(RegistryError::MalformedMetadata(format!(
            "Version '{ver_key}' has malformed tarball URL '{tarball}': {e}"
        ))),
    }
}

#[inline]
fn validate_version_fields(
    pkg_name: &str,
    ver_key: &str,
    ver_info: &AbbreviatedVersion,
) -> Result<(), RegistryError> {
    if contains_crlf(ver_key) {
        return Err(RegistryError::MalformedMetadata(format!(
            "Version key contains forbidden CR/LF characters: {ver_key:?}"
        )));
    }
    if ver_key != ver_info.version {
        if contains_crlf(&ver_info.version) {
            return Err(RegistryError::MalformedMetadata(format!(
                "Version field contains forbidden CR/LF characters: {:?}",
                ver_info.version
            )));
        }
        return Err(RegistryError::MalformedMetadata(format!(
            "Version key '{ver_key}' does not match version field '{}' in package '{pkg_name}'",
            ver_info.version
        )));
    }
    if ver_info.name != pkg_name {
        if contains_crlf(&ver_info.name) {
            return Err(RegistryError::MalformedMetadata(format!(
                "Version package name contains forbidden CR/LF characters: {:?}",
                ver_info.name
            )));
        }
        return Err(RegistryError::MalformedMetadata(format!(
            "Version '{ver_key}' package name '{}' does not match packument name '{pkg_name}'",
            ver_info.name
        )));
    }
    Ok(())
}

#[inline]
fn validate_version_inline(
    pkg_name: &str,
    ver_key: &str,
    ver_info: &AbbreviatedVersion,
    verified_origin_prefix: &mut Option<String>,
) -> Result<(), RegistryError> {
    validate_version_fields(pkg_name, ver_key, ver_info)?;

    let tarball = ver_info.dist.tarball.as_str();
    if !tarball.is_empty() {
        let fast_ok = if let Some(prefix) = verified_origin_prefix.as_deref() {
            if prefix.ends_with('/')
                && tarball.starts_with(prefix)
                && is_fast_tarball_path(&tarball[prefix.len()..])
            {
                true
            } else if let Some(origin_end) = fast_http_tarball_origin_end(tarball) {
                *verified_origin_prefix = Some(tarball[..origin_end].to_owned());
                true
            } else {
                false
            }
        } else if let Some(origin_end) = fast_http_tarball_origin_end(tarball) {
            *verified_origin_prefix = Some(tarball[..origin_end].to_owned());
            true
        } else {
            false
        };

        if !fast_ok {
            validate_tarball_url_slow(ver_key, tarball)?;
        }
    }

    Ok(())
}

struct InlineValidationState {
    first_err: Option<RegistryError>,
    verified_origin_prefix: Option<String>,
    needs_full_validate: bool,
}

impl InlineValidationState {
    #[inline]
    fn new() -> Self {
        Self {
            first_err: None,
            verified_origin_prefix: None,
            needs_full_validate: false,
        }
    }
}

impl AbbreviatedPackageMetadata {
    /// Validates the packument according to Byzantine registry hardening rules:
    /// 1. Reject CR/LF characters in package name, dist-tag names, and target versions.
    /// 2. Validate that dist-tags point to existing versions in `versions`.
    /// 3. Validate each version key matches `ver_info.version`.
    /// 4. Validate each `ver_info.name == self.name`.
    /// 5. Validate that `dist.tarball` URL has a valid scheme (`http` or `https`) and does not use `file:`, `data:`, `javascript:`, etc.
    /// 6. Sanitize against CR/LF characters in version keys, inner fields, and tarball URLs.
    pub fn validate(&self) -> Result<(), RegistryError> {
        validate_name_and_dist_tags(&self.name, &self.dist_tags)?;

        // Validate versions, memoizing the previously validated scheme://host/ origin prefix
        // across versions so typical N-version packuments skip redundant authority parsing.
        let mut verified_origin_prefix: Option<&str> = None;
        for (ver_key, ver_info) in &self.versions {
            validate_version_fields(&self.name, ver_key, ver_info)?;

            if !ver_info.dist.tarball.is_empty() {
                let fast_ok = if let Some(prefix) = verified_origin_prefix {
                    if prefix.ends_with('/')
                        && ver_info.dist.tarball.starts_with(prefix)
                        && is_fast_tarball_path(&ver_info.dist.tarball[prefix.len()..])
                    {
                        true
                    } else if let Some(origin_end) =
                        fast_http_tarball_origin_end(&ver_info.dist.tarball)
                    {
                        verified_origin_prefix = Some(&ver_info.dist.tarball[..origin_end]);
                        true
                    } else {
                        false
                    }
                } else if let Some(origin_end) =
                    fast_http_tarball_origin_end(&ver_info.dist.tarball)
                {
                    verified_origin_prefix = Some(&ver_info.dist.tarball[..origin_end]);
                    true
                } else {
                    false
                };

                if !fast_ok {
                    validate_tarball_url_slow(ver_key, &ver_info.dist.tarball)?;
                }
            }
        }

        Ok(())
    }
}

/// Lean single-pass install packument parser.
///
/// Parses registry packument bytes in one pass directly into typed metadata,
/// dropping heavy unused fields (`readme`, `maintainers`, `contributors`, `users`,
/// `bugs`, `homepage`, `keywords`, `repository`, etc.) while keeping all fields
/// required for resolution, platform filtering, lockfile generation, scripts,
/// funding, license, deprecated, engines, os, cpu, libc, bin, dist, dependencies,
/// devDependencies, optionalDependencies, peerDependencies, peerDependenciesMeta,
/// bundleDependencies, bundledDependencies, hasInstallScript, `_hasShrinkwrap`,
/// `time`, and `dist-tags`.
pub fn parse_install_packument(bytes: &[u8]) -> Result<AbbreviatedPackageMetadata, RegistryError> {
    parse_packument_with_mode(bytes, PackumentParseMode::Install)
}

/// Parse full packument bytes while avoiding double-parsing and untyped DOM allocation.
///
/// Drops bloated `readme`, `maintainers`, `contributors`, `users` payloads while
/// retaining metadata needed for full inspection (e.g. repository, homepage, bugs).
pub fn parse_full_packument(bytes: &[u8]) -> Result<AbbreviatedPackageMetadata, RegistryError> {
    parse_packument_with_mode(bytes, PackumentParseMode::Full)
}

/// Parse packument bytes with a specific parse mode and validate Byzantine registry rules.
pub fn parse_packument_with_mode(
    bytes: &[u8],
    mode: PackumentParseMode,
) -> Result<AbbreviatedPackageMetadata, RegistryError> {
    if bytes.len() >= 64 * 1024 {
        if let Some(res) = parallel_versions::try_parse_parallel(bytes, mode) {
            // Parallel path already performed inline validation across worker threads.
            return res;
        }
    }

    let mut validation = InlineValidationState::new();
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let metadata = ValidatingPackageMetadataSeed {
        mode,
        validation: &mut validation,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;

    if validation.needs_full_validate {
        metadata.validate()?;
    } else {
        validate_name_and_dist_tags(&metadata.name, &metadata.dist_tags)?;
        if let Some(err) = validation.first_err {
            return Err(err);
        }
    }
    Ok(metadata)
}

pub(crate) struct ConcurrentMetadataFetchGuard;

impl ConcurrentMetadataFetchGuard {
    #[inline]
    pub(crate) fn enter() -> Self {
        parallel_versions::ACTIVE_CONCURRENT_FETCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self
    }
}

impl Drop for ConcurrentMetadataFetchGuard {
    #[inline]
    fn drop(&mut self) {
        parallel_versions::ACTIVE_CONCURRENT_FETCHES.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

mod parallel_versions {
    use super::{
        validate_name_and_dist_tags, validate_version_inline, AbbreviatedPackageMetadata,
        AbbreviatedVersion, CowStr, DistTagsSeed, PackumentParseMode, TimeSeed, VersionSeed,
    };
    use crate::error::RegistryError;
    use serde::de::DeserializeSeed;
    use std::cell::UnsafeCell;
    use std::collections::{btree_map::Entry, BTreeMap, HashMap, VecDeque};
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};

    pub(super) static ACTIVE_CONCURRENT_FETCHES: AtomicUsize = AtomicUsize::new(0);
    static ACTIVE_PARALLEL_PARSERS: AtomicUsize = AtomicUsize::new(0);

    struct ActiveParserGuard;
    impl Drop for ActiveParserGuard {
        fn drop(&mut self) {
            ACTIVE_PARALLEL_PARSERS.fetch_sub(1, Ordering::Relaxed);
        }
    }

    const CLOSED_BIT: u64 = 1u64 << 63;
    const SLOTS_SHIFT: u32 = 32;
    const SLOTS_MASK: u64 = ((1u64 << 31) - 1) << SLOTS_SHIFT;
    const ACTIVE_MASK: u64 = u32::MAX as u64;

    struct ParseBatch {
        call: unsafe fn(*const ()),
        ctx: *const (),
        state: AtomicU64,
        panic: Mutex<Option<Box<dyn std::any::Any + Send>>>,
        done_lock: Mutex<()>,
        done_cvar: Condvar,
    }

    // Safety: `ctx` points to a `Sync` closure `&F` live until `BatchFinishGuard::drop`.
    unsafe impl Send for ParseBatch {}
    unsafe impl Sync for ParseBatch {}

    impl ParseBatch {
        #[inline]
        fn try_enter(&self) -> bool {
            let mut cur = self.state.load(Ordering::Acquire);
            loop {
                if (cur & CLOSED_BIT) != 0 || (cur & SLOTS_MASK) == 0 {
                    return false;
                }
                let next = cur - (1u64 << SLOTS_SHIFT) + 1;
                match self
                    .state
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
        }

        #[inline]
        fn has_open_slots(&self) -> bool {
            let cur = self.state.load(Ordering::Acquire);
            (cur & CLOSED_BIT) == 0 && (cur & SLOTS_MASK) != 0
        }

        fn execute_as_helper(&self) {
            let res = catch_unwind(AssertUnwindSafe(|| unsafe { (self.call)(self.ctx) }));
            if let Err(payload) = res {
                let mut guard = self.panic.lock().unwrap_or_else(|e| e.into_inner());
                if guard.is_none() {
                    *guard = Some(payload);
                }
            }
            let prev = self.state.fetch_sub(1, Ordering::AcqRel);
            if (prev & CLOSED_BIT) != 0 && (prev & ACTIVE_MASK) == 1 {
                let _done = self.done_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.done_cvar.notify_one();
            }
        }
    }

    struct BatchFinishGuard<'a>(&'a ParseBatch);

    impl Drop for BatchFinishGuard<'_> {
        fn drop(&mut self) {
            let mut cur = self.0.state.load(Ordering::Acquire);
            loop {
                let active = cur & ACTIVE_MASK;
                let next = CLOSED_BIT | active;
                match self.0.state.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            if (self.0.state.load(Ordering::Acquire) & ACTIVE_MASK) > 0 {
                let mut done = self.0.done_lock.lock().unwrap_or_else(|e| e.into_inner());
                while (self.0.state.load(Ordering::Acquire) & ACTIVE_MASK) > 0 {
                    done = self
                        .0
                        .done_cvar
                        .wait(done)
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    struct PoolState {
        queue: VecDeque<Arc<ParseBatch>>,
        idle_workers: usize,
    }

    struct ParsePool {
        state: Mutex<PoolState>,
        cvar: Condvar,
        max_threads: usize,
    }

    impl ParsePool {
        fn global() -> &'static Arc<Self> {
            static POOL: OnceLock<Arc<ParsePool>> = OnceLock::new();
            POOL.get_or_init(|| {
                let cores = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4);
                let max_threads = cores.clamp(2, 8);
                let helpers = max_threads.saturating_sub(1);
                let pool = Arc::new(Self {
                    state: Mutex::new(PoolState {
                        queue: VecDeque::with_capacity(8),
                        idle_workers: 0,
                    }),
                    cvar: Condvar::new(),
                    max_threads,
                });
                for idx in 0..helpers {
                    let p = Arc::clone(&pool);
                    let _ = std::thread::Builder::new()
                        .name(format!("rnpm-packument-{idx}"))
                        .spawn(move || p.worker_loop());
                }
                pool
            })
        }

        fn worker_loop(self: Arc<Self>) {
            loop {
                let batch = {
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        let mut picked = None;
                        while let Some(front) = guard.queue.front() {
                            if front.try_enter() {
                                let b = Arc::clone(front);
                                if !b.has_open_slots() {
                                    guard.queue.pop_front();
                                }
                                picked = Some(b);
                                break;
                            }
                            guard.queue.pop_front();
                        }
                        if let Some(b) = picked {
                            break b;
                        }
                        guard.idle_workers += 1;
                        guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                        guard.idle_workers = guard.idle_workers.saturating_sub(1);
                    }
                };
                batch.execute_as_helper();
            }
        }
    }

    unsafe fn call_closure<F: Fn() + Sync>(ctx: *const ()) {
        let f = &*(ctx as *const F);
        f();
    }

    fn run_parallel<F: Fn() + Sync>(requested_threads: usize, f: &F) {
        if requested_threads <= 1 {
            f();
            return;
        }
        let pool = ParsePool::global();
        let workers = requested_threads.min(pool.max_threads).max(1);
        let helper_slots = workers.saturating_sub(1);
        let initial_state = (helper_slots as u64) << SLOTS_SHIFT;
        let batch = Arc::new(ParseBatch {
            call: call_closure::<F>,
            ctx: (f as *const F).cast::<()>(),
            state: AtomicU64::new(initial_state),
            panic: Mutex::new(None),
            done_lock: Mutex::new(()),
            done_cvar: Condvar::new(),
        });

        let should_wake = if helper_slots > 0 {
            let mut guard = pool.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.queue.push_back(Arc::clone(&batch));
            guard.idle_workers > 0
        } else {
            false
        };
        if should_wake {
            pool.cvar.notify_all();
        }

        let caller_res = {
            let _finish = BatchFinishGuard(&batch);
            catch_unwind(AssertUnwindSafe(f))
        };

        if let Err(payload) = caller_res {
            resume_unwind(payload);
        }
        let helper_panic = batch.panic.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(payload) = helper_panic {
            resume_unwind(payload);
        }
    }

    /// 0 = normal byte, 1 = '"' / '\\' / < 0x20.
    const STR_SCAN: [u8; 256] = {
        let mut t = [0u8; 256];
        let mut i = 0usize;
        while i < 0x20 {
            t[i] = 1;
            i += 1;
        }
        t[b'"' as usize] = 1;
        t[b'\\' as usize] = 1;
        t
    };

    const LO_U64: u64 = 0x0101_0101_0101_0101;
    const HI_U64: u64 = 0x8080_8080_8080_8080;
    const QUOTE_MASK: u64 = 0x2222_2222_2222_2222;
    const BSLASH_MASK: u64 = 0x5c5c_5c5c_5c5c_5c5c;
    const CTRL_LIMIT: u64 = 0x2020_2020_2020_2020;

    #[inline]
    fn swar_has_zero(x: u64) -> u64 {
        x.wrapping_sub(LO_U64) & !x & HI_U64
    }

    #[inline]
    fn swar_has_str_special(w: u64) -> bool {
        let has_ctrl = w.wrapping_sub(CTRL_LIMIT) & !w & HI_U64;
        let has_quote = swar_has_zero(w ^ QUOTE_MASK);
        let has_bslash = swar_has_zero(w ^ BSLASH_MASK);
        (has_ctrl | has_quote | has_bslash) != 0
    }

    #[inline]
    fn load_u64(bytes: &[u8], p: usize) -> u64 {
        u64::from_ne_bytes([
            bytes[p],
            bytes[p + 1],
            bytes[p + 2],
            bytes[p + 3],
            bytes[p + 4],
            bytes[p + 5],
            bytes[p + 6],
            bytes[p + 7],
        ])
    }

    #[inline]
    fn skip_ws(bytes: &[u8], mut p: usize) -> usize {
        let len = bytes.len();
        if p < len && bytes[p] > b' ' {
            return p;
        }
        while p < len {
            match bytes[p] {
                b' ' | b'\t' | b'\n' | b'\r' => p += 1,
                _ => break,
            }
        }
        p
    }

    /// Fast 8-byte SWAR JSON string scanner for slices that will be parsed by `serde_json`.
    #[inline]
    fn skip_json_string(bytes: &[u8], start_quote: usize) -> Option<usize> {
        let len = bytes.len();
        if bytes.get(start_quote).copied() != Some(b'"') {
            return None;
        }
        let mut p = start_quote + 1;
        loop {
            while p + 8 <= len {
                let w = load_u64(bytes, p);
                if swar_has_str_special(w) {
                    break;
                }
                p += 8;
            }
            while p < len && STR_SCAN[bytes[p] as usize] == 0 {
                p += 1;
            }
            if p >= len {
                return None;
            }
            match bytes[p] {
                b'"' => return Some(p + 1),
                b'\\' => {
                    p += 1;
                    let esc = *bytes.get(p)?;
                    p += 1;
                    if esc == b'u' {
                        p = p.checked_add(4)?;
                        if p > len {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
        }
    }

    /// Skips any valid JSON value boundaries so top-level/version object slices can be isolated.
    fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
        let mut p = skip_ws(bytes, start);
        let len = bytes.len();
        match *bytes.get(p)? {
            b'"' => skip_json_string(bytes, p),
            b'{' | b'[' => {
                let mut depth = 1usize;
                p += 1;
                while p < len {
                    match bytes[p] {
                        b'"' => p = skip_json_string(bytes, p)?,
                        b'{' | b'[' => {
                            depth += 1;
                            p += 1;
                        }
                        b'}' | b']' => {
                            depth -= 1;
                            p += 1;
                            if depth == 0 {
                                return Some(p);
                            }
                        }
                        _ => p += 1,
                    }
                }
                None
            }
            b't' => bytes[p..].starts_with(b"true").then_some(p + 4),
            b'f' => bytes[p..].starts_with(b"false").then_some(p + 5),
            b'n' => bytes[p..].starts_with(b"null").then_some(p + 4),
            b'-' | b'0'..=b'9' => {
                p += 1;
                while p < len {
                    match bytes[p] {
                        b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-' => p += 1,
                        _ => break,
                    }
                }
                Some(p)
            }
            _ => None,
        }
    }

    #[inline]
    fn parse_hex4(bytes: &[u8], p: usize) -> Option<u16> {
        let slice = bytes.get(p..p.checked_add(4)?)?;
        let mut val = 0u16;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
            val = (val << 4) | d;
        }
        Some(val)
    }

    /// Single-pass 8-byte SWAR validating JSON string scanner (RFC 8259 + UTF-8 + surrogate pairs).
    /// Eliminates double-scanning ignored top-level fields such as large `readme` payloads.
    fn validate_and_skip_json_string(bytes: &[u8], start_quote: usize) -> Option<usize> {
        let len = bytes.len();
        if bytes.get(start_quote).copied() != Some(b'"') {
            return None;
        }
        let mut p = start_quote + 1;
        let mut non_ascii_acc: u64 = 0;
        loop {
            while p + 8 <= len {
                let w = load_u64(bytes, p);
                if swar_has_str_special(w) {
                    break;
                }
                non_ascii_acc |= w & HI_U64;
                p += 8;
            }
            while p < len {
                let b = bytes[p];
                if STR_SCAN[b as usize] != 0 {
                    break;
                }
                non_ascii_acc |= (b & 0x80) as u64;
                p += 1;
            }
            if p >= len {
                return None;
            }
            match bytes[p] {
                b'"' => {
                    if non_ascii_acc != 0
                        && std::str::from_utf8(&bytes[start_quote + 1..p]).is_err()
                    {
                        return None;
                    }
                    return Some(p + 1);
                }
                b'\\' => {
                    p += 1;
                    let esc = *bytes.get(p)?;
                    p += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let code = parse_hex4(bytes, p)?;
                            p += 4;
                            if (0xDC00..=0xDFFF).contains(&code) {
                                return None;
                            }
                            if (0xD800..=0xDBFF).contains(&code) {
                                if bytes.get(p..p.checked_add(2)?) != Some(b"\\u") {
                                    return None;
                                }
                                p += 2;
                                let low = parse_hex4(bytes, p)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                p += 4;
                            }
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            }
        }
    }

    /// Strict RFC 8259 JSON number validator/skipper.
    fn validate_and_skip_json_number(bytes: &[u8], start: usize) -> Option<usize> {
        let len = bytes.len();
        let mut p = start;
        if bytes.get(p).copied() == Some(b'-') {
            p += 1;
        }
        match bytes.get(p).copied()? {
            b'0' => p += 1,
            b'1'..=b'9' => {
                p += 1;
                while p < len && bytes[p].is_ascii_digit() {
                    p += 1;
                }
            }
            _ => return None,
        }
        if bytes.get(p).copied() == Some(b'.') {
            p += 1;
            if !bytes.get(p).is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while p < len && bytes[p].is_ascii_digit() {
                p += 1;
            }
        }
        if matches!(bytes.get(p).copied(), Some(b'e' | b'E')) {
            p += 1;
            if matches!(bytes.get(p).copied(), Some(b'+' | b'-')) {
                p += 1;
            }
            let exp_start = p;
            if !bytes.get(p).is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while p < len && bytes[p].is_ascii_digit() {
                p += 1;
            }
            // Defer extreme exponents (e.g. 1e9999) to serde_json for exact f64 range checking.
            if p - exp_start > 3 {
                return None;
            }
        }
        Some(p)
    }

    /// Single-pass strict RFC 8259 JSON value validator/skipper for ignored top-level fields.
    fn validate_and_skip_json_value(bytes: &[u8], start: usize, depth: usize) -> Option<usize> {
        if depth > 128 {
            return None;
        }
        let mut p = skip_ws(bytes, start);
        match *bytes.get(p)? {
            b'"' => validate_and_skip_json_string(bytes, p),
            b'{' => {
                p = skip_ws(bytes, p + 1);
                if bytes.get(p).copied() == Some(b'}') {
                    return Some(p + 1);
                }
                loop {
                    p = validate_and_skip_json_string(bytes, p)?;
                    p = skip_ws(bytes, p);
                    if bytes.get(p).copied() != Some(b':') {
                        return None;
                    }
                    p = validate_and_skip_json_value(bytes, p + 1, depth + 1)?;
                    p = skip_ws(bytes, p);
                    match bytes.get(p).copied() {
                        Some(b',') => p = skip_ws(bytes, p + 1),
                        Some(b'}') => return Some(p + 1),
                        _ => return None,
                    }
                }
            }
            b'[' => {
                p = skip_ws(bytes, p + 1);
                if bytes.get(p).copied() == Some(b']') {
                    return Some(p + 1);
                }
                loop {
                    p = validate_and_skip_json_value(bytes, p, depth + 1)?;
                    p = skip_ws(bytes, p);
                    match bytes.get(p).copied() {
                        Some(b',') => p = skip_ws(bytes, p + 1),
                        Some(b']') => return Some(p + 1),
                        _ => return None,
                    }
                }
            }
            b't' => bytes[p..].starts_with(b"true").then_some(p + 4),
            b'f' => bytes[p..].starts_with(b"false").then_some(p + 5),
            b'n' => bytes[p..].starts_with(b"null").then_some(p + 4),
            b'-' | b'0'..=b'9' => validate_and_skip_json_number(bytes, p),
            _ => None,
        }
    }

    struct ScannedPackument<'a> {
        name_slice: Option<&'a [u8]>,
        dist_tags_slice: Option<&'a [u8]>,
        modified_slice: Option<&'a [u8]>,
        time_slice: Option<&'a [u8]>,
        version_entries: Vec<(&'a [u8], &'a [u8])>,
    }

    fn scan_packument_top_level(bytes: &[u8]) -> Option<ScannedPackument<'_>> {
        let mut p = skip_ws(bytes, 0);
        if bytes.get(p).copied() != Some(b'{') {
            return None;
        }
        p += 1;
        p = skip_ws(bytes, p);
        if bytes.get(p).copied() == Some(b'}') {
            return None;
        }

        let mut name_slice = None;
        let mut dist_tags_slice = None;
        let mut modified_slice = None;
        let mut time_slice = None;
        let mut version_entries: Option<Vec<(&[u8], &[u8])>> = None;

        loop {
            p = skip_ws(bytes, p);
            let k_start = p;
            let k_end = skip_json_string(bytes, k_start)?;
            let raw_key = &bytes[k_start + 1..k_end - 1];
            if raw_key.contains(&b'\\')
                || (!raw_key.is_ascii() && std::str::from_utf8(raw_key).is_err())
            {
                return None;
            }
            p = skip_ws(bytes, k_end);
            if bytes.get(p).copied() != Some(b':') {
                return None;
            }
            p = skip_ws(bytes, p + 1);

            if raw_key == b"versions" {
                if version_entries.is_some() || bytes.get(p).copied() != Some(b'{') {
                    return None;
                }
                p = skip_ws(bytes, p + 1);
                let mut entries = Vec::with_capacity(64);
                if bytes.get(p).copied() != Some(b'}') {
                    loop {
                        p = skip_ws(bytes, p);
                        let vk_start = p;
                        let vk_end = skip_json_string(bytes, vk_start)?;
                        p = skip_ws(bytes, vk_end);
                        if bytes.get(p).copied() != Some(b':') {
                            return None;
                        }
                        let vv_start = skip_ws(bytes, p + 1);
                        let vv_end = skip_json_value(bytes, vv_start)?;
                        entries.push((&bytes[vk_start..vk_end], &bytes[vv_start..vv_end]));
                        p = skip_ws(bytes, vv_end);
                        match bytes.get(p).copied() {
                            Some(b',') => p += 1,
                            Some(b'}') => {
                                p += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                } else {
                    p += 1;
                }
                if entries.len() < 32 {
                    return None;
                }
                version_entries = Some(entries);
            } else {
                match raw_key {
                    b"name" => {
                        if name_slice.is_some() {
                            return None;
                        }
                        let v_end = skip_json_value(bytes, p)?;
                        name_slice = Some(&bytes[p..v_end]);
                        p = v_end;
                    }
                    b"dist-tags" => {
                        if dist_tags_slice.is_some() {
                            return None;
                        }
                        let v_end = skip_json_value(bytes, p)?;
                        dist_tags_slice = Some(&bytes[p..v_end]);
                        p = v_end;
                    }
                    b"modified" => {
                        if modified_slice.is_some() {
                            return None;
                        }
                        let v_end = skip_json_value(bytes, p)?;
                        modified_slice = Some(&bytes[p..v_end]);
                        p = v_end;
                    }
                    b"time" => {
                        if time_slice.is_some() {
                            return None;
                        }
                        let v_end = skip_json_value(bytes, p)?;
                        time_slice = Some(&bytes[p..v_end]);
                        p = v_end;
                    }
                    _ => {
                        // Validate and skip ignored top-level fields (e.g. huge `readme`) in ONE pass.
                        p = validate_and_skip_json_value(bytes, p, 0)?;
                    }
                }
            }

            p = skip_ws(bytes, p);
            match bytes.get(p).copied() {
                Some(b',') => p += 1,
                Some(b'}') => {
                    p += 1;
                    break;
                }
                _ => return None,
            }
        }

        if skip_ws(bytes, p) != bytes.len() {
            return None;
        }
        Some(ScannedPackument {
            name_slice,
            dist_tags_slice,
            modified_slice,
            time_slice,
            version_entries: version_entries?,
        })
    }

    pub(super) fn try_parse_parallel(
        bytes: &[u8],
        mode: PackumentParseMode,
    ) -> Option<Result<AbbreviatedPackageMetadata, RegistryError>> {
        // Allow parallel parsing either when this is the sole active fetch, or when the
        // packument is large enough (>= 1 MiB) to amortize thread-pool dispatch while
        // other fetches are blocked on network I/O. Cap concurrent parallel parsers to 2.
        const LARGE_PACKUMENT_PARALLEL_THRESHOLD: usize = 1024 * 1024;
        if bytes.len() < LARGE_PACKUMENT_PARALLEL_THRESHOLD
            && ACTIVE_CONCURRENT_FETCHES.load(Ordering::Relaxed) > 1
        {
            return None;
        }
        let _active_guard = ActiveParserGuard;
        if ACTIVE_PARALLEL_PARSERS.fetch_add(1, Ordering::AcqRel) >= 2 {
            return None;
        }

        let scanned = scan_packument_top_level(bytes)?;

        let name: Option<String> = match scanned.name_slice {
            Some(s) => match serde_json::from_slice::<Option<String>>(s) {
                Ok(n) => n,
                Err(_) => return None,
            },
            None => None,
        };
        let dist_tags: HashMap<String, String> = match scanned.dist_tags_slice {
            Some(s) => match DistTagsSeed.deserialize(&mut serde_json::Deserializer::from_slice(s))
            {
                Ok(m) => m,
                Err(_) => return None,
            },
            None => HashMap::new(),
        };
        let modified: Option<String> = match scanned.modified_slice {
            Some(s) => match serde_json::from_slice::<Option<String>>(s) {
                Ok(m) => m,
                Err(_) => return None,
            },
            None => None,
        };
        let time: BTreeMap<String, String> = match scanned.time_slice {
            Some(s) => match TimeSeed.deserialize(&mut serde_json::Deserializer::from_slice(s)) {
                Ok(t) => t,
                Err(_) => return None,
            },
            None => BTreeMap::new(),
        };

        let pkg_name = name.unwrap_or_default();
        let pkg_name_ref = pkg_name.as_str();
        let root_name_opt = (!pkg_name.is_empty()).then_some(pkg_name_ref);

        let entries = &scanned.version_entries;
        let num_workers = ParsePool::global()
            .max_threads
            .min(entries.len() / 16)
            .max(1);
        let chunk_len = entries.len().div_ceil(num_workers * 2).max(16);
        let chunks: Vec<&[(&[u8], &[u8])]> = entries.chunks(chunk_len).collect();

        struct ChunkOutput {
            versions: Vec<(String, AbbreviatedVersion)>,
            validation_err: Option<RegistryError>,
        }
        type ChunkResult = Result<ChunkOutput, ()>;
        struct Slot(UnsafeCell<Option<ChunkResult>>);
        // Safety: each index `idx` is written once by the worker claiming `idx`.
        unsafe impl Sync for Slot {}

        let slots: Vec<Slot> = (0..chunks.len()).map(|_| Slot(UnsafeCell::new(None))).collect();
        let next_chunk = AtomicUsize::new(0);

        run_parallel(num_workers, &|| {
            let mut verified_origin_prefix: Option<String> = None;
            loop {
                let idx = next_chunk.fetch_add(1, Ordering::Relaxed);
                if idx >= chunks.len() {
                    break;
                }
                let slice = chunks[idx];
                let mut out = Vec::with_capacity(slice.len());
                let mut ok = true;
                let mut validation_err: Option<RegistryError> = None;
                for &(k_bytes, v_bytes) in slice {
                    let raw_vk = if k_bytes.len() >= 2 {
                        &k_bytes[1..k_bytes.len() - 1]
                    } else {
                        ok = false;
                        break;
                    };
                    let key_owned = if !raw_vk.contains(&b'\\') && raw_vk.is_ascii() {
                        match std::str::from_utf8(raw_vk) {
                            Ok(s) => s.to_owned(),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    } else {
                        match serde_json::from_slice::<CowStr<'_>>(k_bytes) {
                            Ok(cow_key) => cow_key.into_owned(),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    };
                    let mut de = serde_json::Deserializer::from_slice(v_bytes);
                    let seed = VersionSeed {
                        mode,
                        root_name: root_name_opt,
                        version_key: Some(key_owned.as_str()),
                    };
                    let Ok(ver) = seed.deserialize(&mut de) else {
                        ok = false;
                        break;
                    };
                    if de.end().is_err() {
                        ok = false;
                        break;
                    }
                    if validation_err.is_none() {
                        if let Err(err) = validate_version_inline(
                            pkg_name_ref,
                            &key_owned,
                            &ver,
                            &mut verified_origin_prefix,
                        ) {
                            validation_err = Some(err);
                        }
                    }
                    out.push((key_owned, ver));
                }
                unsafe {
                    *slots[idx].0.get() = Some(if ok {
                        Ok(ChunkOutput {
                            versions: out,
                            validation_err,
                        })
                    } else {
                        Err(())
                    });
                }
            }
        });

        let mut versions = BTreeMap::new();
        let mut first_validation_err: Option<RegistryError> = None;
        for slot in slots {
            let chunk = match slot.0.into_inner() {
                Some(Ok(c)) => c,
                _ => return None,
            };
            if first_validation_err.is_none() && chunk.validation_err.is_some() {
                first_validation_err = chunk.validation_err;
            }
            for (k, v) in chunk.versions {
                match versions.entry(k) {
                    Entry::Occupied(occ) => {
                        return Some(Err(RegistryError::Json(serde::de::Error::custom(format!(
                            "duplicate version key '{}' found in packument metadata",
                            occ.key()
                        )))));
                    }
                    Entry::Vacant(vac) => {
                        vac.insert(v);
                    }
                }
            }
        }

        if let Err(err) = validate_name_and_dist_tags(&pkg_name, &dist_tags) {
            return Some(Err(err));
        }
        if let Some(err) = first_validation_err {
            return Some(Err(err));
        }

        Some(Ok(AbbreviatedPackageMetadata {
            name: pkg_name,
            dist_tags,
            modified,
            versions,
            time,
        }))
    }
}

// ---------------------------------------------------------------------------
// Single-Pass Seeds and Visitors
// ---------------------------------------------------------------------------

/// Zero-copy string wrapper that borrows directly from slice deserializers when unescaped.
struct CowStr<'de>(Cow<'de, str>);

impl<'de> CowStr<'de> {
    #[inline]
    fn into_owned(self) -> String {
        self.0.into_owned()
    }
}

impl<'de> Deserialize<'de> for CowStr<'de> {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CowStrVisitor;
        impl<'de> Visitor<'de> for CowStrVisitor {
            type Value = CowStr<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string")
            }
            #[inline]
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CowStr(Cow::Borrowed(v)))
            }
            #[inline]
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CowStr(Cow::Owned(v.to_owned())))
            }
            #[inline]
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(CowStr(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(CowStrVisitor)
    }
}

struct OptStringOrSkip(Option<String>);

impl<'de> Deserialize<'de> for OptStringOrSkip {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptStringOrSkipVisitor;

        impl<'de> Visitor<'de> for OptStringOrSkipVisitor {
            type Value = OptStringOrSkip;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string or ignorable value")
            }

            #[inline]
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(Some(v.to_owned())))
            }

            #[inline]
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(Some(v)))
            }

            #[inline]
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(None))
            }

            #[inline]
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(None))
            }

            #[inline]
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(None))
            }

            #[inline]
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(None))
            }

            #[inline]
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(None))
            }

            #[inline]
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptStringOrSkip(None))
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                while let Some((serde::de::IgnoredAny, serde::de::IgnoredAny)) = access.next_entry()? {}
                Ok(OptStringOrSkip(None))
            }

            fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
            where
                S: SeqAccess<'de>,
            {
                while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
                Ok(OptStringOrSkip(None))
            }
        }

        deserializer.deserialize_any(OptStringOrSkipVisitor)
    }
}

struct OptStringFromStrOrNum(Option<String>);

impl<'de> Deserialize<'de> for OptStringFromStrOrNum {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptStringFromStrOrNumVisitor;

        impl<'de> Visitor<'de> for OptStringFromStrOrNumVisitor {
            type Value = OptStringFromStrOrNum;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string, number, or other JSON value")
            }

            #[inline]
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(Some(v.to_owned())))
            }

            #[inline]
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(Some(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(Some(v.to_string())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(Some(v.to_string())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(|n| OptStringFromStrOrNum(Some(n.to_string())))
                    .ok_or_else(|| de::Error::custom("invalid float number"))
            }

            #[inline]
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(None))
            }

            #[inline]
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(None))
            }

            #[inline]
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptStringFromStrOrNum(None))
            }

            fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
            where
                S: SeqAccess<'de>,
            {
                while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
                Ok(OptStringFromStrOrNum(None))
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                while let Some((serde::de::IgnoredAny, serde::de::IgnoredAny)) = access.next_entry()? {}
                Ok(OptStringFromStrOrNum(None))
            }
        }

        deserializer.deserialize_any(OptStringFromStrOrNumVisitor)
    }
}

/// Pre-sized `serde_json::Value` seed that avoids repeated capacity 0 -> 1 -> 2 -> 4 growth on small objects/arrays.
struct FastJsonValueSeed;

impl<'de> DeserializeSeed<'de> for FastJsonValueSeed {
    type Value = serde_json::Value;

    #[inline]
    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(FastJsonValueVisitor)
    }
}

struct FastJsonValueVisitor;

impl<'de> Visitor<'de> for FastJsonValueVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    #[inline]
    fn visit_bool<E>(self, b: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(b))
    }

    #[inline]
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }

    #[inline]
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }

    #[inline]
    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| de::Error::custom("invalid JSON number"))
    }

    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    #[inline]
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    #[inline]
    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        FastJsonValueSeed.deserialize(deserializer)
    }

    #[inline]
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        let Some(first) = seq.next_element_seed(FastJsonValueSeed)? else {
            return Ok(serde_json::Value::Array(Vec::new()));
        };
        let mut vec = Vec::with_capacity(seq.size_hint().unwrap_or(4));
        vec.push(first);
        while let Some(elem) = seq.next_element_seed(FastJsonValueSeed)? {
            vec.push(elem);
        }
        Ok(serde_json::Value::Array(vec))
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let Some(first_key) = access.next_key::<CowStr<'_>>()? else {
            return Ok(serde_json::Value::Object(serde_json::Map::new()));
        };
        let mut map = serde_json::Map::with_capacity(access.size_hint().unwrap_or(4));
        let first_val = access.next_value_seed(FastJsonValueSeed)?;
        map.insert(first_key.into_owned(), first_val);
        while let Some(key) = access.next_key::<CowStr<'_>>()? {
            let val = access.next_value_seed(FastJsonValueSeed)?;
            map.insert(key.into_owned(), val);
        }
        Ok(serde_json::Value::Object(map))
    }
}

struct DependencyMapSeed;

impl<'de> DeserializeSeed<'de> for DependencyMapSeed {
    type Value = IndexMap<String, String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DependencyMapVisitor)
    }
}

struct DependencyMapVisitor;

impl<'de> Visitor<'de> for DependencyMapVisitor {
    type Value = IndexMap<String, String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a dependency map")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = IndexMap::new();
        while let Some(key) = access.next_key::<CowStr<'_>>()? {
            if let Some(s) = access.next_value::<OptStringFromStrOrNum>()?.0 {
                if map.is_empty() {
                    map.reserve(access.size_hint().unwrap_or(4));
                }
                map.insert(key.into_owned(), s);
            }
        }
        Ok(map)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
        Ok(IndexMap::new())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(IndexMap::new())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(IndexMap::new())
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(IndexMap::new())
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(IndexMap::new())
    }
}

struct PeerDepsMetaSeed;

impl<'de> DeserializeSeed<'de> for PeerDepsMetaSeed {
    type Value = HashMap<String, rnpm_core::manifest::PeerDependencyMeta>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(PeerDepsMetaVisitor)
    }
}

struct PeerDepsMetaVisitor;

impl<'de> Visitor<'de> for PeerDepsMetaVisitor {
    type Value = HashMap<String, rnpm_core::manifest::PeerDependencyMeta>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a peerDependenciesMeta map")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = HashMap::new();
        while let Some((k, v)) =
            access.next_entry::<CowStr<'_>, rnpm_core::manifest::PeerDependencyMeta>()?
        {
            if map.is_empty() {
                map.reserve(access.size_hint().unwrap_or(4));
            }
            map.insert(k.into_owned(), v);
        }
        Ok(map)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
        Ok(HashMap::new())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(HashMap::new())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(HashMap::new())
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(HashMap::new())
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(HashMap::new())
    }
}

enum RawBundleDeps {
    All,
    List(Vec<String>),
}

struct BundleDepsSeed;

impl<'de> DeserializeSeed<'de> for BundleDepsSeed {
    type Value = RawBundleDeps;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(BundleDepsVisitor)
    }
}

struct BundleDepsVisitor;

impl<'de> Visitor<'de> for BundleDepsVisitor {
    type Value = RawBundleDeps;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a boolean, array of package names, or map of package names")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Self::Value, E> {
        if b {
            Ok(RawBundleDeps::All)
        } else {
            Ok(RawBundleDeps::List(Vec::new()))
        }
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        let mut list = Vec::new();
        while let Some(OptStringOrSkip(opt)) = seq.next_element()? {
            if let Some(s) = opt {
                if list.is_empty() {
                    list.reserve(seq.size_hint().unwrap_or(4));
                }
                list.push(s);
            }
        }
        Ok(RawBundleDeps::List(list))
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut list = Vec::new();
        while let Some(k) = access.next_key::<CowStr<'_>>()? {
            let _ = access.next_value::<serde::de::IgnoredAny>()?;
            if list.is_empty() {
                list.reserve(access.size_hint().unwrap_or(4));
            }
            list.push(k.into_owned());
        }
        Ok(RawBundleDeps::List(list))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(RawBundleDeps::List(Vec::new()))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(RawBundleDeps::List(Vec::new()))
    }
}

struct BinSeed;

impl<'de> DeserializeSeed<'de> for BinSeed {
    type Value = Option<PackageBin>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(BinVisitor)
    }
}

struct BinVisitor;

impl<'de> Visitor<'de> for BinVisitor {
    type Value = Option<PackageBin>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a bin string, map, or array of executable paths")
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        Ok(Some(PackageBin::Single(s.to_string())))
    }

    fn visit_string<E>(self, s: String) -> Result<Self::Value, E> {
        Ok(Some(PackageBin::Single(s)))
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = BTreeMap::new();
        while let Some(k) = access.next_key::<CowStr<'_>>()? {
            if let Some(v) = access.next_value::<OptStringOrSkip>()?.0 {
                map.insert(k.into_owned(), v);
            }
        }
        if map.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PackageBin::Map(map)))
        }
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        let mut map = BTreeMap::new();
        while let Some(OptStringOrSkip(opt)) = seq.next_element()? {
            if let Some(path_str) = opt {
                let name = path_str
                    .rsplit(&['/', '\\'])
                    .next()
                    .unwrap_or(&path_str)
                    .trim();
                if !name.is_empty() {
                    map.insert(name.to_string(), path_str);
                }
            }
        }
        if map.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PackageBin::Map(map)))
        }
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
}

struct LicenseSeed;

impl<'de> DeserializeSeed<'de> for LicenseSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(LicenseVisitor)
    }
}

struct LicenseVisitor;

impl<'de> Visitor<'de> for LicenseVisitor {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a license string or object with type field")
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        Ok(Some(s.to_string()))
    }

    fn visit_string<E>(self, s: String) -> Result<Self::Value, E> {
        Ok(Some(s))
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut license = None;
        while let Some(k) = access.next_key::<CowStr<'_>>()? {
            if k.0.as_ref() == "type" {
                if let Some(s) = access.next_value::<OptStringOrSkip>()?.0 {
                    license = Some(s);
                }
            } else {
                let _ = access.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(license)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
        Ok(None)
    }
}

struct DeprecatedSeed;

impl<'de> DeserializeSeed<'de> for DeprecatedSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DeprecatedVisitor)
    }
}

struct DeprecatedVisitor;

impl<'de> Visitor<'de> for DeprecatedVisitor {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a deprecation message string or boolean")
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        Ok(Some(s.to_string()))
    }

    fn visit_string<E>(self, s: String) -> Result<Self::Value, E> {
        Ok(Some(s))
    }

    fn visit_bool<E>(self, b: bool) -> Result<Self::Value, E> {
        if b {
            Ok(Some("deprecated".to_string()))
        } else {
            Ok(None)
        }
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
}

struct EnginesSeed;

impl<'de> DeserializeSeed<'de> for EnginesSeed {
    type Value = (HashMap<String, String>, Option<serde_json::Value>);

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(EnginesVisitor)
    }
}

struct EnginesVisitor;

impl<'de> Visitor<'de> for EnginesVisitor {
    type Value = (HashMap<String, String>, Option<serde_json::Value>);

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("an engines map, array, or string")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = HashMap::new();
        while let Some(k) = access.next_key::<CowStr<'_>>()? {
            if let Some(s) = access.next_value::<OptStringFromStrOrNum>()?.0 {
                if map.is_empty() {
                    map.reserve(access.size_hint().unwrap_or(2));
                }
                map.insert(k.into_owned(), s);
            }
        }
        Ok((map, None))
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        let mut list = Vec::new();
        while let Some(item) = seq.next_element::<serde_json::Value>()? {
            list.push(item);
        }
        Ok((HashMap::new(), Some(serde_json::Value::Array(list))))
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok((HashMap::new(), Some(serde_json::Value::String(s.to_string()))))
    }

    fn visit_string<E>(self, s: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok((HashMap::new(), Some(serde_json::Value::String(s))))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok((HashMap::new(), None))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok((HashMap::new(), None))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok((HashMap::new(), None))
    }
}

struct PlatformListSeed;

impl<'de> DeserializeSeed<'de> for PlatformListSeed {
    type Value = PlatformList;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_platform_list(deserializer)
    }
}

struct DistInfoSeed;

impl<'de> DeserializeSeed<'de> for DistInfoSeed {
    type Value = Option<DistInfo>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_option(DistInfoOptVisitor)
    }
}

struct DistInfoOptVisitor;

impl<'de> Visitor<'de> for DistInfoOptVisitor {
    type Value = Option<DistInfo>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("an optional dist object")
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(DistInfoMapVisitor).map(Some)
    }

    fn visit_map<M>(self, access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        DistInfoMapVisitor.visit_map(access).map(Some)
    }
}

struct DistInfoMapVisitor;

impl<'de> Visitor<'de> for DistInfoMapVisitor {
    type Value = DistInfo;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a dist metadata object")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut tarball = None;
        let mut shasum = None;
        let mut integrity = None;
        let mut signatures = Vec::new();
        let mut attestations = None;

        while let Some(key) = access.next_key::<CowStr<'_>>()? {
            match key.0.as_ref() {
                "tarball" => {
                    tarball = Some(access.next_value::<String>()?);
                }
                "shasum" => {
                    shasum = access.next_value::<Option<String>>()?;
                }
                "integrity" => {
                    integrity = access.next_value::<Option<String>>()?;
                }
                "signatures" => {
                    signatures = access.next_value::<Vec<DistSignature>>()?;
                }
                "attestations" => {
                    attestations = access.next_value::<Option<DistAttestations>>()?;
                }
                _ => {
                    let _ = access.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }

        Ok(DistInfo {
            tarball: tarball.unwrap_or_default(),
            shasum,
            integrity,
            signatures,
            attestations,
        })
    }
}

pub struct VersionSeed<'a> {
    pub mode: PackumentParseMode,
    pub root_name: Option<&'a str>,
    pub version_key: Option<&'a str>,
}

impl<'de, 'a> DeserializeSeed<'de> for VersionSeed<'a> {
    type Value = AbbreviatedVersion;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(VersionVisitor {
            mode: self.mode,
            root_name: self.root_name,
            version_key: self.version_key,
        })
    }
}

struct VersionVisitor<'a> {
    mode: PackumentParseMode,
    root_name: Option<&'a str>,
    version_key: Option<&'a str>,
}

impl<'de, 'a> Visitor<'de> for VersionVisitor<'a> {
    type Value = AbbreviatedVersion;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a package version object")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut dist: Option<DistInfo> = None;
        let mut dependencies: IndexMap<String, String> = IndexMap::new();
        let mut dev_dependencies: IndexMap<String, String> = IndexMap::new();
        let mut peer_dependencies: IndexMap<String, String> = IndexMap::new();
        let mut peer_dependencies_meta: HashMap<String, rnpm_core::manifest::PeerDependencyMeta> =
            HashMap::new();
        let mut optional_dependencies: IndexMap<String, String> = IndexMap::new();
        let mut bundle_deps_raw: Option<RawBundleDeps> = None;
        let mut bundled_deps_raw: Option<RawBundleDeps> = None;
        let mut bin: Option<PackageBin> = None;
        let mut license: Option<String> = None;
        let mut engines: HashMap<String, String> = HashMap::new();
        let mut engines_raw: Option<serde_json::Value> = None;
        let mut os: PlatformList = PlatformList::default();
        let mut cpu: PlatformList = PlatformList::default();
        let mut libc: PlatformList = PlatformList::default();
        let mut has_install_script: bool = false;
        let mut deprecated: Option<String> = None;
        let mut extra: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        while let Some(key) = access.next_key::<CowStr<'_>>()? {
            match key.0.as_ref() {
                "name" => {
                    name = access.next_value::<Option<String>>()?;
                }
                "version" => {
                    version = access.next_value::<Option<String>>()?;
                }
                "dist" => {
                    dist = access.next_value_seed(DistInfoSeed)?;
                }
                "dependencies" => {
                    dependencies = access.next_value_seed(DependencyMapSeed)?;
                }
                "devDependencies" => {
                    dev_dependencies = access.next_value_seed(DependencyMapSeed)?;
                }
                "peerDependencies" => {
                    peer_dependencies = access.next_value_seed(DependencyMapSeed)?;
                }
                "peerDependenciesMeta" => {
                    peer_dependencies_meta = access.next_value_seed(PeerDepsMetaSeed)?;
                }
                "optionalDependencies" => {
                    optional_dependencies = access.next_value_seed(DependencyMapSeed)?;
                }
                "bundleDependencies" => {
                    bundle_deps_raw = Some(access.next_value_seed(BundleDepsSeed)?);
                }
                "bundledDependencies" => {
                    bundled_deps_raw = Some(access.next_value_seed(BundleDepsSeed)?);
                }
                "bin" => {
                    bin = access.next_value_seed(BinSeed)?;
                }
                "license" => {
                    license = access.next_value_seed(LicenseSeed)?;
                }
                "engines" => {
                    let (eng_map, eng_raw) = access.next_value_seed(EnginesSeed)?;
                    engines = eng_map;
                    if eng_raw.is_some() {
                        engines_raw = eng_raw;
                    }
                }
                "os" => {
                    os = access.next_value_seed(PlatformListSeed)?;
                }
                "cpu" => {
                    cpu = access.next_value_seed(PlatformListSeed)?;
                }
                "libc" => {
                    libc = access.next_value_seed(PlatformListSeed)?;
                }
                "hasInstallScript" => {
                    has_install_script = access.next_value::<Option<bool>>()?.unwrap_or(false);
                }
                "deprecated" => {
                    deprecated = access.next_value_seed(DeprecatedSeed)?;
                }
                "scripts" => {
                    let val = access.next_value_seed(FastJsonValueSeed)?;
                    extra.insert(key.into_owned(), val);
                }
                other => {
                    let drop = match self.mode {
                        PackumentParseMode::Install => is_heavy_unused_install_field(other),
                        PackumentParseMode::Full => is_heavy_unused_full_field(other),
                    };
                    if drop {
                        let _ = access.next_value::<serde::de::IgnoredAny>()?;
                    } else {
                        let val = access.next_value_seed(FastJsonValueSeed)?;
                        extra.insert(key.into_owned(), val);
                    }
                }
            }
        }

        // Finalize bundle_dependencies: if boolean true, bundles all dependencies keys.
        let final_bundle_deps = match bundle_deps_raw.or(bundled_deps_raw) {
            Some(RawBundleDeps::All) => dependencies.keys().cloned().collect(),
            Some(RawBundleDeps::List(list)) => list,
            None => Vec::new(),
        };

        // Fallbacks for name and version
        let final_name = name
            .or_else(|| self.root_name.map(str::to_string))
            .unwrap_or_default();
        let final_version = version
            .or_else(|| self.version_key.map(str::to_string))
            .unwrap_or_default();

        Ok(AbbreviatedVersion {
            name: final_name,
            version: final_version,
            dist: dist.unwrap_or_default(),
            dependencies,
            dev_dependencies,
            peer_dependencies,
            peer_dependencies_meta,
            optional_dependencies,
            bundle_dependencies: final_bundle_deps,
            bin,
            license,
            engines,
            engines_raw,
            os,
            cpu,
            libc,
            has_install_script,
            deprecated,
            extra,
        })
    }
}

pub struct VersionsSeed<'a> {
    pub mode: PackumentParseMode,
    pub root_name: Option<&'a str>,
}

impl<'de, 'a> DeserializeSeed<'de> for VersionsSeed<'a> {
    type Value = BTreeMap<String, AbbreviatedVersion>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(VersionsVisitor {
            mode: self.mode,
            root_name: self.root_name,
            validation: None,
        })
    }
}

struct ValidatingVersionsSeed<'a, 'v> {
    mode: PackumentParseMode,
    root_name: Option<&'a str>,
    validation: Option<&'v mut InlineValidationState>,
}

impl<'de, 'a, 'v> DeserializeSeed<'de> for ValidatingVersionsSeed<'a, 'v> {
    type Value = BTreeMap<String, AbbreviatedVersion>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(VersionsVisitor {
            mode: self.mode,
            root_name: self.root_name,
            validation: self.validation,
        })
    }
}

struct VersionsVisitor<'a, 'v> {
    mode: PackumentParseMode,
    root_name: Option<&'a str>,
    validation: Option<&'v mut InlineValidationState>,
}

impl<'de, 'a, 'v> Visitor<'de> for VersionsVisitor<'a, 'v> {
    type Value = BTreeMap<String, AbbreviatedVersion>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a map of package versions without duplicate keys")
    }

    fn visit_map<M>(mut self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = BTreeMap::new();
        while let Some(key) = access.next_key::<CowStr<'_>>()? {
            match map.entry(key.into_owned()) {
                std::collections::btree_map::Entry::Occupied(occ) => {
                    return Err(de::Error::custom(format!(
                        "duplicate version key '{}' found in packument metadata",
                        occ.key()
                    )));
                }
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    let version = access.next_value_seed(VersionSeed {
                        mode: self.mode,
                        root_name: self.root_name,
                        version_key: Some(vacant.key().as_str()),
                    })?;
                    if let (Some(root_name), Some(vs)) =
                        (self.root_name, self.validation.as_deref_mut())
                    {
                        if vs.first_err.is_none() {
                            if let Err(err) = validate_version_inline(
                                root_name,
                                vacant.key().as_str(),
                                &version,
                                &mut vs.verified_origin_prefix,
                            ) {
                                vs.first_err = Some(err);
                            }
                        }
                    }
                    vacant.insert(version);
                }
            }
        }
        Ok(map)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
        Ok(BTreeMap::new())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(BTreeMap::new())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(BTreeMap::new())
    }
}

pub struct DistTagsSeed;

impl<'de> DeserializeSeed<'de> for DistTagsSeed {
    type Value = HashMap<String, String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DistTagsVisitor)
    }
}

struct DistTagsVisitor;

impl<'de> Visitor<'de> for DistTagsVisitor {
    type Value = HashMap<String, String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a map of dist-tags")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = HashMap::new();
        while let Some(k) = access.next_key::<CowStr<'_>>()? {
            if let Some(s) = access.next_value::<OptStringFromStrOrNum>()?.0 {
                if map.is_empty() {
                    map.reserve(access.size_hint().unwrap_or(4));
                }
                map.insert(k.into_owned(), s);
            }
        }
        Ok(map)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
        Ok(HashMap::new())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(HashMap::new())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(HashMap::new())
    }
}

pub struct TimeSeed;

impl<'de> DeserializeSeed<'de> for TimeSeed {
    type Value = BTreeMap<String, String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(TimeVisitor)
    }
}

struct TimeVisitor;

impl<'de> Visitor<'de> for TimeVisitor {
    type Value = BTreeMap<String, String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a map of publish times")
    }

    fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut map = BTreeMap::new();
        while let Some(k) = access.next_key::<CowStr<'_>>()? {
            if let Some(s) = access.next_value::<OptStringOrSkip>()?.0 {
                map.insert(k.into_owned(), s);
            }
        }
        Ok(map)
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while let Some(serde::de::IgnoredAny) = seq.next_element()? {}
        Ok(BTreeMap::new())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(BTreeMap::new())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(BTreeMap::new())
    }
}

pub struct PackageMetadataSeed {
    pub mode: PackumentParseMode,
}

impl<'de> DeserializeSeed<'de> for PackageMetadataSeed {
    type Value = AbbreviatedPackageMetadata;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(PackageMetadataVisitor {
            mode: self.mode,
            validation: None,
        })
    }
}

struct ValidatingPackageMetadataSeed<'v> {
    mode: PackumentParseMode,
    validation: &'v mut InlineValidationState,
}

impl<'de, 'v> DeserializeSeed<'de> for ValidatingPackageMetadataSeed<'v> {
    type Value = AbbreviatedPackageMetadata;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(PackageMetadataVisitor {
            mode: self.mode,
            validation: Some(self.validation),
        })
    }
}

struct PackageMetadataVisitor<'v> {
    mode: PackumentParseMode,
    validation: Option<&'v mut InlineValidationState>,
}

impl<'de, 'v> Visitor<'de> for PackageMetadataVisitor<'v> {
    type Value = AbbreviatedPackageMetadata;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a package metadata packument object")
    }

    fn visit_map<M>(mut self, mut access: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut name: Option<String> = None;
        let mut dist_tags: HashMap<String, String> = HashMap::new();
        let mut modified: Option<String> = None;
        let mut versions: BTreeMap<String, AbbreviatedVersion> = BTreeMap::new();
        let mut time: BTreeMap<String, String> = BTreeMap::new();
        let mut root_name_missing_during_versions = false;
        let mut saw_versions = false;

        while let Some(key) = access.next_key::<CowStr<'_>>()? {
            match key.0.as_ref() {
                "name" => {
                    if saw_versions {
                        if let Some(vs) = self.validation.as_deref_mut() {
                            vs.needs_full_validate = true;
                        }
                    }
                    name = access.next_value::<Option<String>>()?;
                }
                "dist-tags" => {
                    dist_tags = access.next_value_seed(DistTagsSeed)?;
                }
                "modified" => {
                    modified = access.next_value::<Option<String>>()?;
                }
                "versions" => {
                    saw_versions = true;
                    if name.is_none() {
                        root_name_missing_during_versions = true;
                        if let Some(vs) = self.validation.as_deref_mut() {
                            vs.needs_full_validate = true;
                        }
                    }
                    let pass_validation = if name.is_some() {
                        self.validation.as_deref_mut()
                    } else {
                        None
                    };
                    versions = access.next_value_seed(ValidatingVersionsSeed {
                        mode: self.mode,
                        root_name: name.as_deref(),
                        validation: pass_validation,
                    })?;
                }
                "time" => {
                    time = access.next_value_seed(TimeSeed)?;
                }
                _ => {
                    let _ = access.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }

        let pkg_name = name.unwrap_or_default();

        if root_name_missing_during_versions && !pkg_name.is_empty() {
            for ver in versions.values_mut() {
                if ver.name.is_empty() {
                    ver.name = pkg_name.clone();
                }
            }
        }

        Ok(AbbreviatedPackageMetadata {
            name: pkg_name,
            dist_tags,
            modified,
            versions,
            time,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_lists_tolerate_null_entries() {
        let json = r#"{
            "name": "binding", "version": "1.0.0",
            "dist": { "tarball": "https://r/b.tgz" },
            "os": ["win32"], "cpu": ["arm64"], "libc": [null]
        }"#;
        let version: AbbreviatedVersion = serde_json::from_str(json).unwrap();
        assert_eq!(version.os.as_slice(), ["win32"]);
        assert!(version.libc.is_empty());
    }

    #[test]
    fn platform_forms_survive_metadata_cache_roundtrip() {
        let version: AbbreviatedVersion = serde_json::from_value(serde_json::json!({
            "name": "binding", "version": "1.0.0",
            "dist": { "tarball": "https://r/b.tgz" },
            "os": "linux", "cpu": ["x64"], "libc": "glibc"
        }))
        .unwrap();
        let cached = serde_json::to_vec(&version).unwrap();
        let restored: AbbreviatedVersion = serde_json::from_slice(&cached).unwrap();
        let json = serde_json::to_value(restored).unwrap();
        assert_eq!(json["os"], "linux");
        assert_eq!(json["cpu"], serde_json::json!(["x64"]));
        assert_eq!(json["libc"], "glibc");
    }

    #[test]
    fn test_deserialize_abbreviated_metadata() {
        let json = r#"{
            "name": "@scope/example",
            "dist-tags": { "latest": "1.0.0" },
            "modified": "2026-01-01T00:00:00.000Z",
            "versions": {
                "1.0.0": {
                    "name": "@scope/example",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/@scope/example/-/@scope/example-1.0.0.tgz",
                        "shasum": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                        "integrity": "sha512-testintegrity=="
                    },
                    "dependencies": {
                        "dep-a": "^1.0.0"
                    },
                    "bin": "./bin/cli.js",
                    "license": "MIT",
                    "funding": { "type": "github", "url": "https://github.com/sponsors/example" },
                    "libc": ["glibc"],
                    "hasInstallScript": true
                }
            }
        }"#;

        let meta: AbbreviatedPackageMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.name, "@scope/example");
        assert_eq!(meta.dist_tags.get("latest"), Some(&"1.0.0".to_string()));
        let v = meta.versions.get("1.0.0").unwrap();
        assert_eq!(v.version, "1.0.0");
        assert!(v.has_install_script);
        assert_eq!(v.license.as_deref(), Some("MIT"));
        assert_eq!(v.libc.as_slice(), ["glibc"]);
        assert!(v.extra.contains_key("funding"));
        assert_eq!(v.dependencies.get("dep-a"), Some(&"^1.0.0".to_string()));

        let bin_map = v.bin.clone().unwrap().into_map(&v.name);
        assert_eq!(bin_map.get("example"), Some(&"./bin/cli.js".to_string()));
        meta.validate().unwrap();
    }

    #[test]
    fn test_legacy_array_engines_are_tolerated() {
        let json = r#"{
            "name": "legacy-engines",
            "versions": {
                "1.0.0": {
                    "name": "legacy-engines",
                    "version": "1.0.0",
                    "engines": ["node >=0.10.0"],
                    "dist": { "tarball": "https://registry.npmjs.org/legacy-engines/-/legacy-engines-1.0.0.tgz" }
                }
            }
        }"#;
        let meta: AbbreviatedPackageMetadata = serde_json::from_str(json).unwrap();
        assert!(meta.versions["1.0.0"].engines.is_empty());
        meta.validate().unwrap();
    }

    #[test]
    fn test_reject_duplicate_version_keys() {
        let json = r#"{
            "name": "example",
            "versions": {
                "1.0.0": {
                    "name": "example",
                    "version": "1.0.0",
                    "dist": { "tarball": "https://registry.npmjs.org/example/-/example-1.0.0.tgz" }
                },
                "1.0.0": {
                    "name": "example",
                    "version": "1.0.0",
                    "dist": { "tarball": "https://registry.npmjs.org/example/-/example-1.0.0-spoofed.tgz" }
                }
            }
        }"#;

        let res: Result<AbbreviatedPackageMetadata, _> = serde_json::from_str(json);
        assert!(
            res.is_err(),
            "Duplicate version keys must be rejected during deserialization"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("duplicate version key '1.0.0'"),
            "Error message was: {err_msg}"
        );
    }

    #[test]
    fn test_reject_mismatched_version_key() {
        let json = r#"{
            "name": "example",
            "versions": {
                "1.0.1": {
                    "name": "example",
                    "version": "1.0.0",
                    "dist": { "tarball": "https://registry.npmjs.org/example/-/example-1.0.0.tgz" }
                }
            }
        }"#;
        let meta: AbbreviatedPackageMetadata = serde_json::from_str(json).unwrap();
        let err = meta.validate().unwrap_err();
        assert!(err.is_malformed_metadata());
        assert!(err.to_string().contains("does not match version field"));
    }

    #[test]
    fn test_reject_mismatched_package_name() {
        let json = r#"{
            "name": "legit-pkg",
            "versions": {
                "1.0.0": {
                    "name": "malicious-pkg",
                    "version": "1.0.0",
                    "dist": { "tarball": "https://registry.npmjs.org/legit-pkg/-/legit-pkg-1.0.0.tgz" }
                }
            }
        }"#;
        let meta: AbbreviatedPackageMetadata = serde_json::from_str(json).unwrap();
        let err = meta.validate().unwrap_err();
        assert!(err.is_malformed_metadata());
        assert!(err.to_string().contains("does not match packument name"));
    }

    #[test]
    fn test_dangling_dist_tags_are_tolerated_like_npm() {
        let json = r#"{
            "name": "example",
            "dist-tags": { "latest": "9.9.9" },
            "versions": {
                "1.0.0": {
                    "name": "example",
                    "version": "1.0.0",
                    "dist": { "tarball": "https://registry.npmjs.org/example/-/example-1.0.0.tgz" }
                }
            }
        }"#;
        let meta: AbbreviatedPackageMetadata = serde_json::from_str(json).unwrap();
        meta.validate()
            .expect("npm accepts packuments whose dist-tag names a missing version");
    }

    #[test]
    fn test_reject_malicious_tarball_schemes() {
        let schemes = [
            "file:///etc/passwd",
            "data:text/plain;base64,SGVsbG8sIFdvcmxkIQ==",
            "javascript:alert(1)",
            "ftp://files.example.com/tarball.tgz",
        ];

        for scheme_url in schemes {
            let json = format!(
                r#"{{
                "name": "example",
                "versions": {{
                    "1.0.0": {{
                        "name": "example",
                        "version": "1.0.0",
                        "dist": {{ "tarball": "{scheme_url}" }}
                    }}
                }}
            }}"#
            );
            let meta: AbbreviatedPackageMetadata = serde_json::from_str(&json).unwrap();
            let err = meta.validate().unwrap_err();
            assert!(err.is_malformed_metadata());
            assert!(
                err.to_string().contains("forbidden scheme")
                    || err.to_string().contains("malformed tarball URL")
            );
        }
    }

    #[test]
    fn test_reject_crlf_injection() {
        // CR/LF in package name
        let json1 = r#"{
            "name": "example\r\nmalicious",
            "versions": {}
        }"#;
        let meta1: AbbreviatedPackageMetadata = serde_json::from_str(json1).unwrap();
        assert!(meta1.validate().unwrap_err().is_malformed_metadata());

        // CR/LF in dist-tag
        let json2 = r#"{
            "name": "example",
            "dist-tags": { "latest\r\n": "1.0.0" },
            "versions": {}
        }"#;
        let meta2: AbbreviatedPackageMetadata = serde_json::from_str(json2).unwrap();
        assert!(meta2.validate().unwrap_err().is_malformed_metadata());

        // CR/LF in version key
        let json3 = r#"{
            "name": "example",
            "versions": {
                "1.0.0\r\n": {
                    "name": "example",
                    "version": "1.0.0\r\n",
                    "dist": { "tarball": "https://registry.npmjs.org/example/-/example-1.0.0.tgz" }
                }
            }
        }"#;
        let meta3: AbbreviatedPackageMetadata = serde_json::from_str(json3).unwrap();
        assert!(meta3.validate().unwrap_err().is_malformed_metadata());
    }

    #[test]
    fn test_quirky_couchdb_packuments_deserialization() {
        let quirky_json = r#"{
            "name": "quirky-pkg",
            "dist-tags": null,
            "versions": [],
            "time": []
        }"#;
        let meta: AbbreviatedPackageMetadata = serde_json::from_str(quirky_json).unwrap();
        assert_eq!(meta.name, "quirky-pkg");
        assert!(meta.dist_tags.is_empty());
        assert!(meta.versions.is_empty());
        assert!(meta.time.is_empty());

        let quirky_json2 = r#"{
            "name": "quirky-pkg2",
            "dist-tags": [],
            "versions": [],
            "time": null
        }"#;
        let meta2: AbbreviatedPackageMetadata = serde_json::from_str(quirky_json2).unwrap();
        assert!(meta2.dist_tags.is_empty());
        assert!(meta2.versions.is_empty());
        assert!(meta2.time.is_empty());

        let version_json = r#"{
            "name": "quirky-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "quirky-pkg",
                    "version": "1.0.0",
                    "dependencies": [],
                    "devDependencies": null,
                    "optionalDependencies": false,
                    "bin": [],
                    "peerDependenciesMeta": [],
                    "dist": { "tarball": "https://registry.npmjs.org/quirky-pkg/-/quirky-pkg-1.0.0.tgz" }
                },
                "1.0.1": {
                    "name": "quirky-pkg",
                    "version": "1.0.1",
                    "dependencies": { "valid-dep": "^1.0.0", "numeric-dep": 2 },
                    "bin": "cli.js",
                    "dist": { "tarball": "https://registry.npmjs.org/quirky-pkg/-/quirky-pkg-1.0.1.tgz" }
                },
                "1.0.2": {
                    "name": "quirky-pkg",
                    "version": "1.0.2",
                    "bin": ["./bin/tool.js", "bin/runner"],
                    "dist": { "tarball": "https://registry.npmjs.org/quirky-pkg/-/quirky-pkg-1.0.2.tgz" }
                }
            }
        }"#;
        let meta3: AbbreviatedPackageMetadata = serde_json::from_str(version_json).unwrap();
        assert_eq!(meta3.versions.len(), 3);
        let v0 = meta3.versions.get("1.0.0").unwrap();
        assert!(v0.dependencies.is_empty());
        assert!(v0.dev_dependencies.is_empty());
        assert!(v0.optional_dependencies.is_empty());
        assert!(v0.bin.is_none());
        assert!(v0.peer_dependencies_meta.is_empty());

        let v1 = meta3.versions.get("1.0.1").unwrap();
        assert_eq!(v1.dependencies.get("valid-dep").unwrap(), "^1.0.0");
        assert_eq!(v1.dependencies.get("numeric-dep").unwrap(), "2");
        assert_eq!(
            v1.bin.as_ref().unwrap().clone().into_map("quirky-pkg"),
            [("quirky-pkg".to_string(), "cli.js".to_string())].into_iter().collect()
        );

        let v2 = meta3.versions.get("1.0.2").unwrap();
        assert_eq!(
            v2.bin.as_ref().unwrap().clone().into_map("quirky-pkg"),
            [
                ("tool.js".to_string(), "./bin/tool.js".to_string()),
                ("runner".to_string(), "bin/runner".to_string())
            ]
            .into_iter()
            .collect()
        );
    }

    #[test]
    fn test_lean_install_packument_preserves_resolution_and_drops_bloat() {
        let full_doc = r##"{
            "name": "super-pkg",
            "description": "Root description should be ignored without allocating DOM",
            "readme": "Root Readme\nThis is a massive 50KB readme string that should never be allocated in heap",
            "maintainers": [
                { "name": "alice", "email": "alice@example.com" },
                { "name": "bob", "email": "bob@example.com" }
            ],
            "dist-tags": { "latest": "1.0.0" },
            "time": {
                "modified": "2026-02-01T00:00:00.000Z",
                "created": "2026-01-01T00:00:00.000Z",
                "1.0.0": "2026-01-01T12:00:00.000Z"
            },
            "versions": {
                "1.0.0": {
                    "name": "super-pkg",
                    "version": "1.0.0",
                    "description": "Version description to drop",
                    "readme": "Massive version readme string",
                    "maintainers": [{ "name": "alice" }],
                    "contributors": [{ "name": "carol" }],
                    "users": { "fan1": true, "fan2": true },
                    "bugs": { "url": "https://github.com/super/pkg/issues" },
                    "homepage": "https://superpkg.org",
                    "keywords": ["super", "fast", "lean"],
                    "repository": { "type": "git", "url": "https://github.com/super/pkg.git" },
                    "author": "Alice",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/super-pkg/-/super-pkg-1.0.0.tgz",
                        "shasum": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                        "integrity": "sha512-testintegrity==",
                        "signatures": [
                            { "keyid": "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA", "sig": "MEQCIB..." }
                        ]
                    },
                    "bin": ["./bin/cli.js", "bin/daemon"],
                    "engines": { "node": ">=18.0.0" },
                    "os": ["linux", "darwin"],
                    "cpu": ["x64", "arm64"],
                    "libc": ["glibc"],
                    "dependencies": {
                        "dep-a": "^1.0.0",
                        "dep-numeric": 12
                    },
                    "devDependencies": { "dev-dep": "^2.0.0" },
                    "optionalDependencies": { "opt-dep": "^3.0.0" },
                    "peerDependencies": { "peer-dep": "^4.0.0" },
                    "peerDependenciesMeta": {
                        "peer-dep": { "optional": true }
                    },
                    "bundleDependencies": ["dep-a"],
                    "deprecated": "This version is deprecated",
                    "license": "Apache-2.0",
                    "funding": { "type": "github", "url": "https://github.com/sponsors/super" },
                    "hasInstallScript": true,
                    "_hasShrinkwrap": true,
                    "scripts": { "test": "cargo test" }
                }
            }
        }"##;

        let meta = parse_install_packument(full_doc.as_bytes()).unwrap();
        assert_eq!(meta.name, "super-pkg");
        assert_eq!(meta.dist_tags.get("latest"), Some(&"1.0.0".to_string()));
        assert_eq!(
            meta.time.get("1.0.0"),
            Some(&"2026-01-01T12:00:00.000Z".to_string())
        );

        let v = meta.versions.get("1.0.0").unwrap();
        // Preserved resolution and lockfile fields
        assert_eq!(v.name, "super-pkg");
        assert_eq!(v.version, "1.0.0");
        assert_eq!(
            v.dist.tarball,
            "https://registry.npmjs.org/super-pkg/-/super-pkg-1.0.0.tgz"
        );
        assert_eq!(
            v.dist.integrity.as_deref(),
            Some("sha512-testintegrity==")
        );
        assert_eq!(v.dist.signatures.len(), 1);
        assert_eq!(
            v.dist.signatures[0].keyid,
            "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA"
        );

        let bin_map = v.bin.as_ref().unwrap().clone().into_map(&v.name);
        assert_eq!(bin_map.get("cli.js"), Some(&"./bin/cli.js".to_string()));
        assert_eq!(bin_map.get("daemon"), Some(&"bin/daemon".to_string()));

        assert_eq!(v.engines.get("node"), Some(&">=18.0.0".to_string()));
        assert_eq!(v.os.as_slice(), ["linux", "darwin"]);
        assert_eq!(v.cpu.as_slice(), ["x64", "arm64"]);
        assert_eq!(v.libc.as_slice(), ["glibc"]);

        assert_eq!(v.dependencies.get("dep-a"), Some(&"^1.0.0".to_string()));
        assert_eq!(v.dependencies.get("dep-numeric"), Some(&"12".to_string()));
        assert_eq!(v.dev_dependencies.get("dev-dep"), Some(&"^2.0.0".to_string()));
        assert_eq!(v.optional_dependencies.get("opt-dep"), Some(&"^3.0.0".to_string()));
        assert_eq!(v.peer_dependencies.get("peer-dep"), Some(&"^4.0.0".to_string()));
        assert!(v.peer_dependencies_meta.get("peer-dep").unwrap().optional);
        assert_eq!(v.bundle_dependencies, vec!["dep-a"]);

        assert_eq!(v.deprecated.as_deref(), Some("This version is deprecated"));
        assert_eq!(v.license.as_deref(), Some("Apache-2.0"));
        assert!(v.has_install_script);

        // Required extra fields preserved
        assert!(v.extra.contains_key("funding"));
        assert!(v.extra.contains_key("_hasShrinkwrap"));
        assert!(v.extra.contains_key("scripts"));

        // Heavy bloated fields MUST be dropped in install mode
        assert!(!v.extra.contains_key("readme"));
        assert!(!v.extra.contains_key("maintainers"));
        assert!(!v.extra.contains_key("contributors"));
        assert!(!v.extra.contains_key("users"));
        assert!(!v.extra.contains_key("bugs"));
        assert!(!v.extra.contains_key("homepage"));
        assert!(!v.extra.contains_key("keywords"));
        assert!(!v.extra.contains_key("repository"));
        assert!(!v.extra.contains_key("author"));
        assert!(!v.extra.contains_key("description"));
    }

    #[test]
    fn test_install_v1_and_full_json_produce_identical_resolution_fields() {
        let full_doc = r#"{
            "name": "parity-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "readme": "Huge README",
            "versions": {
                "1.0.0": {
                    "name": "parity-pkg",
                    "version": "1.0.0",
                    "readme": "version readme",
                    "maintainers": [{ "name": "foo" }],
                    "dist": {
                        "tarball": "https://registry.npmjs.org/parity-pkg/-/parity-pkg-1.0.0.tgz",
                        "integrity": "sha512-identical=="
                    },
                    "bin": { "cli": "bin/cli.js" },
                    "engines": { "node": ">=16" },
                    "os": ["win32"],
                    "cpu": ["x64"],
                    "libc": ["msvc"],
                    "dependencies": { "dep": "^1.0.0" },
                    "optionalDependencies": { "opt": "1.0.0" },
                    "peerDependencies": { "peer": "*" },
                    "bundleDependencies": ["dep"],
                    "license": "MIT",
                    "funding": "https://sponsor.me",
                    "hasInstallScript": true
                }
            }
        }"#;

        let corgi_doc = r#"{
            "name": "parity-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "parity-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/parity-pkg/-/parity-pkg-1.0.0.tgz",
                        "integrity": "sha512-identical=="
                    },
                    "bin": { "cli": "bin/cli.js" },
                    "engines": { "node": ">=16" },
                    "os": ["win32"],
                    "cpu": ["x64"],
                    "libc": ["msvc"],
                    "dependencies": { "dep": "^1.0.0" },
                    "optionalDependencies": { "opt": "1.0.0" },
                    "peerDependencies": { "peer": "*" },
                    "bundleDependencies": ["dep"],
                    "license": "MIT",
                    "funding": "https://sponsor.me",
                    "hasInstallScript": true
                }
            }
        }"#;

        let full_meta = parse_install_packument(full_doc.as_bytes()).unwrap();
        let corgi_meta = parse_install_packument(corgi_doc.as_bytes()).unwrap();

        assert_eq!(full_meta.name, corgi_meta.name);
        assert_eq!(full_meta.dist_tags, corgi_meta.dist_tags);

        let vf = &full_meta.versions["1.0.0"];
        let vc = &corgi_meta.versions["1.0.0"];

        assert_eq!(vf.name, vc.name);
        assert_eq!(vf.version, vc.version);
        assert_eq!(vf.dist, vc.dist);
        assert_eq!(vf.bin, vc.bin);
        assert_eq!(vf.engines, vc.engines);
        assert_eq!(vf.os, vc.os);
        assert_eq!(vf.cpu, vc.cpu);
        assert_eq!(vf.libc, vc.libc);
        assert_eq!(vf.dependencies, vc.dependencies);
        assert_eq!(vf.optional_dependencies, vc.optional_dependencies);
        assert_eq!(vf.peer_dependencies, vc.peer_dependencies);
        assert_eq!(vf.bundle_dependencies, vc.bundle_dependencies);
        assert_eq!(vf.license, vc.license);
        assert_eq!(vf.has_install_script, vc.has_install_script);
        assert_eq!(vf.extra, vc.extra);
    }

    #[test]
    fn test_full_packument_mode_retains_repository_while_dropping_readme() {
        let full_doc = r#"{
            "name": "full-pkg",
            "readme": "Huge root readme",
            "versions": {
                "1.0.0": {
                    "name": "full-pkg",
                    "version": "1.0.0",
                    "readme": "Huge version readme",
                    "maintainers": [{ "name": "admin" }],
                    "repository": { "type": "git", "url": "https://github.com/full/pkg.git" },
                    "homepage": "https://fullpkg.org",
                    "bugs": { "url": "https://github.com/full/pkg/issues" },
                    "dist": { "tarball": "https://registry.npmjs.org/full-pkg/-/full-pkg-1.0.0.tgz" }
                }
            }
        }"#;

        let meta = parse_full_packument(full_doc.as_bytes()).unwrap();
        let v = &meta.versions["1.0.0"];

        // Retains repository, homepage, bugs for CLI view/repo commands
        assert!(v.extra.contains_key("repository"));
        assert!(v.extra.contains_key("homepage"));
        assert!(v.extra.contains_key("bugs"));

        // Drops bloated readme and maintainers
        assert!(!v.extra.contains_key("readme"));
        assert!(!v.extra.contains_key("maintainers"));
    }

    #[test]
    fn test_bundle_dependencies_boolean_true_bundles_all_dependencies() {
        let json = r#"{
            "name": "bundle-all",
            "versions": {
                "1.0.0": {
                    "name": "bundle-all",
                    "version": "1.0.0",
                    "dependencies": { "dep1": "^1.0", "dep2": "^2.0" },
                    "bundleDependencies": true,
                    "dist": { "tarball": "https://registry.npmjs.org/bundle-all/-/bundle-all-1.0.0.tgz" }
                }
            }
        }"#;

        let meta = parse_install_packument(json.as_bytes()).unwrap();
        let mut bundled = meta.versions["1.0.0"].bundle_dependencies.clone();
        bundled.sort();
        assert_eq!(bundled, vec!["dep1".to_string(), "dep2".to_string()]);
    }

    #[test]
    fn test_negative_zero_parity_with_serde_json() {
        let json = r#"{
            "name": "neg-zero",
            "dist-tags": { "latest": "1.0.0", "neg": -0 },
            "versions": {
                "1.0.0": {
                    "name": "neg-zero",
                    "version": "1.0.0",
                    "dependencies": { "numdep": -0 },
                    "custom": -0,
                    "dist": { "tarball": "https://registry.npmjs.org/neg-zero/-/neg-zero-1.0.0.tgz" }
                }
            }
        }"#;
        let parsed = parse_full_packument(json.as_bytes()).unwrap();
        assert_eq!(parsed.dist_tags.get("neg").map(String::as_str), Some("-0.0"));
        assert_eq!(
            parsed.versions["1.0.0"].dependencies.get("numdep").map(String::as_str),
            Some("-0.0")
        );
        assert_eq!(
            parsed.versions["1.0.0"]
                .extra
                .get("custom")
                .map(ToString::to_string)
                .as_deref(),
            Some("-0.0")
        );
    }

    #[test]
    fn test_dist_info_custom_visitor_edge_cases() {
        let json = r#"{
            "name": "dist-edge",
            "versions": {
                "1.0.0": {
                    "name": "dist-edge",
                    "version": "1.0.0",
                    "dist": null,
                    "scripts": { "build": "tsc" },
                    "readme": "very long readme omitted"
                },
                "1.0.1": {
                    "name": "dist-edge",
                    "version": "1.0.1",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/dist-edge/-/dist-edge-1.0.1.tgz",
                        "shasum": "0123456789abcdef0123456789abcdef01234567",
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                        "fileCount": 12,
                        "unpackedSize": 4096,
                        "signatures": [{ "keyid": "SHA256:abc", "sig": "def" }],
                        "attestations": { "provenance": { "predicateType": "https://slsa.dev/provenance/v1" } }
                    }
                }
            }
        }"#;
        let meta = parse_install_packument(json.as_bytes()).unwrap();
        let v0 = &meta.versions["1.0.0"];
        assert_eq!(v0.dist.tarball, "");
        assert!(v0.extra.contains_key("scripts"));
        assert!(!v0.extra.contains_key("readme"));

        let v1 = &meta.versions["1.0.1"];
        assert_eq!(
            v1.dist.tarball,
            "https://registry.npmjs.org/dist-edge/-/dist-edge-1.0.1.tgz"
        );
        assert_eq!(v1.dist.signatures.len(), 1);
        assert_eq!(
            v1.dist
                .attestations
                .as_ref()
                .and_then(|a| a.provenance.as_ref())
                .and_then(|p| p.predicate_type.as_deref()),
            Some("https://slsa.dev/provenance/v1")
        );
    }

    fn build_large_packument_json(
        prefix_fields: &str,
        suffix_fields: &str,
        num_versions: usize,
    ) -> Vec<u8> {
        let mut s = String::with_capacity(300 * 1024);
        s.push('{');
        s.push_str(prefix_fields);
        s.push_str("\"versions\":{");
        let pad = "a".repeat(512);
        for i in 0..num_versions {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "\"1.0.{i}\":{{\"version\":\"1.0.{i}\",\"description\":\"{pad}\",\"dist\":{{\"tarball\":\"https://registry.npmjs.org/pkg/-/pkg-1.0.{i}.tgz\"}}}}"
            ));
        }
        s.push('}');
        if !suffix_fields.is_empty() {
            s.push(',');
            s.push_str(suffix_fields);
        }
        s.push('}');
        assert!(s.len() >= 256 * 1024);
        s.into_bytes()
    }

    #[test]
    fn test_parallel_packument_rejects_malformed_ignored_field() {
        let invalid_escape = build_large_packument_json(
            "\"name\":\"pkg\",",
            "\"readme\":\"bad \\x escape\"",
            450,
        );
        assert!(
            matches!(parse_install_packument(&invalid_escape), Err(RegistryError::Json(_))),
            "malformed ignored string escape must still be rejected in parallel mode"
        );

        let invalid_number = build_large_packument_json(
            "\"name\":\"pkg\",",
            "\"weirdCount\":1..2e++--",
            450,
        );
        assert!(
            matches!(parse_install_packument(&invalid_number), Err(RegistryError::Json(_))),
            "malformed ignored number must still be rejected in parallel mode"
        );

        let valid = build_large_packument_json(
            "\"name\":\"pkg\",",
            "\"readme\":\"valid text\"",
            450,
        );
        let parsed = parse_install_packument(&valid).unwrap();
        assert_eq!(parsed.name, "pkg");
        assert_eq!(parsed.versions.len(), 450);
    }

    #[test]
    fn test_parallel_packument_duplicate_name_matches_sequential() {
        let dup_name = build_large_packument_json(
            "\"name\":\"pkg-a\",",
            "\"name\":\"pkg-b\"",
            450,
        );
        assert!(
            parse_install_packument(&dup_name).is_err(),
            "duplicate top-level name before and after versions must fail validation identically to sequential parser"
        );
    }

    #[test]
    fn test_parallel_packument_rejects_invalid_utf8_unknown_key() {
        let mut bytes = build_large_packument_json("\"name\":\"pkg\",", "", 450);
        // Pop closing `}` and append a non-UTF-8 top-level key before closing `}`.
        assert_eq!(bytes.pop(), Some(b'}'));
        bytes.extend_from_slice(b",\"bad\xFFkey\":1}");
        assert!(
            matches!(parse_install_packument(&bytes), Err(RegistryError::Json(_))),
            "invalid UTF-8 in unknown top-level key must be rejected identically to sequential parser"
        );
    }
}
