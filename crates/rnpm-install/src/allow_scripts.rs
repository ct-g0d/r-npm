//! npm's allowScripts policy and lifecycle script vetting.
//!
//! * `allowScripts` (package.json) / `allow-scripts` (.npmrc / CLI)
//! * `--strict-allow-scripts` and `--dangerously-allow-all-scripts`
//!   (arborist's script-allowed.js, install-scripts.js, and unreviewed-scripts.js)

use anyhow::{anyhow, Result};
use rnpm_core::manifest::Manifest;
use rnpm_lifecycle::LifecyclePackageNode;
use rnpm_lockfile::{LockfilePackage, LockfileV3};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::{is_git_spec, is_registry_tarball};

/// The effective allowScripts policy plus the strictness flags.
#[derive(Debug, Clone, Default)]
pub struct ScriptPolicy {
    pub entries: Option<Vec<(String, bool)>>,
    pub strict: bool,
    pub allow_all: bool,
    /// Warnings for policy keys npm drops (ranges, dist-tags).
    pub warnings: Vec<String>,
}

pub fn is_exact_version_disjunction(spec: &str) -> bool {
    let parts: Vec<&str> = spec.split("||").map(str::trim).collect();
    !parts.is_empty()
        && parts
            .iter()
            .all(|p| !p.is_empty() && rnpm_core::semver::Version::parse(p).is_ok())
}

/// Split a registry-style key into name and raw spec (`""` for bare names).
pub fn split_name_spec(key: &str) -> (&str, &str) {
    let key = key.trim();
    let search_from = usize::from(key.starts_with('@'));
    match key[search_from..].find('@') {
        Some(i) => (
            key[..search_from + i].trim(),
            key[search_from + i + 1..].trim(),
        ),
        None => (key, ""),
    }
}

pub fn is_path_spec(key: &str) -> bool {
    let key = key.trim();
    let lower = key.to_ascii_lowercase();
    lower.starts_with("file:")
        || lower.starts_with("./")
        || lower.starts_with(".\\")
        || lower.starts_with("../")
        || lower.starts_with("..\\")
        || lower.starts_with('/')
        || lower.starts_with('\\')
        || lower.starts_with('~')
        || (key.len() >= 2 && key.as_bytes()[1] == b':' && key.as_bytes()[0].is_ascii_alphabetic())
}

pub fn clean_file_path(p: &str) -> &str {
    let mut p = p.trim();
    if p.starts_with('/') || p.starts_with('\\') {
        let stripped = p.trim_start_matches(['/', '\\']);
        if stripped.len() >= 2
            && stripped.as_bytes()[1] == b':'
            && stripped.as_bytes()[0].is_ascii_alphabetic()
        {
            p = stripped;
        }
    }
    p
}

pub fn is_range_like(spec: &str) -> bool {
    rnpm_core::semver::Range::parse(spec).is_ok()
}

impl ScriptPolicy {
    /// Resolve the policy like npm's resolve-allow-scripts.js: the root
    /// package.json `allowScripts` wins over the `.npmrc` `allow-scripts`
    /// list; global installs skip package.json.
    pub fn load(project_dir: &Path, config: &rnpm_config::Config, is_global: bool) -> Self {
        let mut policy = ScriptPolicy {
            strict: config.get_bool("strict-allow-scripts").unwrap_or(false),
            allow_all: config
                .get_bool("dangerously-allow-all-scripts")
                .unwrap_or(false),
            ..Default::default()
        };
        let mut pkg_entries = None;
        if !is_global {
            if let Ok(bytes) = std::fs::read(project_dir.join("package.json")) {
                if bytes_contain(&bytes, b"\"allowScripts\"") || bytes_contain(&bytes, b"\\u") {
                    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(clean) {
                        if let Some(obj) = value.get("allowScripts").and_then(|v| v.as_object()) {
                            let entries: Vec<(String, bool)> = obj
                                .iter()
                                .filter_map(|(k, v)| v.as_bool().map(|b| (k.trim().to_string(), b)))
                                .collect();
                            if !entries.is_empty() {
                                pkg_entries = Some(entries);
                            }
                        }
                    }
                }
            }
        }
        let rc_entries = config.get("allow-scripts").and_then(|list| {
            let names: Vec<(String, bool)> = list
                .split([',', '\n', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| (s.to_string(), true))
                .collect();
            (!names.is_empty()).then_some(names)
        });
        let pkg = pkg_entries.and_then(|e| policy.validate(e, "package.json"));
        let rc = rc_entries.and_then(|e| policy.validate(e, ".npmrc"));
        policy.entries = match (pkg, rc) {
            (Some(pkg), Some(_)) => {
                policy.warnings.push(
                    ".npmrc allow-scripts setting is being ignored because package.json declares its own allowScripts field"
                        .into(),
                );
                Some(pkg)
            }
            (Some(pkg), None) => Some(pkg),
            (None, rc) => rc,
        };
        policy
    }

    pub fn validate(
        &mut self,
        entries: Vec<(String, bool)>,
        label: &str,
    ) -> Option<Vec<(String, bool)>> {
        let mut kept = Vec::new();
        for (key, value) in entries {
            let key = key.trim().to_string();
            let lower = key.to_ascii_lowercase();
            let registry_like = !is_path_spec(&key)
                && !is_git_spec(&key)
                && !lower.starts_with("http://")
                && !lower.starts_with("https://");
            if registry_like {
                let (_, spec) = split_name_spec(&key);
                let name_only = spec.is_empty() || spec == "*";
                if !name_only && !spec.to_ascii_lowercase().starts_with("npm:") {
                    if !is_range_like(spec) {
                        self.warnings.push(format!(
                            "{label}: ignoring \"{key}\" — dist-tag specs (@latest, @next, ...) are not allowed; use exact versions joined by \"||\", or the bare package name, instead"
                        ));
                        continue;
                    }
                    if !is_exact_version_disjunction(spec) {
                        self.warnings.push(format!(
                            "{label}: ignoring \"{key}\" — semver ranges (^, ~, >=, <) are not allowed; use exact versions joined by \"||\" instead"
                        ));
                        continue;
                    }
                }
            }
            kept.push((key, value));
        }
        (!kept.is_empty()).then_some(kept)
    }

    /// `Some(true)` allowed, `Some(false)` denied, `None` unreviewed.
    pub fn verdict(&self, node: &ScriptNode<'_>) -> Option<bool> {
        if node.in_bundle {
            return None;
        }
        let entries = self.entries.as_ref()?;
        let mut allow = false;
        let mut deny = false;
        for (key, value) in entries {
            if node.matches(key, !*value) {
                if *value {
                    allow = true;
                } else {
                    deny = true;
                }
            }
        }
        if deny {
            Some(false)
        } else if allow {
            Some(true)
        } else {
            None
        }
    }
}

/// What the policy matcher knows about one installed dependency.
pub struct ScriptNode<'a> {
    pub location: &'a str,
    pub resolved: Option<&'a str>,
    /// Real package name recorded by the lockfile for aliased entries.
    pub lock_name: Option<&'a str>,
    pub in_bundle: bool,
    pub link: bool,
    pub project_dir: &'a Path,
}

pub fn normalize_path(path: &Path) -> String {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path_clean::clean(path));
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.strip_prefix("//?/").unwrap_or(&s).to_string();
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// `host/user/repo` identity plus committish for a git spec.
pub fn git_identity(spec: &str) -> Option<(String, String)> {
    let spec = spec.trim();
    let (body, committish) = spec.split_once('#').unwrap_or((spec, ""));
    let body = body.trim();
    let lower_body = body.to_ascii_lowercase();

    let body_str = if lower_body.starts_with("github:") {
        format!("github.com/{}", &body[7..])
    } else if lower_body.starts_with("gitlab:") {
        format!("gitlab.com/{}", &body[7..])
    } else if lower_body.starts_with("bitbucket:") {
        format!("bitbucket.org/{}", &body[10..])
    } else if lower_body.starts_with("gist:") {
        format!("gist.github.com/{}", &body[5..])
    } else if !spec.starts_with('@')
        && !spec.starts_with('.')
        && !spec.starts_with('/')
        && !spec.starts_with('\\')
        && !spec.starts_with('~')
        && !(spec.len() >= 2 && spec.as_bytes()[1] == b':' && spec.as_bytes()[0].is_ascii_alphabetic())
        && !body.contains(':')
        && body.split_once('/').is_some_and(|(u, r)| {
            !u.is_empty()
                && !r.is_empty()
                && !r.contains('/')
                && !u.chars().any(|c| c.is_whitespace() || c.is_control())
                && !r.chars().any(|c| c.is_whitespace() || c.is_control())
        })
    {
        // GitHub shorthand "user/repo"
        format!("github.com/{body}")
    } else {
        let mut b = body;
        if b.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("git+")) {
            b = &b[4..];
        }
        let lower_b = b.to_ascii_lowercase();
        let mut had_scheme = false;
        for p in ["ssh://", "https://", "http://", "file://", "git://"] {
            if lower_b.starts_with(p) {
                b = &b[p.len()..];
                had_scheme = true;
                break;
            }
        }
        if let Some((user, rest)) = b.split_once('@') {
            if !user.contains('/') {
                b = rest;
            }
        }
        if !had_scheme {
            if let Some((host, path)) = b.split_once(':') {
                if !host.contains('/') && !path.starts_with('/') {
                    format!("{host}/{path}")
                } else {
                    b.to_string()
                }
            } else {
                b.to_string()
            }
        } else {
            b.to_string()
        }
    };

    let mut repo = body_str.trim_end_matches('/').to_ascii_lowercase();
    if repo.ends_with(".git") {
        repo.truncate(repo.len() - 4);
    }
    (!repo.is_empty()).then(|| (repo, committish.to_string()))
}

impl ScriptNode<'_> {
    pub fn is_registry(&self) -> bool {
        !self.link && self.resolved.is_none_or(is_registry_tarball)
    }

    /// Trusted registry identity: from the resolved tarball URL, else the
    /// lockfile/location name with no version.
    pub fn registry_identity(&self) -> Option<(String, Option<String>)> {
        if let Some(resolved) = self.resolved {
            let resolved = resolved.trim();
            if let Some(idx) = resolved.find("/-/") {
                let before = &resolved[..idx];
                let path = before.split_once("://").map(|(_, r)| r).unwrap_or(before);
                let name_part = path.split_once('/').map(|(_, n)| n).unwrap_or("");
                let name = name_part
                    .replace("%2f", "/")
                    .replace("%2F", "/")
                    .replace("%40", "@");
                // The registry path may carry a prefix (e.g. a proxy path);
                // keep the trailing `name` or `@scope/name`.
                let segs: Vec<&str> = name.split('/').filter(|s| !s.is_empty()).collect();
                let name = match segs.as_slice() {
                    [.., scope, n] if scope.starts_with('@') => format!("{scope}/{n}"),
                    [.., n] => (*n).to_string(),
                    [] => String::new(),
                };
                let unscoped = name.rsplit('/').next().unwrap_or(&name);
                let file = resolved[idx + 3..].split(['?', '#']).next().unwrap_or("");
                let version = file
                    .strip_prefix(&format!("{unscoped}-"))
                    .and_then(|v| v.strip_suffix(".tgz"))
                    .map(str::to_string);
                if !name.is_empty() && version.is_some() {
                    return Some((name, version));
                }
            }
        }
        let name = self
            .lock_name
            .map(str::to_string)
            .or_else(|| top_level_or_nested_name(self.location))?;
        Some((name, None))
    }

    pub fn matches(&self, key: &str, fail_closed: bool) -> bool {
        let key = key.trim();
        if is_git_spec(key) {
            let (Some(resolved), Some((key_repo, key_ref))) = (self.resolved, git_identity(key))
            else {
                return false;
            };
            if !is_git_spec(resolved) {
                return false;
            }
            let Some((node_repo, node_ref)) = git_identity(resolved) else {
                return false;
            };
            let ref_matches = if key_ref.is_empty() {
                true
            } else if key_ref.len() >= 7
                && key_ref.chars().all(|c| c.is_ascii_hexdigit())
                && node_ref.chars().all(|c| c.is_ascii_hexdigit())
            {
                node_ref.to_ascii_lowercase().starts_with(&key_ref.to_ascii_lowercase())
            } else {
                node_ref.eq_ignore_ascii_case(&key_ref)
            };
            return key_repo == node_repo && ref_matches;
        }
        let key_lower = key.to_ascii_lowercase();
        if key_lower.starts_with("http://") || key_lower.starts_with("https://") {
            return self.resolved.is_some_and(|r| {
                let r_clean = r.trim();
                r_clean == key || r_clean.eq_ignore_ascii_case(key)
            });
        }
        if is_path_spec(key) {
            let key_path = if key.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:")) {
                &key[5..]
            } else {
                key
            };
            let key_clean = clean_file_path(key_path).replace('\\', "/");
            let key_abs = normalize_path(&self.project_dir.join(key_clean));
            let node_target = self
                .resolved
                .map(|r| {
                    let r = r.trim();
                    let r_path = if r.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:")) {
                        &r[5..]
                    } else {
                        r
                    };
                    clean_file_path(r_path).replace('\\', "/")
                })
                .map(|r| normalize_path(&self.project_dir.join(r)))
                .or_else(|| {
                    Some(normalize_path(&self.project_dir.join(self.location)))
                });
            return node_target.as_deref() == Some(key_abs.as_str());
        }
        let (name, spec) = split_name_spec(key);
        if spec.to_ascii_lowercase().starts_with("npm:") || !self.is_registry() {
            return false;
        }
        let Some((trusted_name, trusted_version)) = self.registry_identity() else {
            return false;
        };
        if trusted_name != name {
            return false;
        }
        if spec.is_empty() || spec == "*" {
            return true;
        }
        match trusted_version {
            None => fail_closed,
            Some(v) => spec.split("||").map(str::trim).any(|want| want == v),
        }
    }
}

pub fn top_level_or_nested_name(location: &str) -> Option<String> {
    let loc = location.replace('\\', "/");
    loc.rsplit_once("node_modules/")
        .map(|(_, n)| n.to_string())
        .filter(|n| !n.is_empty())
}

/// arborist install-scripts.js: the scripts installing this package runs.
pub fn install_scripts(
    manifest: &Manifest,
    disk_path: &Path,
    registry_source: bool,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for event in ["preinstall", "install", "postinstall"] {
        if let Some(body) = manifest.scripts.get(event).filter(|b| !b.is_empty()) {
            out.push((event.to_string(), body.clone()));
        }
    }
    if !registry_source {
        if let Some(body) = manifest.scripts.get("prepare").filter(|b| !b.is_empty()) {
            out.push(("prepare".to_string(), body.clone()));
        }
    }
    let explicit_gate =
        manifest.scripts.contains_key("preinstall") || manifest.scripts.contains_key("install");
    let gyp_disabled = manifest.extra.get("gypfile") == Some(&serde_json::Value::Bool(false));
    if !explicit_gate && !gyp_disabled && disk_path.join("binding.gyp").is_file() {
        out.retain(|(e, _)| e != "install");
        out.insert(
            out.iter()
                .position(|(e, _)| e == "postinstall")
                .unwrap_or(out.len()),
            ("install".to_string(), "node-gyp rebuild".to_string()),
        );
    }
    out
}

pub fn node_for<'a>(
    location: &'a str,
    pkg: Option<&'a LockfilePackage>,
    project_dir: &'a Path,
) -> ScriptNode<'a> {
    ScriptNode {
        location,
        resolved: pkg.and_then(|p| p.resolved.as_deref()),
        lock_name: pkg.and_then(|p| p.name.as_deref()),
        in_bundle: pkg.is_some_and(|p| p.is_in_bundle()),
        link: pkg.is_some_and(|p| p.link == Some(true)),
        project_dir,
    }
}

pub fn label(manifest: &Manifest, location: &str) -> String {
    let name = manifest
        .name
        .clone()
        .or_else(|| top_level_or_nested_name(location))
        .unwrap_or_default();
    match &manifest.version {
        Some(v) if !v.is_empty() => format!("{name}@{v}"),
        _ => name,
    }
}

pub fn describe(scripts: &[(String, String)]) -> String {
    scripts
        .iter()
        .map(|(e, b)| format!("{e}: {b}"))
        .collect::<Vec<_>>()
        .join("; ")
}

pub type UnreviewedPackageScripts = (String, String, Vec<(String, String)>);

pub fn strict_error(mut unreviewed: Vec<UnreviewedPackageScripts>) -> anyhow::Error {
    unreviewed.sort_by(|a, b| a.0.cmp(&b.0));
    let lines = unreviewed
        .iter()
        .map(|(_, l, s)| format!("npm error   {l} ({})", describe(s)))
        .collect::<Vec<_>>()
        .join("\n");
    anyhow!(
        "npm error code ESTRICTALLOWSCRIPTS\nnpm error --strict-allow-scripts: {} package(s) have install scripts not covered by allowScripts:\n{lines}\nnpm error Approve them with `npm install-scripts approve`, deny them with `npm install-scripts deny`, or bypass this check with `--dangerously-allow-all-scripts`.",
        unreviewed.len()
    )
}

/// `--strict-allow-scripts` preflight on the resolved tree, before anything
/// is written (npm's strict-allow-scripts-preflight.js). Registry packages not
/// on disk yet are reported with npm's `(install scripts present)` sentinel.
pub fn strict_preflight(
    lockfile: &LockfileV3,
    base_dir: &Path,
    workspace_paths: &HashSet<String>,
    policy: &ScriptPolicy,
    ignore_scripts: bool,
) -> Result<()> {
    if !policy.strict || policy.allow_all || ignore_scripts {
        return Ok(());
    }
    let norm_ws: HashSet<String> = workspace_paths.iter().map(|p| p.replace('\\', "/")).collect();
    let mut unreviewed = Vec::new();
    for (location, pkg) in &lockfile.packages {
        if location.is_empty() || !location.contains("node_modules/") {
            continue;
        }
        let local_dir = pkg
            .resolved
            .as_deref()
            .and_then(|r| {
                let r = r.trim();
                if r.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:")) {
                    Some(&r[5..])
                } else {
                    None
                }
            })
            .map(|r| base_dir.join(clean_file_path(r)))
            .filter(|d| d.is_dir());
        let dir: PathBuf = if pkg.link == Some(true) {
            match pkg.resolved.as_deref() {
                Some(target) if !norm_ws.contains(&target.replace('\\', "/")) => base_dir.join(clean_file_path(target)),
                _ => continue,
            }
        } else if let Some(local) = local_dir {
            local
        } else {
            base_dir.join(location)
        };
        let ident = node_for(location, Some(pkg), base_dir);
        if ident.in_bundle || policy.verdict(&ident).is_some() {
            continue;
        }
        let manifest = Manifest::from_file_readonly(dir.join("package.json")).ok();
        let mut scripts = manifest
            .as_ref()
            .map(|m| install_scripts(m, &dir, ident.is_registry()))
            .unwrap_or_default();
        if scripts.is_empty() && pkg.has_install_script() {
            scripts.push(("install".into(), "(install scripts present)".into()));
        }
        if scripts.is_empty() {
            continue;
        }
        let label = manifest
            .as_ref()
            .map(|m| label(m, location))
            .unwrap_or_else(|| {
                let name = pkg
                    .name
                    .clone()
                    .or_else(|| top_level_or_nested_name(location))
                    .unwrap_or_default();
                match &pkg.version {
                    Some(v) => format!("{name}@{v}"),
                    None => name,
                }
            });
        unreviewed.push((location.clone(), label, scripts));
    }
    if unreviewed.is_empty() {
        Ok(())
    } else {
        Err(strict_error(unreviewed))
    }
}

/// Drop dependencies whose scripts are denied, and enforce
/// `--strict-allow-scripts` before any script runs.
pub fn apply_script_policy(
    nodes: Vec<LifecyclePackageNode>,
    lockfile: &LockfileV3,
    project_dir: &Path,
    policy: &ScriptPolicy,
) -> Result<Vec<LifecyclePackageNode>> {
    if policy.allow_all {
        return Ok(nodes);
    }
    let mut kept = Vec::new();
    let mut unreviewed = Vec::new();
    for node in nodes {
        let norm_loc = node.package_path.replace('\\', "/");
        let pkg = lockfile.packages.get(&norm_loc).or_else(|| lockfile.packages.get(&node.package_path));
        let ident = node_for(&norm_loc, pkg, project_dir);
        match policy.verdict(&ident) {
            Some(false) => continue,
            Some(true) => kept.push(node),
            None => {
                let scripts = install_scripts(&node.manifest, &node.disk_path, ident.is_registry());
                if policy.strict && !scripts.is_empty() && !ident.in_bundle {
                    unreviewed.push((
                        node.package_path.clone(),
                        label(&node.manifest, &node.package_path),
                        scripts,
                    ));
                }
                kept.push(node);
            }
        }
    }
    if !unreviewed.is_empty() {
        return Err(strict_error(unreviewed));
    }
    Ok(kept)
}

#[inline]
fn bytes_contain(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w == needle)
}

#[inline]
pub(crate) fn may_have_install_scripts(bytes: &[u8], is_registry: bool) -> bool {
    bytes_contain(bytes, b"preinstall")
        || bytes_contain(bytes, b"\"install\"")
        || bytes_contain(bytes, b"postinstall")
        || (!is_registry && bytes_contain(bytes, b"\"prepare\""))
        || bytes_contain(bytes, b"\\u")
}

struct UnreviewedCandidate<'a> {
    location: &'a str,
    dir: PathBuf,
    is_reg: bool,
    reg_id: Option<(String, Option<String>)>,
}

/// The advisory npm prints after reify: installed dependencies with install
/// scripts that the policy neither allows nor denies.
pub fn unreviewed_scripts_warning(
    lockfile: &LockfileV3,
    base_dir: &Path,
    workspace_paths: &HashSet<String>,
    policy: &ScriptPolicy,
    is_global: bool,
) -> Option<String> {
    unreviewed_scripts_warning_with_manifests(
        lockfile,
        base_dir,
        workspace_paths,
        policy,
        is_global,
        None,
    )
}

pub fn unreviewed_scripts_warning_with_manifests(
    lockfile: &LockfileV3,
    base_dir: &Path,
    workspace_paths: &HashSet<String>,
    policy: &ScriptPolicy,
    is_global: bool,
    known_manifests: Option<&std::collections::HashMap<String, Manifest>>,
) -> Option<String> {
    unreviewed_scripts_warning_with_hints(
        lockfile,
        base_dir,
        workspace_paths,
        policy,
        is_global,
        known_manifests,
        None,
    )
}

pub fn unreviewed_scripts_warning_with_hints(
    lockfile: &LockfileV3,
    base_dir: &Path,
    workspace_paths: &HashSet<String>,
    policy: &ScriptPolicy,
    is_global: bool,
    known_manifests: Option<&std::collections::HashMap<String, Manifest>>,
    no_script_locations: Option<&HashSet<String>>,
) -> Option<String> {
    if policy.allow_all {
        return None;
    }
    let norm_ws: HashSet<String> = workspace_paths.iter().map(|p| p.replace('\\', "/")).collect();
    let mut candidates: Vec<UnreviewedCandidate<'_>> = Vec::new();
    for (location, pkg) in &lockfile.packages {
        if location.is_empty() || !location.contains("node_modules/") {
            continue;
        }
        let local_dir = pkg
            .resolved
            .as_deref()
            .and_then(|r| {
                let r = r.trim();
                if r.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:")) {
                    Some(&r[5..])
                } else {
                    None
                }
            })
            .map(|r| base_dir.join(clean_file_path(r)))
            .filter(|d| d.is_dir());
        // A link stands for its target directory; workspaces are skipped.
        let dir: PathBuf = if pkg.link == Some(true) {
            match pkg.resolved.as_deref() {
                Some(target) if !norm_ws.contains(&target.replace('\\', "/")) => base_dir.join(clean_file_path(target)),
                _ => continue,
            }
        } else if let Some(local) = local_dir {
            local
        } else {
            base_dir.join(location)
        };
        let ident = node_for(location, Some(pkg), base_dir);
        if ident.in_bundle
            || no_script_locations.is_some_and(|s| s.contains(location))
            || policy.verdict(&ident).is_some()
        {
            continue;
        }
        let is_reg = ident.is_registry();
        let reg_id = is_reg.then(|| ident.registry_identity()).flatten();
        candidates.push(UnreviewedCandidate {
            location: location.as_str(),
            dir,
            is_reg,
            reg_id,
        });
    }

    if candidates.is_empty() {
        return None;
    }

    let inspect_candidate = |c: &UnreviewedCandidate<'_>| -> Option<(String, String, String)> {
        let format_entry = |manifest: &Manifest, scripts: Vec<(String, String)>| -> Option<(String, String, String)> {
            if scripts.is_empty() {
                return None;
            }
            let (name, version) = c
                .reg_id
                .clone()
                .filter(|_| c.is_reg)
                .map(|(n, v)| (n, v.or_else(|| manifest.version.clone())))
                .unwrap_or_else(|| {
                    (
                        manifest
                            .name
                            .clone()
                            .unwrap_or_else(|| c.location.to_string()),
                        manifest.version.clone(),
                    )
                });
            let ver = version.map(|v| format!("@{v}")).unwrap_or_default();
            Some((
                c.location.to_string(),
                name.clone(),
                format!("  {name}{ver} ({})", describe(&scripts)),
            ))
        };

        if let Some(manifest) = known_manifests.and_then(|m| m.get(c.location)) {
            let scripts = install_scripts(manifest, &c.dir, c.is_reg);
            return format_entry(manifest, scripts);
        }

        let bytes = std::fs::read(c.dir.join("package.json")).ok()?;
        let has_script_keys = may_have_install_scripts(&bytes, c.is_reg);
        if !has_script_keys && !c.dir.join("binding.gyp").is_file() {
            return None;
        }
        let manifest = Manifest::from_slice_readonly(&bytes).ok()?;
        let scripts = install_scripts(&manifest, &c.dir, c.is_reg);
        format_entry(&manifest, scripts)
    };

    let mut matches: Vec<(String, String, String)> = if candidates.len() <= 16 {
        candidates.iter().filter_map(inspect_candidate).collect()
    } else {
        let num_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(16)
            .min(candidates.len());
        let chunk_size = candidates.len().div_ceil(num_threads);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads);
            for chunk in candidates.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    chunk
                        .iter()
                        .filter_map(inspect_candidate)
                        .collect::<Vec<_>>()
                }));
            }
            let mut out = Vec::new();
            for handle in handles {
                if let Ok(part) = handle.join() {
                    out.extend(part);
                }
            }
            out
        })
    };

    if matches.is_empty() {
        return None;
    }
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    let mut found: Vec<(String, String)> = Vec::with_capacity(matches.len());
    let mut names = Vec::with_capacity(matches.len());
    for (loc, name, line) in matches {
        names.push(name);
        found.push((loc, line));
    }
    let count = found.len();
    let noun = if count == 1 {
        "package has"
    } else {
        "packages have"
    };
    let mut lines = vec![format!(
        "{count} {noun} install scripts not yet covered by allowScripts:"
    )];
    lines.extend(found.into_iter().map(|(_, l)| l));
    lines.push(String::new());
    if is_global {
        let list = names.join(",");
        lines.push(format!(
            "Run `npm install -g --allow-scripts={list}` to allow these scripts once, or `npm config set allow-scripts={list} --location=global` to allow them for all global installs."
        ));
    } else {
        lines.push(
            "Run `npm install-scripts ls` to review, or `npm install-scripts approve <pkg>` to allow."
                .into(),
        );
    }
    Some(
        lines
            .iter()
            .map(|l| {
                if l.is_empty() {
                    "npm warn install-scripts".to_string()
                } else {
                    format!("npm warn install-scripts {l}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}
