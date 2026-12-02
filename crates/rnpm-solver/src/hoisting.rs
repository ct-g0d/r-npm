use crate::fast_util::{fast_map_with_capacity, FastMap};
use crate::graph::DependencyGraph;
use rnpm_core::semver::Version;
use rnpm_core::spec::PackageTarget;
use std::cell::RefCell;
use std::sync::Arc;

const MAX_CACHE_ENTRIES: usize = 65536;

pub(crate) type SolverTargetCache = FastMap<String, Option<Arc<PackageTarget>>>;

thread_local! {
    static TARGET_CACHE: RefCell<FastMap<String, Option<Arc<PackageTarget>>>> =
        RefCell::new(fast_map_with_capacity(1024));
    static VERSION_CACHE: RefCell<FastMap<String, Option<Arc<Version>>>> =
        RefCell::new(fast_map_with_capacity(2048));
}

#[inline]
pub(crate) fn cached_target_rc(spec: &str) -> Option<Arc<PackageTarget>> {
    TARGET_CACHE.with(|cache| {
        {
            let map = cache.borrow();
            if let Some(target) = map.get(spec) {
                return target.clone();
            }
        }
        let parsed = PackageTarget::parse(spec).ok().map(Arc::new);
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(spec.to_string(), parsed.clone());
        parsed
    })
}

#[inline]
pub(crate) fn cached_target_with_cache(
    cache: Option<&mut SolverTargetCache>,
    spec: &str,
) -> Option<Arc<PackageTarget>> {
    if let Some(map) = cache {
        if let Some(target) = map.get(spec) {
            return target.clone();
        }
        let parsed = PackageTarget::parse(spec).ok().map(Arc::new);
        if map.len() >= MAX_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(spec.to_string(), parsed.clone());
        parsed
    } else {
        cached_target_rc(spec)
    }
}

#[inline]
pub(crate) fn cached_version_rc(version_str: &str) -> Option<Arc<Version>> {
    VERSION_CACHE.with(|cache| {
        {
            let map = cache.borrow();
            if let Some(v) = map.get(version_str) {
                return v.clone();
            }
        }
        let parsed = Version::parse(version_str).ok().map(Arc::new);
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(version_str.to_string(), parsed.clone());
        parsed
    })
}

/// Cached parser for PackageTarget, avoiding repeated parse calls on identical specs like "^1.0.0".
#[inline]
pub fn cached_parse_package_target(spec: &str) -> Option<PackageTarget> {
    cached_target_rc(spec).map(|rc| (*rc).clone())
}

/// Cached parser for SemVer Version, avoiding repeated parses of package version strings.
#[inline]
pub fn cached_parse_version(version_str: &str) -> Option<Version> {
    cached_version_rc(version_str).map(|rc| (*rc).clone())
}

/// Placement decision made by the deduplication and hoisting engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementDecision {
    /// Reuse an existing node in an ancestor scope (deduplicated).
    Reuse(String),
    /// Place a newly resolved node at the given location in the tree.
    PlaceNew(String),
}

/// npm's `install-strategy` as it affects PlaceDep's target walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlacementStrategy {
    /// Hoist as high as possible (the default).
    #[default]
    Hoisted,
    /// `nested` (`--legacy-bundling`): place under the dependent itself.
    Nested,
    /// `shallow` (`--global-style`): never hoist above a top-level node.
    Shallow,
}

/// A peer provider cannot nest inside a package that itself peers on that name.
/// Follow the peer group up to npm's deepestNestingTarget.
pub fn peer_provider_scope<'a>(graph: &DependencyGraph, owner: &'a str, name: &str) -> &'a str {
    let mut scope = owner.rsplit_once("/node_modules/").map_or("", |(p, _)| p);
    while !scope.is_empty()
        && graph.nodes.get(scope).is_some_and(|node| {
            node.peer_dependencies.contains_key(name)
                && !node.dependencies.contains_key(name)
                && !node.optional_dependencies.contains_key(name)
        })
    {
        scope = scope.rsplit_once("/node_modules/").map_or("", |(p, _)| p);
    }
    scope
}

/// File specs can retain an older spelling in installed metadata and lockfiles.
pub(crate) fn file_target_matches_resolved(target: &std::path::Path, resolved: &str) -> bool {
    matches!(
        PackageTarget::parse(resolved),
        Ok(PackageTarget::File(path)) if path == target
    )
}

/// Checks if a pre-parsed `Version` satisfies a `PackageTarget`, avoiding string conversions and re-parses.
#[inline]
pub(crate) fn parsed_version_satisfies_target(
    v: &Version,
    version_str: Option<&str>,
    target: &PackageTarget,
) -> bool {
    match target {
        PackageTarget::Version(expected) => v == expected,
        PackageTarget::Range(range) => range.satisfies(v),
        PackageTarget::Tag(_) => true,
        PackageTarget::Alias { target, .. } => {
            parsed_version_satisfies_target(v, version_str, target)
        }
        PackageTarget::File(p) => version_str.is_some_and(|vs| {
            let expected = format!("file:{}", rnpm_core::to_posix_path(&p.to_string_lossy()));
            vs == expected
        }),
        PackageTarget::Git {
            url,
            committish,
            subdir,
        } => version_str.is_some_and(|vs| {
            let expected = match (committish, subdir) {
                (Some(c), Some(s)) => format!("{url}#{c}::path:{s}"),
                (Some(c), None) => format!("{url}#{c}"),
                (None, Some(s)) => format!("{url}#path:{s}"),
                (None, None) => url.clone(),
            };
            vs == expected
                || git_target_matches_resolved_with_subdir(
                    url,
                    committish.as_deref(),
                    subdir.as_deref(),
                    vs,
                )
                || (subdir.is_none()
                    && committish
                        .as_ref()
                        .is_some_and(|c| c.trim_start_matches('v') == vs))
        }),
        PackageTarget::Url(u) => version_str.is_some_and(|vs| vs == u.as_str()),
        PackageTarget::Workspace(ws_spec) => {
            let s = ws_spec.trim();
            if s == "*" || s == "^" || s == "~" || s.is_empty() {
                true
            } else if let Some(cached) = cached_target_rc(s) {
                match cached.as_ref() {
                    PackageTarget::Range(range) => range.satisfies(v),
                    PackageTarget::Version(expected) => v == expected,
                    _ => true,
                }
            } else {
                true
            }
        }
    }
}

/// Checks if a version entry (with optional pre-parsed SemVer) satisfies a target constraint.
#[inline]
pub(crate) fn version_entry_satisfies_target(
    version_str: &str,
    parsed: Option<&Version>,
    target: &PackageTarget,
) -> bool {
    if let Some(v) = parsed {
        parsed_version_satisfies_target(v, Some(version_str), target)
    } else {
        version_satisfies_target(version_str, target)
    }
}

/// Checks if an exact version string satisfies a package target specification.
pub fn version_satisfies_target(version_str: &str, target: &PackageTarget) -> bool {
    let Some(v) = cached_version_rc(version_str) else {
        return false;
    };
    parsed_version_satisfies_target(&v, Some(version_str), target)
}

/// Extracts (host, normalized_path) from a git URL.
fn git_url_repo_key(url: &str) -> Option<(String, String)> {
    let clean = url.split('#').next()?.trim();
    let clean = clean.strip_prefix("git+").unwrap_or(clean);
    if let Some(rest) = clean.strip_prefix("github:") {
        let repo = rest.trim_end_matches(".git").trim_matches('/');
        return Some(("github.com".to_string(), repo.to_string()));
    }
    if let Some(rest) = clean.strip_prefix("gitlab:") {
        let repo = rest.trim_end_matches(".git").trim_matches('/');
        return Some(("gitlab.com".to_string(), repo.to_string()));
    }
    if let Some(rest) = clean.strip_prefix("bitbucket:") {
        let repo = rest.trim_end_matches(".git").trim_matches('/');
        return Some(("bitbucket.org".to_string(), repo.to_string()));
    }
    if let Some(rest) = clean.strip_prefix("gist:") {
        let repo = rest.trim_end_matches(".git").trim_matches('/');
        return Some(("gist.github.com".to_string(), repo.to_string()));
    }

    let (has_authority, mut clean) = if let Some(rest) = clean
        .strip_prefix("ssh://")
        .or_else(|| clean.strip_prefix("https://"))
        .or_else(|| clean.strip_prefix("http://"))
        .or_else(|| clean.strip_prefix("file://"))
        .or_else(|| clean.strip_prefix("git://"))
    {
        (true, rest)
    } else {
        (false, clean)
    };

    // Strip userinfo (e.g. git@, user:pass@, token@) from authority portion
    if let Some(at_pos) = clean.find('@') {
        let auth_end = if has_authority {
            clean.find('/')
        } else {
            clean.find([':', '/'])
        };
        if auth_end.is_none_or(|end| at_pos < end) {
            clean = &clean[at_pos + 1..];
        }
    }

    let (host, path) = if has_authority {
        clean.split_once('/')?
    } else if let Some((h, p)) = clean.split_once(':') {
        (h, p)
    } else if let Some((h, p)) = clean.split_once('/') {
        (h, p)
    } else {
        return None;
    };
    let path = path.trim_end_matches(".git").trim_matches('/');
    Some((host.to_lowercase(), path.to_string()))
}

/// Checks if two git URLs point to the same repository.
pub fn git_urls_match_repo(url_a: &str, url_b: &str) -> bool {
    let a_clean = url_a.split('#').next().unwrap_or(url_a).trim();
    let b_clean = url_b.split('#').next().unwrap_or(url_b).trim();
    if a_clean == b_clean {
        return true;
    }
    match (git_url_repo_key(a_clean), git_url_repo_key(b_clean)) {
        (Some(key_a), Some(key_b)) => key_a == key_b,
        _ => {
            let norm = |s: &str| {
                s.strip_prefix("git+")
                    .unwrap_or(s)
                    .strip_prefix("file://")
                    .unwrap_or(s)
                    .replace('\\', "/")
                    .trim_end_matches(".git")
                    .trim_matches('/')
                    .to_lowercase()
            };
            norm(a_clean) == norm(b_clean)
        }
    }
}

#[inline]
fn norm_git_subdir(s: &str) -> &str {
    s.trim().trim_start_matches("./").trim_matches('/')
}

#[inline]
pub(crate) fn is_git_hex_hash(s: &str, min_len: usize) -> bool {
    s.len() >= min_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks if a resolved git URL matches a target Git specification (including `#path:` subdir).
pub fn git_target_matches_resolved_with_subdir(
    target_url: &str,
    committish: Option<&str>,
    subdir: Option<&str>,
    resolved: &str,
) -> bool {
    if !git_urls_match_repo(target_url, resolved) {
        return false;
    }

    let (resolved_commit, resolved_subdir) = resolved
        .split_once('#')
        .map(|(_, frag)| rnpm_core::spec::parse_git_fragment(frag))
        .unwrap_or((None, None));

    let expected_sub = subdir.map(norm_git_subdir).filter(|s| !s.is_empty());
    let actual_sub = resolved_subdir
        .as_deref()
        .map(norm_git_subdir)
        .filter(|s| !s.is_empty());
    if expected_sub != actual_sub {
        return false;
    }

    let Some(c) = committish.map(str::trim).filter(|c| !c.is_empty()) else {
        return true;
    };
    let Some(rc) = resolved_commit.as_deref().map(str::trim).filter(|r| !r.is_empty()) else {
        return false;
    };
    if rc == c {
        return true;
    }

    // Only allow prefix matching when both refs are hexadecimal commit hashes.
    if is_git_hex_hash(c, 4) && is_git_hex_hash(rc, 4) {
        return (rc.len() >= c.len() && rc[..c.len()].eq_ignore_ascii_case(c))
            || (c.len() >= rc.len() && c[..rc.len()].eq_ignore_ascii_case(rc));
    }

    false
}

/// Checks if a resolved git URL matches a target Git specification.
pub fn git_target_matches_resolved(
    target_url: &str,
    committish: Option<&str>,
    resolved: &str,
) -> bool {
    let target_sub = target_url
        .split_once('#')
        .and_then(|(_, frag)| rnpm_core::spec::parse_git_fragment(frag).1);
    git_target_matches_resolved_with_subdir(target_url, committish, target_sub.as_deref(), resolved)
}

/// Fast check if raw node identity/version fields satisfy a target constraint.
#[inline]
pub(crate) fn node_fields_satisfy_target(
    name: &str,
    version: &str,
    parsed_version: Option<&Version>,
    resolved: Option<&str>,
    target: &PackageTarget,
) -> bool {
    match target {
        PackageTarget::Url(u) => {
            return resolved == Some(u.as_str());
        }
        PackageTarget::File(p) => {
            return resolved.is_some_and(|res| file_target_matches_resolved(p, res));
        }
        PackageTarget::Git {
            url,
            committish,
            subdir,
        } => {
            return resolved.is_some_and(|r| {
                git_target_matches_resolved_with_subdir(
                    url,
                    committish.as_deref(),
                    subdir.as_deref(),
                    r,
                )
            });
        }
        _ => {}
    }

    if let Some(parsed) = parsed_version {
        return match target {
            PackageTarget::Alias {
                name: alias_name,
                target,
            } => {
                name == *alias_name
                    && node_fields_satisfy_target(name, version, parsed_version, resolved, target)
            }
            _ => parsed_version_satisfies_target(parsed, Some(version), target),
        };
    }

    if let Some(parsed) = cached_version_rc(version) {
        match target {
            PackageTarget::Alias {
                name: alias_name,
                target,
            } => {
                name == *alias_name
                    && node_fields_satisfy_target(
                        name,
                        version,
                        Some(&parsed),
                        resolved,
                        target,
                    )
            }
            _ => parsed_version_satisfies_target(&parsed, Some(version), target),
        }
    } else {
        version_satisfies_target(version, target)
    }
}

/// Fast check if a node satisfies target constraint, leveraging cached parsed_version.
#[inline]
pub fn node_satisfies_target(node: &crate::graph::Node, target: &PackageTarget) -> bool {
    node_fields_satisfy_target(
        &node.name,
        &node.version,
        node.parsed_version.as_ref(),
        node.resolved.as_deref(),
        target,
    )
}

/// Returns the next ancestor scope in the node_modules directory hierarchy,
/// walking from `scope` towards the project root `""`.
///
/// For packages nested under node_modules (e.g. `packages/a/node_modules/b` or `node_modules/a/node_modules/b`),
/// the ancestor is the enclosing package scope (`packages/a` or `node_modules/a`).
/// For packages directly under root node_modules (e.g. `node_modules/a` or `node_modules/@scope/a`),
/// the ancestor is `""` (the root).
/// For workspace packages (e.g. `packages/parent/nested`), the ancestor is the parent
/// directory `packages/parent`, then `packages`, then `""`.
/// Returns `None` once `scope` is already the root `""`.
#[inline]
pub fn parent_scope(scope: &str) -> Option<&str> {
    if scope.is_empty() {
        return None;
    }
    if let Some(idx) = scope.rfind("/node_modules/") {
        Some(&scope[..idx])
    } else if scope.starts_with("node_modules/") {
        Some("")
    } else if let Some(idx) = scope.rfind('/') {
        Some(&scope[..idx])
    } else {
        Some("")
    }
}

/// Returns an iterator over ancestor scopes starting from `from_scope` up to and including root `""`.
#[inline]
pub fn iter_ancestor_scopes(from_scope: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(from_scope), |&s| parent_scope(s))
}

/// Determines the tree placement for a dependency according to npm/Arborist hoisting rules:
/// 1. Top-Level Hoisting: Try to place at root `node_modules/<install_name>`.
/// 2. Deduplication: If already occupied by a compatible version, reuse the existing node.
/// 3. Intermediate Hoisting: If root is occupied by an incompatible version, hoist/deduplicate to
///    an intermediate ancestor scope if valid and unshadowed.
/// 4. Conflict Nesting: If all ancestor scopes are blocked by conflicts, nest at
///    `<parent_location>/node_modules/<install_name>`.
pub fn determine_placement(
    graph: &DependencyGraph,
    parent_location: &str,
    install_name: &str,
    package_name: &str,
    target: &PackageTarget,
) -> PlacementDecision {
    determine_placement_with_peers(
        graph,
        parent_location,
        install_name,
        package_name,
        target,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
        None,
        None,
        None,
        true,
        PlacementStrategy::Hoisted,
    )
}

/// Determines placement while preserving peer visibility. A candidate scope
/// that already exposes an incompatible peer must not claim the package: npm
/// nests the package so its parent or a nearer scope can provide the peer.
pub fn determine_placement_with_peers(
    graph: &DependencyGraph,
    parent_location: &str,
    install_name: &str,
    package_name: &str,
    target: &PackageTarget,
    dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies_meta: &std::collections::BTreeMap<
        String,
        rnpm_core::manifest::PeerDependencyMeta,
    >,
    resolved_version: Option<&str>,
    resolved: Option<&str>,
    integrity: Option<&str>,
    placing_peer: bool,
    strategy: PlacementStrategy,
) -> PlacementDecision {
    let resolved_parsed = resolved_version.and_then(cached_version_rc);
    determine_placement_with_peers_parsed(
        graph,
        parent_location,
        install_name,
        package_name,
        target,
        dependencies,
        peer_dependencies,
        peer_dependencies_meta,
        resolved_version,
        resolved_parsed.as_deref(),
        resolved,
        integrity,
        placing_peer,
        strategy,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn determine_placement_with_peers_parsed(
    graph: &DependencyGraph,
    parent_location: &str,
    install_name: &str,
    package_name: &str,
    target: &PackageTarget,
    dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies_meta: &std::collections::BTreeMap<
        String,
        rnpm_core::manifest::PeerDependencyMeta,
    >,
    resolved_version: Option<&str>,
    resolved_parsed: Option<&Version>,
    resolved: Option<&str>,
    integrity: Option<&str>,
    placing_peer: bool,
    strategy: PlacementStrategy,
) -> PlacementDecision {
    determine_placement_with_peers_cached(
        graph,
        parent_location,
        install_name,
        package_name,
        target,
        dependencies,
        peer_dependencies,
        peer_dependencies_meta,
        resolved_version,
        resolved_parsed,
        resolved,
        integrity,
        placing_peer,
        strategy,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn determine_placement_with_peers_cached(
    graph: &DependencyGraph,
    parent_location: &str,
    install_name: &str,
    package_name: &str,
    target: &PackageTarget,
    dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies_meta: &std::collections::BTreeMap<
        String,
        rnpm_core::manifest::PeerDependencyMeta,
    >,
    resolved_version: Option<&str>,
    resolved_parsed: Option<&Version>,
    resolved: Option<&str>,
    integrity: Option<&str>,
    placing_peer: bool,
    strategy: PlacementStrategy,
    mut target_cache: Option<&mut SolverTargetCache>,
) -> PlacementDecision {
    let reuse_peer_set = |existing: &crate::graph::Node,
                          location: &str,
                          cache: &mut Option<&mut SolverTargetCache>| {
        // CanPlaceDep checks dep.matches(current) before checking candidate
        // peers. A matching installed node keeps its attached peer context;
        // the incoming candidate's virtual overrides must not force a copy.
        let same_package = if let (Some(a), Some(b)) = (integrity, existing.integrity.as_deref()) {
            a == b
        } else if let (Some(a), Some(b)) = (resolved, existing.resolved.as_deref()) {
            a == b
        } else {
            resolved_version == Some(existing.version.as_str())
        };
        same_package
            || !candidate_peer_conflict(
                graph,
                location,
                parent_location,
                dependencies,
                peer_dependencies,
                peer_dependencies_meta,
                placing_peer,
                cache.as_deref_mut(),
            )
    };

    // If parent is root (""), location is directly under root
    if parent_location.is_empty() {
        return with_scoped_path("", install_name, |root_loc| {
            if let Some(existing) = graph.nodes.get(root_loc) {
                if existing.name == package_name
                    && node_satisfies_target(existing, target)
                    && reuse_peer_set(existing, root_loc, &mut target_cache)
                {
                    return PlacementDecision::Reuse(root_loc.to_owned());
                }
            }
            PlacementDecision::PlaceNew(root_loc.to_owned())
        });
    }

    // PlaceDep leaves an edge alone when its nearest visible node already
    // satisfies it; nested placement then stops at the dependent itself.
    if strategy == PlacementStrategy::Nested {
        if let Some(existing) = find_visible_node(graph, parent_location, install_name) {
            if existing.name == package_name
                && node_satisfies_target(existing, target)
                && reuse_peer_set(existing, &existing.location, &mut target_cache)
            {
                return PlacementDecision::Reuse(existing.location.clone());
            }
        }
        return with_scoped_path(parent_location, install_name, |nested_loc| {
            PlacementDecision::PlaceNew(nested_loc.to_owned())
        });
    }

    // Check once via install index whether any nested `<scope>/node_modules/<install_name>`
    // can possibly exist anywhere in the graph.
    let may_have_nested = !graph.has_install_index()
        || graph.nodes_for_install(install_name).is_some_and(|locs| {
            let min_nested_len = 14 + install_name.len();
            locs.iter()
                .any(|l| l.len() > min_nested_len && l.contains("/node_modules/"))
        });

    let root_existing: Option<&crate::graph::Node> =
        with_scoped_path("", install_name, |root_loc| graph.nodes.get(root_loc));
    let first_parent = parent_scope(parent_location);
    let has_intermediate_ancestors = first_parent.is_some_and(|p| !p.is_empty());

    // Fast Path A: no nested node for `install_name` exists anywhere in the graph.
    // Neither shadowing nor intermediate/parent occupancy can exist.
    if !may_have_nested {
        if let Some(existing) = root_existing {
            if existing.name == package_name
                && node_satisfies_target(existing, target)
                && reuse_peer_set(existing, &existing.location, &mut target_cache)
            {
                return PlacementDecision::Reuse(existing.location.clone());
            }
        } else if strategy != PlacementStrategy::Shallow {
            if let Some(decision) = with_scoped_path("", install_name, |root_loc| {
                (!candidate_peer_conflict(
                    graph,
                    root_loc,
                    parent_location,
                    dependencies,
                    peer_dependencies,
                    peer_dependencies_meta,
                    placing_peer,
                    target_cache.as_deref_mut(),
                ))
                .then(|| PlacementDecision::PlaceNew(root_loc.to_owned()))
            }) {
                return decision;
            }
        }

        if has_intermediate_ancestors {
            let mut stack_ancestors = [""; 16];
            let mut stack_len = 0usize;
            let mut overflow_ancestors: Vec<&str> = Vec::new();
            let mut curr = parent_location;
            while let Some(next) = parent_scope(curr) {
                if next.is_empty() {
                    break;
                }
                if next.contains("/node_modules/")
                    || next.starts_with("node_modules/")
                    || graph.nodes.contains_key(next)
                {
                    if stack_len < 16 && overflow_ancestors.is_empty() {
                        stack_ancestors[stack_len] = next;
                        stack_len += 1;
                    } else {
                        if overflow_ancestors.is_empty() {
                            overflow_ancestors.extend_from_slice(&stack_ancestors[..stack_len]);
                        }
                        overflow_ancestors.push(next);
                    }
                }
                curr = next;
            }
            let ancestor_slice = if overflow_ancestors.is_empty() {
                &stack_ancestors[..stack_len]
            } else {
                overflow_ancestors.as_slice()
            };
            for &ancestor in ancestor_slice.iter().rev() {
                if let Some(decision) = with_scoped_path(ancestor, install_name, |cand_loc| {
                    (!candidate_peer_conflict(
                        graph,
                        cand_loc,
                        parent_location,
                        dependencies,
                        peer_dependencies,
                        peer_dependencies_meta,
                        placing_peer,
                        target_cache.as_deref_mut(),
                    ) && !candidate_shadows_ancestor_dep_cached(
                        graph,
                        ancestor,
                        install_name,
                        package_name,
                        target,
                        resolved_version,
                        resolved_parsed,
                        target_cache.as_deref_mut(),
                    ) && !candidate_shadows_descendant_dep_parsed_with_cache(
                        graph,
                        ancestor,
                        install_name,
                        resolved_version,
                        resolved_parsed,
                        target_cache.as_deref_mut(),
                    ))
                    .then(|| PlacementDecision::PlaceNew(cand_loc.to_owned()))
                }) {
                    return decision;
                }
            }
        }

        return with_scoped_path(parent_location, install_name, |cand_loc| {
            PlacementDecision::PlaceNew(cand_loc.to_owned())
        });
    }

    // Fast Path B: nested nodes exist, but `parent_location` is directly under root (no intermediate ancestors).
    // Look up `parent_location/node_modules/<install_name>` at most once and reuse it for both Attempt 1 and Attempt 3.
    if !has_intermediate_ancestors {
        let parent_occ = with_scoped_path(parent_location, install_name, |loc| {
            graph.nodes.get(loc)
        });
        let parent_occ_sat = parent_occ.map(|n| node_satisfies_target(n, target));
        let root_shadowed = parent_occ_sat == Some(false);

        if !root_shadowed {
            if let Some(existing) = root_existing {
                if existing.name == package_name
                    && node_satisfies_target(existing, target)
                    && reuse_peer_set(existing, &existing.location, &mut target_cache)
                {
                    return PlacementDecision::Reuse(existing.location.clone());
                }
            } else if strategy != PlacementStrategy::Shallow {
                if let Some(decision) = with_scoped_path("", install_name, |root_loc| {
                    (!candidate_peer_conflict(
                        graph,
                        root_loc,
                        parent_location,
                        dependencies,
                        peer_dependencies,
                        peer_dependencies_meta,
                        placing_peer,
                        target_cache.as_deref_mut(),
                    ))
                    .then(|| PlacementDecision::PlaceNew(root_loc.to_owned()))
                }) {
                    return decision;
                }
            }
        }

        if let Some(existing) = parent_occ {
            if existing.name == package_name && parent_occ_sat == Some(true) {
                return PlacementDecision::Reuse(existing.location.clone());
            }
        }
        return with_scoped_path(parent_location, install_name, |cand_loc| {
            PlacementDecision::PlaceNew(cand_loc.to_owned())
        });
    }

    // General Path: nested nodes exist AND `parent_location` has intermediate ancestor scopes.
    // Fuse shadow detection, ancestor collection, and occupancy caching into a single bottom-up pass.
    let parent_occ = with_scoped_path(parent_location, install_name, |loc| {
        graph.nodes.get(loc)
    });
    let parent_occ_sat = parent_occ.map(|n| node_satisfies_target(n, target));
    let mut first_occ: Option<bool> = parent_occ_sat;
    let mut unshadowed_len: Option<usize> = if parent_occ_sat == Some(false) {
        Some(0)
    } else {
        None
    };

    let mut stack_ancestors: [(&str, Option<Option<&crate::graph::Node>>); 16] = [("", None); 16];
    let mut stack_len = 0usize;
    let mut overflow_ancestors: Vec<(&str, Option<Option<&crate::graph::Node>>)> = Vec::new();
    let mut curr = parent_location;
    while let Some(next) = parent_scope(curr) {
        if next.is_empty() || first_occ == Some(false) {
            break;
        }
        let is_valid_anc = next.contains("/node_modules/")
            || next.starts_with("node_modules/")
            || graph.nodes.contains_key(next);
        let cached_occ = if first_occ.is_none() {
            let occ = with_scoped_path(next, install_name, |loc| graph.nodes.get(loc));
            if let Some(node) = occ {
                let sat = node_satisfies_target(node, target);
                first_occ = Some(sat);
                if !sat {
                    let cur_len = if overflow_ancestors.is_empty() {
                        stack_len
                    } else {
                        overflow_ancestors.len()
                    };
                    unshadowed_len = Some(cur_len);
                }
            }
            Some(occ)
        } else {
            None
        };
        if first_occ != Some(false) && is_valid_anc {
            if stack_len < 16 && overflow_ancestors.is_empty() {
                stack_ancestors[stack_len] = (next, cached_occ);
                stack_len += 1;
            } else {
                if overflow_ancestors.is_empty() {
                    overflow_ancestors.extend_from_slice(&stack_ancestors[..stack_len]);
                }
                overflow_ancestors.push((next, cached_occ));
            }
        }
        curr = next;
    }

    let root_shadowed = first_occ == Some(false);

    // Attempt 1: Check root node_modules
    if !root_shadowed {
        if let Some(existing) = root_existing {
            if existing.name == package_name
                && node_satisfies_target(existing, target)
                && reuse_peer_set(existing, &existing.location, &mut target_cache)
            {
                return PlacementDecision::Reuse(existing.location.clone());
            }
        } else if strategy != PlacementStrategy::Shallow {
            if let Some(decision) = with_scoped_path("", install_name, |root_loc| {
                (!candidate_peer_conflict(
                    graph,
                    root_loc,
                    parent_location,
                    dependencies,
                    peer_dependencies,
                    peer_dependencies_meta,
                    placing_peer,
                    target_cache.as_deref_mut(),
                ))
                .then(|| PlacementDecision::PlaceNew(root_loc.to_owned()))
            }) {
                return decision;
            }
        }
    }

    // Attempt 2: Check unshadowed intermediate ancestor scopes from root towards parent
    let ancestor_slice = if overflow_ancestors.is_empty() {
        &stack_ancestors[..stack_len]
    } else {
        overflow_ancestors.as_slice()
    };
    let limit = unshadowed_len.unwrap_or(ancestor_slice.len());
    for &(ancestor, cached_occ) in ancestor_slice[..limit].iter().rev() {
        let mut found: Option<PlacementDecision> = None;
        with_scoped_path(ancestor, install_name, |cand_loc| {
            let existing = match cached_occ {
                Some(occ) => occ,
                None => graph.nodes.get(cand_loc),
            };
            if let Some(existing) = existing {
                if existing.name == package_name
                    && node_satisfies_target(existing, target)
                    && reuse_peer_set(existing, cand_loc, &mut target_cache)
                {
                    found = Some(PlacementDecision::Reuse(cand_loc.to_owned()));
                }
            } else if !candidate_peer_conflict(
                graph,
                cand_loc,
                parent_location,
                dependencies,
                peer_dependencies,
                peer_dependencies_meta,
                placing_peer,
                target_cache.as_deref_mut(),
            ) && !candidate_shadows_ancestor_dep_cached(
                graph,
                ancestor,
                install_name,
                package_name,
                target,
                resolved_version,
                resolved_parsed,
                target_cache.as_deref_mut(),
            ) && !candidate_shadows_descendant_dep_parsed_with_cache(
                graph,
                ancestor,
                install_name,
                resolved_version,
                resolved_parsed,
                target_cache.as_deref_mut(),
            ) {
                found = Some(PlacementDecision::PlaceNew(cand_loc.to_owned()));
            }
        });
        if let Some(decision) = found {
            return decision;
        }
    }

    // Attempt 3: Conflict nesting under parent (reusing cached parent_occ)
    if let Some(existing) = parent_occ {
        if existing.name == package_name && parent_occ_sat == Some(true) {
            return PlacementDecision::Reuse(existing.location.clone());
        }
    }
    with_scoped_path(parent_location, install_name, |cand_loc| {
        PlacementDecision::PlaceNew(cand_loc.to_owned())
    })
}

#[cfg(test)]
fn candidate_shadows_ancestor_dep(
    graph: &DependencyGraph,
    ancestor: &str,
    install_name: &str,
    package_name: &str,
    target: &PackageTarget,
    resolved_version: Option<&str>,
    resolved_parsed: Option<&Version>,
) -> bool {
    candidate_shadows_ancestor_dep_cached(
        graph,
        ancestor,
        install_name,
        package_name,
        target,
        resolved_version,
        resolved_parsed,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn candidate_shadows_ancestor_dep_cached(
    graph: &DependencyGraph,
    ancestor: &str,
    install_name: &str,
    package_name: &str,
    target: &PackageTarget,
    resolved_version: Option<&str>,
    resolved_parsed: Option<&Version>,
    target_cache: Option<&mut SolverTargetCache>,
) -> bool {
    let Some(ancestor_node) = graph.nodes.get(ancestor) else {
        return false;
    };
    let is_top = ancestor.is_empty()
        || !ancestor
            .split(['/', '\\'])
            .any(|segment| segment == "node_modules");
    let dep_spec = ancestor_node
        .dependencies
        .get(install_name)
        .or_else(|| ancestor_node.dependencies.get(package_name))
        .or_else(|| ancestor_node.optional_dependencies.get(install_name))
        .or_else(|| ancestor_node.optional_dependencies.get(package_name))
        .or_else(|| {
            if is_top {
                ancestor_node
                    .dev_dependencies
                    .get(install_name)
                    .or_else(|| ancestor_node.dev_dependencies.get(package_name))
            } else {
                None
            }
        })
        .or_else(|| ancestor_node.peer_dependencies.get(install_name))
        .or_else(|| ancestor_node.peer_dependencies.get(package_name));

    let Some(spec) = dep_spec else {
        return false;
    };

    if let Some(req_target) = cached_target_with_cache(target_cache, spec) {
        if let Some(version) = resolved_version {
            return !version_entry_satisfies_target(version, resolved_parsed, &req_target);
        }
        if let Some(visible) = find_visible_peer_node(graph, ancestor, install_name, package_name) {
            if node_satisfies_target(visible, &req_target)
                && !node_satisfies_target(visible, target)
            {
                return true;
            }
        }
        match target {
            PackageTarget::Version(v) => {
                if !parsed_version_satisfies_target(v, None, &req_target) {
                    return true;
                }
            }
            PackageTarget::Range(range) => {
                if let Some(v) = cached_version_rc(&range.raw) {
                    if !parsed_version_satisfies_target(&v, Some(&range.raw), &req_target) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

#[inline]
fn is_in_scope_subtree(loc: &str, scope: &str) -> bool {
    if loc == scope {
        return false;
    }
    if scope.is_empty() {
        loc.starts_with("node_modules/")
    } else {
        if !loc.starts_with(scope) {
            return false;
        }
        let rest = &loc.as_bytes()[scope.len()..];
        if rest.first() != Some(&b'/') {
            return false;
        }
        if rest.starts_with(b"/node_modules/") {
            return true;
        }
        iter_ancestor_scopes(loc).any(|s| s == scope)
    }
}

#[cfg(test)]
fn candidate_shadows_descendant_dep(
    graph: &DependencyGraph,
    scope: &str,
    install_name: &str,
    resolved_version: Option<&str>,
) -> bool {
    let parsed = resolved_version.and_then(cached_version_rc);
    candidate_shadows_descendant_dep_parsed(
        graph,
        scope,
        install_name,
        resolved_version,
        parsed.as_deref(),
    )
}

// CanPlaceDep.checkCanPlaceNoCurrent: introducing a node in an empty slot
// must not intercept a valid descendant edge that currently resolves above
// this scope. Otherwise a later sibling silently breaks an earlier branch.
#[cfg(test)]
fn candidate_shadows_descendant_dep_parsed(
    graph: &DependencyGraph,
    scope: &str,
    install_name: &str,
    resolved_version: Option<&str>,
    resolved_parsed: Option<&Version>,
) -> bool {
    candidate_shadows_descendant_dep_parsed_with_cache(
        graph,
        scope,
        install_name,
        resolved_version,
        resolved_parsed,
        None,
    )
}

fn candidate_shadows_descendant_dep_parsed_with_cache(
    graph: &DependencyGraph,
    scope: &str,
    install_name: &str,
    resolved_version: Option<&str>,
    resolved_parsed: Option<&Version>,
    mut target_cache: Option<&mut SolverTargetCache>,
) -> bool {
    let Some(version) = resolved_version else {
        return false;
    };
    // Arborist attaches edgesOut when a node enters the tree, before that
    // node's turn in depsQueue. Our graph.edges only contains processed
    // tasks, so also inspect pending edges from the manifest.
    #[inline]
    fn check_node_ref(
        graph: &DependencyGraph,
        scope: &str,
        install_name: &str,
        version: &str,
        resolved_parsed: Option<&Version>,
        node: &crate::graph::Node,
        target_cache: &mut Option<&mut SolverTargetCache>,
    ) -> bool {
        let Some(spec) = node
            .optional_dependencies
            .get(install_name)
            .or_else(|| node.dependencies.get(install_name))
            .or_else(|| node.peer_dependencies.get(install_name))
        else {
            return false;
        };
        let Some(target) = cached_target_with_cache(target_cache.as_deref_mut(), spec) else {
            return false;
        };
        // Fast exit: if the candidate satisfies this descendant's constraint, it cannot shadow incompatibly.
        if version_entry_satisfies_target(version, resolved_parsed, &target) {
            return false;
        }
        find_visible_node(graph, &node.location, install_name).is_some_and(|current| {
            !is_in_scope_subtree(&current.location, scope)
                && node_satisfies_target(current, &target)
        })
    }

    #[inline]
    fn check_edge(
        graph: &DependencyGraph,
        scope: &str,
        install_name: &str,
        version: &str,
        resolved_parsed: Option<&Version>,
        edge: &crate::graph::DependencyEdge,
        target_cache: &mut Option<&mut SolverTargetCache>,
    ) -> bool {
        if edge.install_name != install_name
            || !is_in_scope_subtree(&edge.from_location, scope)
            || is_in_scope_subtree(&edge.to_location, scope)
        {
            return false;
        }
        let Some(target) = cached_target_with_cache(target_cache.as_deref_mut(), &edge.spec)
        else {
            return false;
        };
        if version_entry_satisfies_target(version, resolved_parsed, &target) {
            return false;
        }
        graph
            .nodes
            .get(&edge.to_location)
            .is_some_and(|current| node_satisfies_target(current, &target))
    }

    let has_dep_index = graph.has_dep_index();
    let has_edge_index = graph.has_edge_install_index();
    let rel_nodes = if has_dep_index {
        graph.nodes_for_dep(install_name)
    } else {
        None
    };
    let rel_edges = if has_edge_index {
        graph.edges_for_install(install_name)
    } else {
        None
    };
    let has_rel_nodes = !has_dep_index || !rel_nodes.is_none_or(<[String]>::is_empty);
    let has_rel_edges = !has_edge_index || !rel_edges.is_none_or(<[usize]>::is_empty);
    if !has_rel_nodes && !has_rel_edges {
        return false;
    }

    // For non-root scopes when `install_name` has many dependents across the whole tree,
    // walk only `scope`'s subtree via BTreeMap range instead of scanning unrelated nodes/edges.
    if !scope.is_empty()
        && graph.has_outgoing_index()
        && (rel_nodes.map_or(0, <[String]>::len) > 32
            || rel_edges.map_or(0, <[usize]>::len) > 32)
    {
        let mut check_subtree_entry = |loc: &str, node: &crate::graph::Node| -> bool {
            if !is_in_scope_subtree(loc, scope) {
                return false;
            }
            if has_rel_nodes
                && check_node_ref(
                    graph,
                    scope,
                    install_name,
                    version,
                    resolved_parsed,
                    node,
                    &mut target_cache,
                )
            {
                return true;
            }
            if has_rel_edges {
                if let Some(out_indices) = graph.outgoing_edges_for(loc) {
                    for &idx in out_indices {
                        if let Some(edge) = graph.edges.get(idx) {
                            if check_edge(
                                graph,
                                scope,
                                install_name,
                                version,
                                resolved_parsed,
                                edge,
                                &mut target_cache,
                            ) {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        };

        if scope.len() < 256 {
            let mut sb = [0u8; 256];
            let mut zb = [0u8; 256];
            let n = scope.len();
            sb[..n].copy_from_slice(scope.as_bytes());
            sb[n] = b'/';
            zb[..n].copy_from_slice(scope.as_bytes());
            zb[n] = b'0';
            // SAFETY: `scope`, `'/'`, and `'0'` are valid UTF-8.
            let scope_slash = unsafe { std::str::from_utf8_unchecked(&sb[..n + 1]) };
            let scope_zero = unsafe { std::str::from_utf8_unchecked(&zb[..n + 1]) };
            for (loc, node) in graph.nodes.range::<str, _>((
                std::ops::Bound::Included(scope_slash),
                std::ops::Bound::Excluded(scope_zero),
            )) {
                if check_subtree_entry(loc, node) {
                    return true;
                }
            }
        } else {
            let mut scope_slash = String::with_capacity(scope.len() + 1);
            scope_slash.push_str(scope);
            scope_slash.push('/');
            let mut scope_zero = String::with_capacity(scope.len() + 1);
            scope_zero.push_str(scope);
            scope_zero.push('0');
            for (loc, node) in graph.nodes.range::<str, _>((
                std::ops::Bound::Included(scope_slash.as_str()),
                std::ops::Bound::Excluded(scope_zero.as_str()),
            )) {
                if check_subtree_entry(loc, node) {
                    return true;
                }
            }
        }
        return false;
    }

    if has_dep_index {
        if let Some(relevant) = rel_nodes {
            for loc in relevant {
                if !is_in_scope_subtree(loc, scope) {
                    continue;
                }
                if let Some(node) = graph.nodes.get(loc) {
                    if check_node_ref(
                        graph,
                        scope,
                        install_name,
                        version,
                        resolved_parsed,
                        node,
                        &mut target_cache,
                    ) {
                        return true;
                    }
                }
            }
        }
    } else {
        for node in graph.nodes.values() {
            if is_in_scope_subtree(&node.location, scope)
                && check_node_ref(
                    graph,
                    scope,
                    install_name,
                    version,
                    resolved_parsed,
                    node,
                    &mut target_cache,
                )
            {
                return true;
            }
        }
    }

    if has_edge_index {
        if let Some(relevant_edges) = rel_edges {
            for &idx in relevant_edges {
                if let Some(edge) = graph.edges.get(idx) {
                    if check_edge(
                        graph,
                        scope,
                        install_name,
                        version,
                        resolved_parsed,
                        edge,
                        &mut target_cache,
                    ) {
                        return true;
                    }
                }
            }
            false
        } else {
            false
        }
    } else {
        for edge in &graph.edges {
            if check_edge(
                graph,
                scope,
                install_name,
                version,
                resolved_parsed,
                edge,
                &mut target_cache,
            ) {
                return true;
            }
        }
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn candidate_peer_conflict(
    graph: &DependencyGraph,
    candidate_location: &str,
    parent_location: &str,
    dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies_meta: &std::collections::BTreeMap<
        String,
        rnpm_core::manifest::PeerDependencyMeta,
    >,
    placing_peer: bool,
    mut target_cache: Option<&mut SolverTargetCache>,
) -> bool {
    if peer_dependencies.is_empty() {
        return false;
    }
    peer_dependencies.iter().any(|(peer_name, peer_spec)| {
        let is_dep = !dependencies.is_empty() && dependencies.contains_key(peer_name);
        let optional = !peer_dependencies_meta.is_empty()
            && peer_dependencies_meta
                .get(peer_name)
                .is_some_and(|meta| meta.optional);
        if is_dep && (placing_peer || optional) {
            return false;
        }
        let Some(existing) =
            find_visible_peer_node(graph, candidate_location, peer_name, peer_name)
        else {
            return false;
        };
        let Some(target) = cached_target_with_cache(target_cache.as_deref_mut(), peer_spec)
        else {
            return false;
        };
        if node_satisfies_target(existing, &target) {
            return false;
        }

        if !placing_peer && !optional {
            return true;
        }
        if is_dep {
            return false;
        }
        // Optional peers constrain placement when an incompatible visible
        // version exists. Required peers retain the existing conflict
        // diagnostics and resolution path.
        if optional {
            return !root_provider_replaceable_cached(
                graph,
                existing,
                peer_name,
                peer_spec,
                target_cache.as_deref_mut(),
            );
        }

        // For required peers: if parent scope has a satisfying peer visible,
        // or if parent declares a direct dependency on the peer package,
        // do not hoist to candidate_location where the visible peer is incompatible.
        if !parent_location.is_empty() {
            if let Some(parent_peer) =
                find_visible_peer_node(graph, parent_location, peer_name, peer_name)
            {
                if node_satisfies_target(parent_peer, &target) {
                    return true;
                }
            }
            if let Some(parent_node) = graph.nodes.get(parent_location) {
                if parent_node.dependencies.contains_key(peer_name) {
                    return true;
                }
            }
        }

        false
    })
}

#[cfg(test)]
fn candidate_has_incompatible_peer(
    graph: &DependencyGraph,
    candidate_location: &str,
    parent_location: &str,
    dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies: &std::collections::BTreeMap<String, String>,
    peer_dependencies_meta: &std::collections::BTreeMap<
        String,
        rnpm_core::manifest::PeerDependencyMeta,
    >,
) -> bool {
    candidate_peer_conflict(
        graph,
        candidate_location,
        parent_location,
        dependencies,
        peer_dependencies,
        peer_dependencies_meta,
        true,
        None,
    )
}

/// can-place-dep: a top-level provider can be REPLACEd by a pinned version when
/// every edge into it accepts that version (Node#canReplace). The replacement
/// happens when the optional peer edge is resolved.
pub fn root_provider_replaceable(
    graph: &DependencyGraph,
    existing: &crate::graph::Node,
    peer_name: &str,
    peer_spec: &str,
) -> bool {
    root_provider_replaceable_cached(graph, existing, peer_name, peer_spec, None)
}

pub(crate) fn root_provider_replaceable_cached(
    graph: &DependencyGraph,
    existing: &crate::graph::Node,
    peer_name: &str,
    peer_spec: &str,
    target_cache: Option<&mut SolverTargetCache>,
) -> bool {
    if existing.location.len() != 13 + peer_name.len()
        || !existing.location.starts_with("node_modules/")
        || &existing.location[13..] != peer_name
    {
        return false;
    }
    let Some(version) = cached_version_rc(peer_spec) else {
        return false;
    };
    provider_accepts_parsed_version_cached(
        graph,
        &existing.location,
        peer_spec.trim(),
        Some(version.as_ref()),
        target_cache,
    )
}

/// Every edge into `location` accepts `version` in place of the current node,
/// and there is at least one.
pub fn provider_accepts_version(graph: &DependencyGraph, location: &str, version: &str) -> bool {
    let parsed = cached_version_rc(version);
    provider_accepts_parsed_version_cached(graph, location, version, parsed.as_deref(), None)
}

pub(crate) fn provider_accepts_version_cached(
    graph: &DependencyGraph,
    location: &str,
    version: &str,
    parsed_version: Option<&Version>,
    target_cache: Option<&mut SolverTargetCache>,
) -> bool {
    if parsed_version.is_some() {
        provider_accepts_parsed_version_cached(
            graph,
            location,
            version,
            parsed_version,
            target_cache,
        )
    } else {
        let parsed = cached_version_rc(version);
        provider_accepts_parsed_version_cached(
            graph,
            location,
            version,
            parsed.as_deref(),
            target_cache,
        )
    }
}

fn provider_accepts_parsed_version_cached(
    graph: &DependencyGraph,
    location: &str,
    version: &str,
    parsed_version: Option<&Version>,
    mut target_cache: Option<&mut SolverTargetCache>,
) -> bool {
    let Some(existing) = graph.nodes.get(location) else {
        return false;
    };
    let matches_replacement = |target: &PackageTarget| -> bool {
        let mut curr = target;
        loop {
            match curr {
                PackageTarget::Url(_) | PackageTarget::File(_) | PackageTarget::Git { .. } => {
                    return false;
                }
                PackageTarget::Alias { name, target } => {
                    if existing.name != *name {
                        return false;
                    }
                    curr = target.as_ref();
                }
                _ => {
                    return version_entry_satisfies_target(version, parsed_version, curr);
                }
            }
        }
    };
    // A provider whose placing edge is not recorded yet (a late optional peer
    // activated while it is being placed) has dependents this cannot see.
    if graph.has_incoming_index() {
        let Some(incoming) = graph.incoming_edges_for(location) else {
            return false;
        };
        if incoming.is_empty() {
            return false;
        }
        for &idx in incoming {
            let Some(edge) = graph.edges.get(idx) else {
                return false;
            };
            let ok = cached_target_with_cache(target_cache.as_deref_mut(), &edge.spec)
                .is_some_and(|target| matches_replacement(&target));
            if !ok {
                return false;
            }
        }
        true
    } else {
        let mut saw_any = false;
        for edge in &graph.edges {
            if edge.to_location != location {
                continue;
            }
            saw_any = true;
            let ok = cached_target_with_cache(target_cache.as_deref_mut(), &edge.spec)
                .is_some_and(|target| matches_replacement(&target));
            if !ok {
                return false;
            }
        }
        saw_any
    }
}

/// Checks if any intermediate scope between `from_scope` and `to_ancestor` has a node for `install_name`
/// that does NOT satisfy `target`.
#[cfg(test)]
fn is_shadowed_by_incompatible_between(
    graph: &DependencyGraph,
    from_scope: &str,
    to_ancestor: &str,
    install_name: &str,
    target: &PackageTarget,
) -> bool {
    if graph.has_install_index() {
        let Some(locs) = graph.nodes_for_install(install_name) else {
            return false;
        };
        if locs.len() <= 32 {
            let suffix_len = 14 + install_name.len();
            let any_potential_intermediate = locs.iter().any(|loc| {
                if loc.len() <= suffix_len {
                    return false;
                }
                let Some((scope, leaf)) = loc.rsplit_once("/node_modules/") else {
                    return false;
                };
                leaf == install_name
                    && !scope.is_empty()
                    && scope != to_ancestor
                    && (from_scope == scope
                        || (from_scope.len() > scope.len()
                            && from_scope.starts_with(scope)
                            && from_scope.as_bytes()[scope.len()] == b'/'))
            });
            if !any_potential_intermediate {
                return false;
            }
        }
    }
    let mut current = from_scope;
    while !current.is_empty() && current != to_ancestor {
        let matched = with_scoped_path(current, install_name, |cand| {
            graph
                .nodes
                .get(cand)
                .map(|node| !node_satisfies_target(node, target))
        });
        if let Some(shadowed) = matched {
            return shadowed;
        }
        current = match parent_scope(current) {
            Some(p) => p,
            None => break,
        };
    }
    false
}

#[inline]
pub(crate) fn with_scoped_path<R>(scope: &str, install_name: &str, f: impl FnOnce(&str) -> R) -> R {
    let need = if scope.is_empty() {
        13 + install_name.len()
    } else {
        scope.len() + 14 + install_name.len()
    };
    if need <= 256 {
        let mut buf = [0u8; 256];
        let mut pos;
        if !scope.is_empty() {
            let sb = scope.as_bytes();
            buf[..sb.len()].copy_from_slice(sb);
            pos = sb.len();
            buf[pos..pos + 14].copy_from_slice(b"/node_modules/");
            pos += 14;
        } else {
            buf[..13].copy_from_slice(b"node_modules/");
            pos = 13;
        }
        let ib = install_name.as_bytes();
        buf[pos..pos + ib.len()].copy_from_slice(ib);
        // SAFETY: `scope`, `install_name`, and literals are valid UTF-8.
        let s = unsafe { std::str::from_utf8_unchecked(&buf[..need]) };
        f(s)
    } else {
        let mut s = String::with_capacity(need);
        if !scope.is_empty() {
            s.push_str(scope);
            s.push_str("/node_modules/");
        } else {
            s.push_str("node_modules/");
        }
        s.push_str(install_name);
        f(&s)
    }
}

/// Helper check if a node matches either `install_name` or physical `name`.
#[inline]
pub fn node_matches_peer_name(
    node: &crate::graph::Node,
    install_name: &str,
    package_name: &str,
) -> bool {
    node.name == package_name
        || node.install_name == install_name
        || node.name == install_name
        || node.install_name == package_name
}

/// Finds the closest visible node for a peer requirement matching either its `install_name`
/// OR its physical `package_name` (e.g. for aliased packages `install_name != package_name`).
pub fn find_visible_peer_node<'a>(
    graph: &'a DependencyGraph,
    from_location: &str,
    install_name: &str,
    package_name: &str,
) -> Option<&'a crate::graph::Node> {
    if graph.has_install_index() {
        let by_install = graph.nodes_for_install(install_name);
        if package_name == install_name {
            let locs = by_install?;
            if locs.is_empty() {
                return None;
            }
            if locs.len() == 1 {
                let only_loc = &locs[0];
                if let Some(leaf) = only_loc.strip_prefix("node_modules/") {
                    if !leaf.contains("/node_modules/") && leaf == install_name {
                        let node = graph.nodes.get(only_loc)?;
                        return node_matches_peer_name(node, install_name, package_name)
                            .then_some(node);
                    }
                }
                if let Some((scope, leaf)) = only_loc.rsplit_once("/node_modules/") {
                    if leaf == install_name {
                        if from_location == scope || is_in_scope_subtree(from_location, scope) {
                            let node = graph.nodes.get(only_loc)?;
                            return node_matches_peer_name(node, install_name, package_name)
                                .then_some(node);
                        }
                        return None;
                    }
                }
            }
        } else {
            let by_pkg = graph.nodes_for_install(package_name);
            if by_install.is_none_or(<[String]>::is_empty)
                && by_pkg.is_none_or(<[String]>::is_empty)
            {
                return None;
            }
        }
    }

    let mut current = from_location;
    let same_name = package_name == install_name;

    while !current.is_empty() {
        // 1. Direct check: <current>/node_modules/<install_name>
        if let Some(node) = with_scoped_path(current, install_name, |cand| {
            graph
                .nodes
                .get(cand)
                .filter(|node| node_matches_peer_name(node, install_name, package_name))
        }) {
            return Some(node);
        }

        // 2. Direct check: <current>/node_modules/<package_name>
        if !same_name {
            if let Some(node) = with_scoped_path(current, package_name, |cand| {
                graph
                    .nodes
                    .get(cand)
                    .filter(|node| node_matches_peer_name(node, install_name, package_name))
            }) {
                return Some(node);
            }
        }

        // Ascend one directory level in node_modules hierarchy
        current = match parent_scope(current) {
            Some(p) if !p.is_empty() => p,
            _ => break,
        };
    }

    // Finally, check root scope ("")
    // 1. Direct check by install_name
    if let Some(node) = with_scoped_path("", install_name, |cand| {
        graph
            .nodes
            .get(cand)
            .filter(|node| node_matches_peer_name(node, install_name, package_name))
    }) {
        return Some(node);
    }

    // 2. Direct check by package_name
    if !same_name {
        if let Some(node) = with_scoped_path("", package_name, |cand| {
            graph
                .nodes
                .get(cand)
                .filter(|node| node_matches_peer_name(node, install_name, package_name))
        }) {
            return Some(node);
        }
    }

    None
}

/// Finds the closest visible node for `install_name` starting from `from_location`
/// and walking up the `node_modules` hierarchy to root.
pub fn find_visible_node<'a>(
    graph: &'a DependencyGraph,
    from_location: &str,
    install_name: &str,
) -> Option<&'a crate::graph::Node> {
    find_visible_peer_node(graph, from_location, install_name, install_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::Node;
    use rnpm_core::semver::Range;

    fn make_test_node(location: &str, name: &str, version: &str) -> Node {
        Node {
            location: location.to_string(),
            install_name: name.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn test_hoisting_vacant_root() {
        let graph = DependencyGraph::new();
        let target = PackageTarget::Range(Range::parse("^1.0.0").unwrap());

        let decision = determine_placement(&graph, "node_modules/A", "B", "B", &target);
        assert_eq!(
            decision,
            PlacementDecision::PlaceNew("node_modules/B".to_string())
        );
    }

    #[test]
    fn test_deduplication_compatible_root() {
        let mut graph = DependencyGraph::new();
        graph.nodes.insert(
            "node_modules/B".to_string(),
            make_test_node("node_modules/B", "B", "1.2.0"),
        );

        let target = PackageTarget::Range(Range::parse("^1.0.0").unwrap());
        let decision = determine_placement(&graph, "node_modules/A", "B", "B", &target);
        assert_eq!(
            decision,
            PlacementDecision::Reuse("node_modules/B".to_string())
        );
    }

    #[test]
    fn test_conflict_nesting() {
        let mut graph = DependencyGraph::new();
        // Root has B@1.2.0
        graph.nodes.insert(
            "node_modules/B".to_string(),
            make_test_node("node_modules/B", "B", "1.2.0"),
        );

        // Dependent requires B@^2.0.0
        let target = PackageTarget::Range(Range::parse("^2.0.0").unwrap());
        let decision = determine_placement(&graph, "node_modules/A", "B", "B", &target);
        assert_eq!(
            decision,
            PlacementDecision::PlaceNew("node_modules/A/node_modules/B".to_string())
        );
    }

    #[test]
    fn test_find_visible_node() {
        let mut graph = DependencyGraph::new();
        // Root node_modules/react
        graph.nodes.insert(
            "node_modules/react".to_string(),
            make_test_node("node_modules/react", "react", "18.2.0"),
        );
        // Nested node_modules/nested-lib/node_modules/local-dep
        graph.nodes.insert(
            "node_modules/nested-lib/node_modules/local-dep".to_string(),
            make_test_node(
                "node_modules/nested-lib/node_modules/local-dep",
                "local-dep",
                "1.0.0",
            ),
        );

        // From root: can see react
        let vis1 = find_visible_node(&graph, "", "react");
        assert!(vis1.is_some());
        assert_eq!(vis1.unwrap().version, "18.2.0");

        // From nested-lib: can see react from ancestor root
        let vis2 = find_visible_node(&graph, "node_modules/nested-lib", "react");
        assert!(vis2.is_some());
        assert_eq!(vis2.unwrap().version, "18.2.0");

        // From nested-lib: can see local-dep under itself
        let vis3 = find_visible_node(&graph, "node_modules/nested-lib", "local-dep");
        assert!(vis3.is_some());
        assert_eq!(
            vis3.unwrap().location,
            "node_modules/nested-lib/node_modules/local-dep"
        );

        // From root: CANNOT see nested-lib's local-dep
        let vis4 = find_visible_node(&graph, "", "local-dep");
        assert!(vis4.is_none());
    }

    #[test]
    fn test_find_visible_peer_node_aliased() {
        let mut graph = DependencyGraph::new();
        // Package installed with alias: install_name="my-react", name="react"
        let mut aliased_node = make_test_node("node_modules/my-react", "react", "18.2.0");
        aliased_node.install_name = "my-react".to_string();
        graph
            .nodes
            .insert("node_modules/my-react".to_string(), aliased_node);

        // Nested consumer: node_modules/react-redux
        graph.nodes.insert(
            "node_modules/react-redux".to_string(),
            make_test_node("node_modules/react-redux", "react-redux", "8.0.0"),
        );

        // 1. A peer on "react" resolves by folder name, like arborist: the
        //    "my-react" alias folder does not satisfy it.
        let found_by_pkg_name =
            find_visible_peer_node(&graph, "node_modules/react-redux", "react", "react");
        assert!(found_by_pkg_name.is_none());

        // 2. Peer requirement asking for alias name "my-react"
        let found_by_alias =
            find_visible_peer_node(&graph, "node_modules/react-redux", "my-react", "my-react");
        assert!(found_by_alias.is_some());
        assert_eq!(found_by_alias.unwrap().location, "node_modules/my-react");
    }

    #[test]
    fn test_candidate_peer_satisfied_by_direct_dependency() {
        let mut graph = DependencyGraph::new();
        // Visible at root is peer-pkg@1.0.0 (incompatible with ^2.0.0)
        graph.nodes.insert(
            "node_modules/peer-pkg".to_string(),
            make_test_node("node_modules/peer-pkg", "peer-pkg", "1.0.0"),
        );

        let mut direct_deps = std::collections::BTreeMap::new();
        direct_deps.insert("peer-pkg".to_string(), "^2.0.0".to_string());
        let mut peer_deps = std::collections::BTreeMap::new();
        peer_deps.insert("peer-pkg".to_string(), "^2.0.0".to_string());
        let mut peer_meta = std::collections::BTreeMap::new();
        peer_meta.insert(
            "peer-pkg".to_string(),
            rnpm_core::manifest::PeerDependencyMeta { optional: true },
        );

        // When package declares peer-pkg in its own direct dependencies,
        // it satisfies the peer itself, so candidate_has_incompatible_peer must be false
        let has_conflict = candidate_has_incompatible_peer(
            &graph,
            "node_modules/my-pkg",
            "",
            &direct_deps,
            &peer_deps,
            &peer_meta,
        );
        assert!(!has_conflict);

        // Without direct dependency providing it, candidate_has_incompatible_peer is true
        let empty_deps = std::collections::BTreeMap::new();
        let has_conflict_without = candidate_has_incompatible_peer(
            &graph,
            "node_modules/my-pkg",
            "",
            &empty_deps,
            &peer_deps,
            &peer_meta,
        );
        assert!(has_conflict_without);
    }

    #[test]
    fn file_target_reuses_equivalent_relative_resolution() {
        let mut node = make_test_node("node_modules/test", "test", "1.0.0");
        node.resolved = Some("file:./pkgs/test.tgz".to_string());
        let target = PackageTarget::parse("file:pkgs/test.tgz").unwrap();
        assert!(node_satisfies_target(&node, &target));
        node.resolved = Some("file:./other/test.tgz".to_string());
        assert!(!node_satisfies_target(&node, &target));
    }

    #[test]
    fn test_node_satisfies_target_tightened() {
        let mut node = make_test_node("node_modules/test", "test", "1.0.0");
        node.resolved = None; // e.g. root or uninitialized node

        let url_target = PackageTarget::parse("https://example.com/test-1.0.0.tgz").unwrap();
        assert!(!node_satisfies_target(&node, &url_target));

        let file_target = PackageTarget::parse("file:../test.tgz").unwrap();
        assert!(!node_satisfies_target(&node, &file_target));

        let git_target = PackageTarget::parse("git+https://github.com/foo/bar.git").unwrap();
        assert!(!node_satisfies_target(&node, &git_target));

        // When resolved matches exactly
        node.resolved = Some("https://example.com/test-1.0.0.tgz".to_string());
        assert!(node_satisfies_target(&node, &url_target));
    }

    #[test]
    fn test_nested_workspace_intermediate_ancestor_scope_traversal() {
        let mut graph = DependencyGraph::new();
        // Root has conflicting lib@2.0.0
        graph.nodes.insert(
            "node_modules/lib".to_string(),
            make_test_node("node_modules/lib", "lib", "2.0.0"),
        );
        // Parent workspace node
        graph.nodes.insert(
            "packages/parent".to_string(),
            make_test_node("packages/parent", "parent-ws", "1.0.0"),
        );
        // Nested workspace node
        graph.nodes.insert(
            "packages/parent/nested".to_string(),
            make_test_node("packages/parent/nested", "nested-ws", "1.0.0"),
        );

        let target = PackageTarget::Range(Range::parse("^1.0.0").unwrap());
        // Vacant intermediate scope in parent workspace is chosen over nesting inside nested workspace
        let decision = determine_placement(
            &graph,
            "packages/parent/nested",
            "lib",
            "lib",
            &target,
        );
        assert_eq!(
            decision,
            PlacementDecision::PlaceNew("packages/parent/node_modules/lib".to_string())
        );

        // If parent workspace already has a compatible lib@1.2.0, it is reused
        graph.nodes.insert(
            "packages/parent/node_modules/lib".to_string(),
            make_test_node("packages/parent/node_modules/lib", "lib", "1.2.0"),
        );
        let decision_reuse = determine_placement(
            &graph,
            "packages/parent/nested",
            "lib",
            "lib",
            &target,
        );
        assert_eq!(
            decision_reuse,
            PlacementDecision::Reuse("packages/parent/node_modules/lib".to_string())
        );
    }

    #[test]
    fn test_candidate_shadows_ancestor_dev_and_peer_dependencies() {
        let mut graph = DependencyGraph::new();
        // Workspace member or root package honors devDependencies
        let mut ws_ancestor = make_test_node("packages/parent", "parent", "1.0.0");
        ws_ancestor
            .dev_dependencies
            .insert("dev-dep".to_string(), "^1.0.0".to_string());
        graph
            .nodes
            .insert("packages/parent".to_string(), ws_ancestor);

        // Installed package in node_modules honors peerDependencies, but never devDependencies
        let mut installed_ancestor = make_test_node("node_modules/parent", "parent", "1.0.0");
        installed_ancestor
            .dev_dependencies
            .insert("dev-dep".to_string(), "^1.0.0".to_string());
        installed_ancestor
            .peer_dependencies
            .insert("peer-dep".to_string(), "^1.0.0".to_string());
        graph
            .nodes
            .insert("node_modules/parent".to_string(), installed_ancestor);

        let target_v2 = PackageTarget::Range(Range::parse("^2.0.0").unwrap());
        let target_v1 = PackageTarget::Range(Range::parse("^1.0.0").unwrap());

        // devDependencies shadowing guard for workspace package
        assert!(candidate_shadows_ancestor_dep(
            &graph,
            "packages/parent",
            "dev-dep",
            "dev-dep",
            &target_v2,
            Some("2.0.0"),
            None,
        ));
        assert!(!candidate_shadows_ancestor_dep(
            &graph,
            "packages/parent",
            "dev-dep",
            "dev-dep",
            &target_v1,
            Some("1.1.0"),
            None,
        ));

        // devDependencies on installed packages in node_modules are ignored and never shadow
        assert!(!candidate_shadows_ancestor_dep(
            &graph,
            "node_modules/parent",
            "dev-dep",
            "dev-dep",
            &target_v2,
            Some("2.0.0"),
            None,
        ));

        // peerDependencies shadowing guard on installed packages
        assert!(candidate_shadows_ancestor_dep(
            &graph,
            "node_modules/parent",
            "peer-dep",
            "peer-dep",
            &target_v2,
            Some("2.0.0"),
            None,
        ));
        assert!(!candidate_shadows_ancestor_dep(
            &graph,
            "node_modules/parent",
            "peer-dep",
            "peer-dep",
            &target_v1,
            Some("1.5.0"),
            None,
        ));
    }

    #[test]
    fn test_candidate_shadows_descendant_dep_root_empty_scope() {
        use crate::graph::{DependencyEdge, DependencyType};

        let mut graph = DependencyGraph::new();
        let child_node =
            make_test_node("node_modules/parent/node_modules/child", "child", "1.0.0");
        graph.nodes.insert(
            "node_modules/parent/node_modules/child".to_string(),
            child_node,
        );

        // Workspace package outside node_modules (e.g. packages/shared-lib@1.0.0)
        let ws_node = make_test_node("packages/shared-lib", "shared-lib", "1.0.0");
        graph
            .nodes
            .insert("packages/shared-lib".to_string(), ws_node);

        // Edge from descendant child pointing to workspace package outside node_modules
        graph.edges.push(DependencyEdge {
            from_location: "node_modules/parent/node_modules/child".to_string(),
            to_location: "packages/shared-lib".to_string(),
            install_name: "shared-lib".to_string(),
            package_name: "shared-lib".to_string(),
            spec: "^1.0.0".to_string(),
            dep_type: DependencyType::Prod,
        });

        // When placing at root scope "" (prefix "node_modules/"):
        // Introducing shared-lib@2.0.0 shadows child's requirement ^1.0.0 -> returns true
        assert!(candidate_shadows_descendant_dep(
            &graph,
            "",
            "shared-lib",
            Some("2.0.0"),
        ));

        // Introducing shared-lib@1.2.0 is compatible -> returns false
        assert!(!candidate_shadows_descendant_dep(
            &graph,
            "",
            "shared-lib",
            Some("1.2.0"),
        ));
    }

    #[test]
    fn test_is_shadowed_by_incompatible_between_nested_workspace_boundaries() {
        let mut graph = DependencyGraph::new();
        // Intermediate node at packages/parent/node_modules/pkg has version 2.0.0
        graph.nodes.insert(
            "packages/parent/node_modules/pkg".to_string(),
            make_test_node("packages/parent/node_modules/pkg", "pkg", "2.0.0"),
        );

        let target_v1 = PackageTarget::Range(Range::parse("^1.0.0").unwrap());
        let target_v2 = PackageTarget::Range(Range::parse("^2.0.0").unwrap());

        // From packages/parent/nested to root "": traverses through packages/parent
        // Finds incompatible pkg@2.0.0 when target is ^1.0.0
        assert!(is_shadowed_by_incompatible_between(
            &graph,
            "packages/parent/nested",
            "",
            "pkg",
            &target_v1,
        ));

        // When target is ^2.0.0, pkg@2.0.0 satisfies target -> not shadowed by incompatible
        assert!(!is_shadowed_by_incompatible_between(
            &graph,
            "packages/parent/nested",
            "",
            "pkg",
            &target_v2,
        ));
    }

    #[test]
    fn test_parent_scope_and_iter_ancestor_scopes() {
        assert_eq!(parent_scope(""), None);
        assert_eq!(parent_scope("node_modules/foo"), Some(""));
        assert_eq!(parent_scope("node_modules/@scope/pkg"), Some(""));
        assert_eq!(
            parent_scope("node_modules/foo/node_modules/bar"),
            Some("node_modules/foo")
        );
        assert_eq!(
            parent_scope("packages/parent/nested"),
            Some("packages/parent")
        );
        assert_eq!(parent_scope("packages/parent"), Some("packages"));
        assert_eq!(parent_scope("packages"), Some(""));
        assert_eq!(
            parent_scope("packages/parent/nested/node_modules/dep"),
            Some("packages/parent/nested")
        );
        assert_eq!(
            parent_scope("packages/parent/nested/node_modules/@scope/dep"),
            Some("packages/parent/nested")
        );

        let scopes: Vec<&str> = iter_ancestor_scopes("packages/parent/nested").collect();
        assert_eq!(
            scopes,
            vec!["packages/parent/nested", "packages/parent", "packages", ""]
        );

        let root_scopes: Vec<&str> = iter_ancestor_scopes("node_modules/foo").collect();
        assert_eq!(root_scopes, vec!["node_modules/foo", ""]);

        let empty_scopes: Vec<&str> = iter_ancestor_scopes("").collect();
        assert_eq!(empty_scopes, vec![""]);
    }

    #[test]
    fn test_candidate_shadows_descendant_in_nested_workspace() {
        use crate::graph::{DependencyEdge, DependencyType};

        let mut graph = DependencyGraph::new();
        // A node inside nested workspace packages/parent/nested
        let nested_dep = make_test_node(
            "packages/parent/nested/node_modules/leaf",
            "leaf",
            "1.0.0",
        );
        graph.nodes.insert(
            "packages/parent/nested/node_modules/leaf".to_string(),
            nested_dep,
        );

        // Outside dependency at root node_modules/shared-pkg@1.0.0
        let root_dep = make_test_node("node_modules/shared-pkg", "shared-pkg", "1.0.0");
        graph
            .nodes
            .insert("node_modules/shared-pkg".to_string(), root_dep);

        // Edge from leaf in nested workspace pointing to root shared-pkg
        graph.edges.push(DependencyEdge {
            from_location: "packages/parent/nested/node_modules/leaf".to_string(),
            to_location: "node_modules/shared-pkg".to_string(),
            install_name: "shared-pkg".to_string(),
            package_name: "shared-pkg".to_string(),
            spec: "^1.0.0".to_string(),
            dep_type: DependencyType::Prod,
        });

        // Introducing incompatible shared-pkg@2.0.0 at intermediate ancestor scope "packages/parent"
        // must be detected as shadowing descendant leaf's dependency!
        assert!(candidate_shadows_descendant_dep(
            &graph,
            "packages/parent",
            "shared-pkg",
            Some("2.0.0"),
        ));

        // Introducing compatible shared-pkg@1.5.0 at "packages/parent" does not shadow
        assert!(!candidate_shadows_descendant_dep(
            &graph,
            "packages/parent",
            "shared-pkg",
            Some("1.5.0"),
        ));
    }

    #[test]
    fn test_nearest_shadowing_intermediate_scopes() {
        let mut graph = DependencyGraph::new();
        // Nearest intermediate node at packages/parent/node_modules/pkg has compatible 1.0.0
        graph.nodes.insert(
            "packages/parent/node_modules/pkg".to_string(),
            make_test_node("packages/parent/node_modules/pkg", "pkg", "1.0.0"),
        );
        // Higher intermediate node at packages/node_modules/pkg has incompatible 2.0.0
        graph.nodes.insert(
            "packages/node_modules/pkg".to_string(),
            make_test_node("packages/node_modules/pkg", "pkg", "2.0.0"),
        );

        let target = PackageTarget::Range(Range::parse("^1.0.0").unwrap());

        // Nearest intermediate node is 1.0.0 which satisfies ^1.0.0,
        // so it shadows the higher 2.0.0 and returns false (not shadowed by incompatible)
        assert!(!is_shadowed_by_incompatible_between(
            &graph,
            "packages/parent/nested",
            "",
            "pkg",
            &target,
        ));

        // If nearest intermediate node is 0.5.0 (incompatible), it returns true
        graph.nodes.insert(
            "packages/parent/node_modules/pkg".to_string(),
            make_test_node("packages/parent/node_modules/pkg", "pkg", "0.5.0"),
        );
        assert!(is_shadowed_by_incompatible_between(
            &graph,
            "packages/parent/nested",
            "",
            "pkg",
            &target,
        ));
    }
}
