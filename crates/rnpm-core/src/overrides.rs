use crate::error::OverrideError;
use crate::fast_hash::{fx_map_with_capacity, fx_set_with_capacity, FxHashMap, FxHashSet};
use crate::manifest::Manifest;
use crate::semver::{
    comparator::{Comparator, Op},
    range::{try_parse_fast_set_stack, ComparatorSet, StackComparator},
    Range, Version,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_OVERRIDE_DEPTH: usize = 64;

/// Value in an override definition: either an exact spec string or a nested map of overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OverrideValue {
    Exact(String),
    Nested(BTreeMap<String, OverrideValue>),
}

/// Pre-compiled pattern for an override rule key or target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecompiledPattern {
    Any,
    ExactVersion(Version),
    SemverRange(Range),
    Raw(String),
}

impl PrecompiledPattern {
    pub fn compile(raw_spec: &str) -> Self {
        let mut p = raw_spec.trim();
        p = p.strip_prefix("workspace:").unwrap_or(p).trim();
        let p_extracted = if p.as_bytes().contains(&b'#') {
            extract_semver_range_from_spec(p)
        } else {
            None
        };
        let p_str = p_extracted.as_deref().unwrap_or(p).trim();

        if p_str == "*"
            || p_str == "^"
            || p_str == "~"
            || p_str.is_empty()
            || p_str.eq_ignore_ascii_case("x")
        {
            return PrecompiledPattern::Any;
        }

        let pb = p_str.as_bytes();
        let looks_range_only = matches!(pb[0], b'^' | b'~' | b'>' | b'<')
            || pb.iter().any(|&b| matches!(b, b' ' | b'\t' | b'*' | b'|'));
        if !looks_range_only {
            if let Some(ver) = Version::try_parse_strict(p_str) {
                return PrecompiledPattern::ExactVersion(ver);
            }
        }

        if let Ok(range) = Range::parse(p_str) {
            return PrecompiledPattern::SemverRange(range);
        }

        PrecompiledPattern::Raw(p_str.to_string())
    }

    pub fn matches(&self, requested_spec: &str) -> bool {
        let mut r = requested_spec.trim();
        if matches!(self, PrecompiledPattern::Any) {
            return true;
        }

        r = r.strip_prefix("workspace:").unwrap_or(r).trim();
        if r == "*" || r == "^" || r == "~" || r.is_empty() || r.eq_ignore_ascii_case("x") {
            return true;
        }

        if let Some(rest) = r.strip_prefix("npm:") {
            if let Some((_, sub_spec)) = parse_key_and_spec(rest) {
                r = sub_spec;
            } else if let Some(at_idx) = rest.rfind('@') {
                r = &rest[at_idx + 1..];
            } else {
                r = "*";
            }
            if r == "*" || r == "^" || r == "~" || r.is_empty() || r.eq_ignore_ascii_case("x") {
                return true;
            }
        }

        let r_extracted = if r.contains('#') {
            extract_semver_range_from_spec(r)
        } else {
            None
        };
        let r_str = r_extracted.as_deref().unwrap_or(r).trim();
        if r_str == "*" || r_str.eq_ignore_ascii_case("x") {
            return true;
        }

        match self {
            PrecompiledPattern::Any => true,
            PrecompiledPattern::ExactVersion(p_ver) => {
                Range::satisfies_str(r_str, p_ver).unwrap_or(false)
            }
            PrecompiledPattern::SemverRange(p_range) => {
                if let Some(res) = ranges_intersect_simple_str(p_range, r_str) {
                    return res;
                }
                if !r_str
                    .as_bytes()
                    .first()
                    .is_some_and(|&b| matches!(b, b'^' | b'~' | b'>' | b'<'))
                {
                    if let Ok(r_ver) = Version::parse(r_str) {
                        return p_range.satisfies(&r_ver);
                    }
                }
                if let Ok(r_range) = Range::parse(r_str) {
                    return ranges_intersect(p_range, &r_range);
                }
                false
            }
            PrecompiledPattern::Raw(s) => s == r_str,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecompiledRule {
    pub raw_key: String,
    pub pkg_name: String,
    pub pattern: PrecompiledPattern,
    pub has_spec: bool,
    pub nested: Option<PrecompiledNode>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrecompiledNode {
    pub rules_by_pkg: BTreeMap<String, Vec<PrecompiledRule>>,
}

#[inline]
fn split_parent_name_ver(parent_str: &str) -> (&str, &str) {
    if parent_str
        .as_bytes()
        .get(1..)
        .is_some_and(|tail| tail.contains(&b'@'))
    {
        parse_key_and_spec(parent_str).unwrap_or((parent_str, ""))
    } else {
        (parent_str, "")
    }
}

type NestedScoreMemo<V> = FxHashMap<(usize, usize), Option<(V, (usize, usize))>>;

impl PrecompiledNode {
    pub fn compile(
        rules: &BTreeMap<String, OverrideValue>,
        all_targets: &mut HashSet<String>,
    ) -> Self {
        Self::compile_depth(rules, all_targets, 0)
    }

    fn compile_depth(
        rules: &BTreeMap<String, OverrideValue>,
        all_targets: &mut HashSet<String>,
        depth: usize,
    ) -> Self {
        if depth >= MAX_OVERRIDE_DEPTH {
            return Self::default();
        }
        let mut rules_by_pkg: BTreeMap<String, Vec<PrecompiledRule>> = BTreeMap::new();

        for (k, v) in rules {
            let (k_name, k_spec, has_spec) = if let Some((name, spec)) = parse_key_and_spec(k) {
                (name, spec, true)
            } else {
                (k.as_str(), "", false)
            };

            if !all_targets.contains(k_name) {
                all_targets.insert(k_name.to_string());
            }

            let pattern = if has_spec {
                PrecompiledPattern::compile(k_spec)
            } else {
                PrecompiledPattern::Any
            };

            let nested = if let OverrideValue::Nested(ref sub_map) = v {
                if depth + 1 < MAX_OVERRIDE_DEPTH {
                    Some(PrecompiledNode::compile_depth(sub_map, all_targets, depth + 1))
                } else {
                    None
                }
            } else {
                None
            };

            let rule = PrecompiledRule {
                raw_key: k.clone(),
                pkg_name: k_name.to_string(),
                pattern,
                has_spec,
                nested,
            };

            if let Some(list) = rules_by_pkg.get_mut(k_name) {
                list.push(rule);
            } else {
                rules_by_pkg.insert(k_name.to_string(), vec![rule]);
            }
        }

        Self { rules_by_pkg }
    }

    pub fn find_direct<'a>(
        &self,
        rules: &'a BTreeMap<String, OverrideValue>,
        dep_name: &str,
        requested_spec: &str,
    ) -> Option<&'a OverrideValue> {
        let rule_list = self.rules_by_pkg.get(dep_name)?;
        let has_override_value = |val: &OverrideValue| -> bool {
            match val {
                OverrideValue::Exact(_) => true,
                OverrideValue::Nested(m) => m.contains_key("."),
            }
        };

        // 1. Check spec-targeted overrides in declaration order
        for rule in rule_list {
            if rule.has_spec && rule.pattern.matches(requested_spec) {
                if let Some(val) = rules.get(&rule.raw_key) {
                    if has_override_value(val) {
                        return Some(val);
                    }
                }
            }
        }

        // 2. Check exact package name override (e.g. "semver")
        for rule in rule_list {
            if !rule.has_spec {
                if let Some(val) = rules.get(&rule.raw_key) {
                    if has_override_value(val) {
                        return Some(val);
                    }
                }
            }
        }

        None
    }

    pub fn find_in_nested<'a, T: AsRef<str>>(
        &self,
        rules: &'a BTreeMap<String, OverrideValue>,
        ancestors: &[T],
        dep_name: &str,
        requested_spec: &str,
    ) -> Option<&'a OverrideValue> {
        let mut memo = if ancestors.len() > 4 {
            Some(fx_map_with_capacity(16))
        } else {
            None
        };
        self.find_in_nested_scored(rules, ancestors, 0, dep_name, requested_spec, &mut memo)
            .map(|(val, _)| val)
    }

    fn find_in_nested_scored<'a, T: AsRef<str>>(
        &self,
        rules: &'a BTreeMap<String, OverrideValue>,
        ancestors: &[T],
        offset: usize,
        dep_name: &str,
        requested_spec: &str,
        memo: &mut Option<NestedScoreMemo<&'a OverrideValue>>,
    ) -> Option<(&'a OverrideValue, (usize, usize))> {
        if offset >= ancestors.len() {
            return self
                .find_direct(rules, dep_name, requested_spec)
                .map(|val| (val, (0, 0)));
        }

        let memo_key = (self as *const PrecompiledNode as usize, offset);
        if let Some(ref map) = memo {
            if let Some(&cached) = map.get(&memo_key) {
                return cached;
            }
        }

        let (parent_name, parent_ver) = split_parent_name_ver(ancestors[offset].as_ref());
        let Some(rule_list) = self.rules_by_pkg.get(parent_name) else {
            if let Some(ref mut map) = memo {
                map.insert(memo_key, None);
            }
            return None;
        };
        let mut best: Option<(&'a OverrideValue, (usize, usize))> = None;

        for want_spec in [true, false] {
            for rule in rule_list {
                if rule.has_spec != want_spec {
                    continue;
                }
                let (Some(ref nested_node), Some(OverrideValue::Nested(ref nested_map))) =
                    (&rule.nested, rules.get(&rule.raw_key))
                else {
                    continue;
                };

                let matches_parent = if rule.has_spec && !parent_ver.is_empty() {
                    rule.pattern.matches(parent_ver)
                } else {
                    true
                };

                if matches_parent {
                    let mut rule_best: Option<(&'a OverrideValue, (usize, usize))> = None;
                    for next_idx in (offset + 1)..ancestors.len() {
                        if let Some((res, (child_end, child_depth))) = nested_node
                            .find_in_nested_scored(
                                nested_map,
                                ancestors,
                                next_idx,
                                dep_name,
                                requested_spec,
                                memo,
                            )
                        {
                            let step = next_idx - offset;
                            let score = (step + child_end, 1 + child_depth);
                            if rule_best.is_none_or(|(_, s)| score > s) {
                                rule_best = Some((res, score));
                            }
                        }
                    }
                    if rule_best.is_none() {
                        if let Some(res) =
                            nested_node.find_direct(nested_map, dep_name, requested_spec)
                        {
                            rule_best = Some((res, (0, 1)));
                        }
                    }
                    if let Some((res, score)) = rule_best {
                        if best.is_none_or(|(_, s)| score > s) {
                            best = Some((res, score));
                        }
                    }
                }
            }
        }

        if let Some(ref mut map) = memo {
            map.insert(memo_key, best);
        }
        best
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecompiledOverrides {
    pub all_target_names: HashSet<String>,
    pub root_node: PrecompiledNode,
    pub rules_snapshot: BTreeMap<String, OverrideValue>,
    pub rules_len: usize,
    pub compiled: bool,
}

impl Default for PrecompiledOverrides {
    fn default() -> Self {
        Self {
            all_target_names: HashSet::new(),
            root_node: PrecompiledNode::default(),
            rules_snapshot: BTreeMap::new(),
            rules_len: 0,
            compiled: true,
        }
    }
}

impl PrecompiledOverrides {
    pub fn compile(rules: &BTreeMap<String, OverrideValue>) -> Self {
        let mut all_targets = HashSet::new();
        let root_node = PrecompiledNode::compile(rules, &mut all_targets);
        Self {
            all_target_names: all_targets,
            root_node,
            rules_snapshot: rules.clone(),
            rules_len: rules.len(),
            compiled: true,
        }
    }

    pub fn matches_rules(&self, rules: &BTreeMap<String, OverrideValue>) -> bool {
        self.compiled && self.rules_len == rules.len() && &self.rules_snapshot == rules
    }
}

#[derive(Debug, Clone)]
struct FastRule {
    pattern: PrecompiledPattern,
    has_spec: bool,
    exact_override: Option<String>,
    nested: Option<FastNode>,
}

#[derive(Debug, Clone, Default)]
struct FastNode {
    rules_by_pkg: FxHashMap<String, Vec<FastRule>>,
}

impl FastNode {
    fn compile(
        rules: &BTreeMap<String, OverrideValue>,
        all_targets: &mut FxHashSet<String>,
        nested_targets: &mut FxHashSet<String>,
        has_references: &mut bool,
        in_nested: bool,
        depth: usize,
    ) -> Self {
        if depth >= MAX_OVERRIDE_DEPTH {
            return Self::default();
        }
        let mut rules_by_pkg: FxHashMap<String, Vec<FastRule>> =
            fx_map_with_capacity(rules.len());

        for (k, v) in rules {
            let (k_name, k_spec, has_spec) = if let Some((name, spec)) = parse_key_and_spec(k) {
                (name, spec, true)
            } else {
                (k.as_str(), "", false)
            };

            if !all_targets.contains(k_name) {
                all_targets.insert(k_name.to_string());
            }
            if in_nested && !nested_targets.contains(k_name) {
                nested_targets.insert(k_name.to_string());
            }

            let pattern = if has_spec {
                PrecompiledPattern::compile(k_spec)
            } else {
                PrecompiledPattern::Any
            };

            let (exact_override, nested) = match v {
                OverrideValue::Exact(s) => {
                    if s.starts_with('$') {
                        *has_references = true;
                    }
                    (Some(s.clone()), None)
                }
                OverrideValue::Nested(sub_map) => {
                    let dot = match sub_map.get(".") {
                        Some(OverrideValue::Exact(s)) => {
                            if s.starts_with('$') {
                                *has_references = true;
                            }
                            Some(s.clone())
                        }
                        _ => None,
                    };
                    let sub_node = if depth + 1 < MAX_OVERRIDE_DEPTH {
                        Some(FastNode::compile(
                            sub_map,
                            all_targets,
                            nested_targets,
                            has_references,
                            true,
                            depth + 1,
                        ))
                    } else {
                        None
                    };
                    (dot, sub_node)
                }
            };

            let rule = FastRule {
                pattern,
                has_spec,
                exact_override,
                nested,
            };

            if let Some(list) = rules_by_pkg.get_mut(k_name) {
                list.push(rule);
            } else {
                rules_by_pkg.insert(k_name.to_string(), vec![rule]);
            }
        }

        Self { rules_by_pkg }
    }

    #[inline]
    fn find_direct(&self, dep_name: &str, requested_spec: &str) -> Option<&str> {
        let rule_list = self.rules_by_pkg.get(dep_name)?;

        for rule in rule_list {
            if rule.has_spec
                && rule.exact_override.is_some()
                && rule.pattern.matches(requested_spec)
            {
                return rule.exact_override.as_deref();
            }
        }

        for rule in rule_list {
            if !rule.has_spec && rule.exact_override.is_some() {
                return rule.exact_override.as_deref();
            }
        }

        None
    }

    fn find_in_nested_scored<'a>(
        &'a self,
        ancestors: &[(&str, &str)],
        offset: usize,
        dep_name: &str,
        requested_spec: &str,
        memo: &mut Option<NestedScoreMemo<&'a str>>,
    ) -> Option<(&'a str, (usize, usize))> {
        if offset >= ancestors.len() {
            return self
                .find_direct(dep_name, requested_spec)
                .map(|val| (val, (0, 0)));
        }

        let memo_key = (self as *const FastNode as usize, offset);
        if let Some(ref map) = memo {
            if let Some(&cached) = map.get(&memo_key) {
                return cached;
            }
        }

        let (parent_name, parent_ver) = ancestors[offset];
        let Some(rule_list) = self.rules_by_pkg.get(parent_name) else {
            if let Some(ref mut map) = memo {
                map.insert(memo_key, None);
            }
            return None;
        };
        let mut best: Option<(&'a str, (usize, usize))> = None;

        for want_spec in [true, false] {
            for rule in rule_list {
                if rule.has_spec != want_spec {
                    continue;
                }
                let Some(ref nested_node) = rule.nested else {
                    continue;
                };

                let matches_parent = if rule.has_spec && !parent_ver.is_empty() {
                    rule.pattern.matches(parent_ver)
                } else {
                    true
                };

                if matches_parent {
                    let mut rule_best: Option<(&'a str, (usize, usize))> = None;
                    for next_idx in (offset + 1)..ancestors.len() {
                        if let Some((res, (child_end, child_depth))) = nested_node
                            .find_in_nested_scored(
                                ancestors,
                                next_idx,
                                dep_name,
                                requested_spec,
                                memo,
                            )
                        {
                            let step = next_idx - offset;
                            let score = (step + child_end, 1 + child_depth);
                            if rule_best.is_none_or(|(_, s)| score > s) {
                                rule_best = Some((res, score));
                            }
                        }
                    }
                    if rule_best.is_none() {
                        if let Some(res) = nested_node.find_direct(dep_name, requested_spec) {
                            rule_best = Some((res, (0, 1)));
                        }
                    }
                    if let Some((res, score)) = rule_best {
                        if best.is_none_or(|(_, s)| score > s) {
                            best = Some((res, score));
                        }
                    }
                }
            }
        }

        if let Some(ref mut map) = memo {
            map.insert(memo_key, best);
        }
        best
    }
}

#[derive(Debug, Clone, Default)]
struct FastOverridesIndex {
    all_target_names: FxHashSet<String>,
    nested_target_names: FxHashSet<String>,
    has_references: bool,
    root_node: FastNode,
}

impl FastOverridesIndex {
    fn compile(rules: &BTreeMap<String, OverrideValue>) -> Self {
        let mut all_targets = fx_set_with_capacity(rules.len());
        let mut nested_targets = fx_set_with_capacity(rules.len());
        let mut has_references = false;
        let root_node = FastNode::compile(
            rules,
            &mut all_targets,
            &mut nested_targets,
            &mut has_references,
            false,
            0,
        );
        Self {
            all_target_names: all_targets,
            nested_target_names: nested_targets,
            has_references,
            root_node,
        }
    }
}

static NEXT_TRACKED_RULES_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[inline]
fn next_tracked_rules_id() -> u64 {
    NEXT_TRACKED_RULES_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Mutation-tracked wrapper around `BTreeMap<String, OverrideValue>` that bumps a monotonic
/// generation counter on mutable access and assigns a unique identity per instance (including
/// clones) so both in-place mutations and whole-map replacements invalidate cached indices in O(1).
#[derive(Debug, Eq)]
pub struct TrackedRules {
    inner: BTreeMap<String, OverrideValue>,
    id: u64,
    generation: u64,
}

impl Clone for TrackedRules {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            id: next_tracked_rules_id(),
            generation: 0,
        }
    }
}

impl Default for TrackedRules {
    #[inline]
    fn default() -> Self {
        Self {
            inner: BTreeMap::new(),
            id: next_tracked_rules_id(),
            generation: 0,
        }
    }
}

impl TrackedRules {
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub(crate) fn stamp(&self) -> (u64, u64) {
        (self.id, self.generation)
    }
}

impl From<BTreeMap<String, OverrideValue>> for TrackedRules {
    #[inline]
    fn from(inner: BTreeMap<String, OverrideValue>) -> Self {
        Self {
            inner,
            id: next_tracked_rules_id(),
            generation: 0,
        }
    }
}

impl PartialEq for TrackedRules {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl PartialEq<BTreeMap<String, OverrideValue>> for TrackedRules {
    #[inline]
    fn eq(&self, other: &BTreeMap<String, OverrideValue>) -> bool {
        &self.inner == other
    }
}

impl PartialEq<TrackedRules> for BTreeMap<String, OverrideValue> {
    #[inline]
    fn eq(&self, other: &TrackedRules) -> bool {
        self == &other.inner
    }
}

impl std::ops::Deref for TrackedRules {
    type Target = BTreeMap<String, OverrideValue>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for TrackedRules {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.generation = self.generation.wrapping_add(1);
        &mut self.inner
    }
}

impl<'a> IntoIterator for &'a TrackedRules {
    type Item = (&'a String, &'a OverrideValue);
    type IntoIter = std::collections::btree_map::Iter<'a, String, OverrideValue>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter()
    }
}

impl<'a> IntoIterator for &'a mut TrackedRules {
    type Item = (&'a String, &'a mut OverrideValue);
    type IntoIter = std::collections::btree_map::IterMut<'a, String, OverrideValue>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.generation = self.generation.wrapping_add(1);
        self.inner.iter_mut()
    }
}

impl IntoIterator for TrackedRules {
    type Item = (String, OverrideValue);
    type IntoIter = std::collections::btree_map::IntoIter<String, OverrideValue>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

/// Overrides engine implementing npm RFC 36 package overrides.
#[derive(Debug)]
pub struct Overrides {
    pub rules: TrackedRules,
    /// Root dependencies map (for reference overrides like `"$foo"`).
    pub root_dependencies: BTreeMap<String, String>,
    fast_idx: FastOverridesIndex,
    fast_idx_stamp: (u64, u64),
}

impl Clone for Overrides {
    fn clone(&self) -> Self {
        let rules = self.rules.clone();
        let fast_idx = if self.fast_idx_stamp == self.rules.stamp() {
            self.fast_idx.clone()
        } else {
            FastOverridesIndex::compile(&rules)
        };
        let fast_idx_stamp = rules.stamp();
        Self {
            rules,
            root_dependencies: self.root_dependencies.clone(),
            fast_idx,
            fast_idx_stamp,
        }
    }
}

impl Default for Overrides {
    fn default() -> Self {
        let rules = TrackedRules::default();
        let fast_idx_stamp = rules.stamp();
        Self {
            rules,
            root_dependencies: BTreeMap::new(),
            fast_idx: FastOverridesIndex::default(),
            fast_idx_stamp,
        }
    }
}

impl PartialEq for Overrides {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules && self.root_dependencies == other.root_dependencies
    }
}

impl Eq for Overrides {}

impl Overrides {
    pub fn new(
        rules: BTreeMap<String, OverrideValue>,
        root_dependencies: BTreeMap<String, String>,
    ) -> Self {
        let tracked = TrackedRules::from(rules);
        let stamp = tracked.stamp();
        if tracked.is_empty() {
            return Self {
                rules: tracked,
                root_dependencies,
                fast_idx: FastOverridesIndex::default(),
                fast_idx_stamp: stamp,
            };
        }
        let fast_idx = FastOverridesIndex::compile(&tracked);
        Self {
            rules: tracked,
            root_dependencies,
            fast_idx,
            fast_idx_stamp: stamp,
        }
    }

    /// Parse overrides from package.json `overrides` field.
    ///
    /// Supports npm RFC 36 arrow syntax (`>`) such as:
    /// - `"foo > bar": "2.0.0"`
    /// - `"foo@1.0.0 > bar": "2.0.0"`
    /// - `"@scope/a > @scope/b": "1.0.0"`
    /// - `"a > b > c": "1.0.0"`
    pub fn from_json_value(
        value: Option<&serde_json::Value>,
        root_dependencies: BTreeMap<String, String>,
    ) -> Self {
        let mut rules = BTreeMap::new();
        if let Some(val) = value {
            parse_overrides_into_map(val, &mut rules);
        }
        Self::new(rules, root_dependencies)
    }

    /// Construct overrides from a manifest.
    pub fn from_manifest(
        manifest: &Manifest,
    ) -> Result<Self, OverrideError> {
        let Some(overrides_val) = manifest.extra.get("overrides") else {
            return Ok(Self::default());
        };
        let mut rules = BTreeMap::new();
        parse_overrides_into_map(overrides_val, &mut rules);
        if rules.is_empty() {
            return Ok(Self::default());
        }
        Ok(Self::new(rules, Self::reference_specs(manifest)))
    }

    /// Specs that `$name` override references resolve to. arborist's
    /// edge.js looks in devDependencies, optionalDependencies, dependencies,
    /// then peerDependencies of the root package.
    pub fn reference_specs(manifest: &Manifest) -> BTreeMap<String, String> {
        let mut specs = BTreeMap::new();
        for section in [
            &manifest.peer_dependencies,
            &manifest.dependencies,
            &manifest.optional_dependencies,
            &manifest.dev_dependencies,
        ] {
            // An empty spec is falsy in arborist, so it never resolves.
            for (name, spec) in section {
                if !spec.is_empty() {
                    specs.insert(name.clone(), spec.clone());
                }
            }
        }
        specs
    }

    /// Check if a dependency should be overridden.
    ///
    /// - `dep_name`: the real or alias name being requested
    /// - `requested_spec`: the specifier string declared in manifest (e.g. `^1.0.0`)
    /// - `ancestors`: names of packages in the dependency chain from root down to parent
    pub fn resolve_override(
        &self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[&str],
    ) -> Result<Option<String>, OverrideError> {
        self.resolve_override_with_caller(dep_name, requested_spec, ancestors, None)
    }

    /// Optimized overload accepting `&[String]` to bypass intermediate slice allocation.
    pub fn resolve_override_strings(
        &self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[String],
    ) -> Result<Option<String>, OverrideError> {
        self.resolve_override_with_caller(dep_name, requested_spec, ancestors, None)
    }

    pub fn resolve_override_with_caller<T: AsRef<str>>(
        &self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        caller_specs: Option<&BTreeMap<String, String>>,
    ) -> Result<Option<String>, OverrideError> {
        self.resolve_override_in_context(
            dep_name,
            requested_spec,
            ancestors,
            &self.root_dependencies,
            caller_specs,
        )
    }

    /// A candidate's virtual tree has the incoming parent's package as its
    /// root. `$name` references there can differ from the attached tree's
    /// project-root references while Arborist checks peer placement.
    pub fn resolve_override_in_context<T: AsRef<str>>(
        &self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        reference_root: &BTreeMap<String, String>,
        caller_specs: Option<&BTreeMap<String, String>>,
    ) -> Result<Option<String>, OverrideError> {
        if self.rules.is_empty() {
            return Ok(None);
        }

        let fallback_fast;
        let fast = if self.fast_idx_stamp == self.rules.stamp() {
            &self.fast_idx
        } else {
            fallback_fast = FastOverridesIndex::compile(&self.rules);
            &fallback_fast
        };

        Self::resolve_with_fast_index(
            fast,
            dep_name,
            requested_spec,
            ancestors,
            reference_root,
            caller_specs,
        )
    }

    /// Replace all override rules and immediately recompile the lookup index.
    pub fn set_rules(&mut self, rules: impl Into<TrackedRules>) {
        self.rules = rules.into();
        self.refresh_compiled();
    }

    /// Refresh compiled override indices if `self.rules` was mutated or replaced.
    pub fn refresh_compiled(&mut self) {
        let current_stamp = self.rules.stamp();
        if self.fast_idx_stamp != current_stamp {
            self.fast_idx = FastOverridesIndex::compile(&self.rules);
            self.fast_idx_stamp = current_stamp;
        }
    }

    /// Fast precompiled lookup bypassing `rules` mutation checks.
    /// Safe when `Overrides` has not been mutated directly via `pub rules`.
    #[inline]
    pub fn resolve_override_precompiled_with_caller<T: AsRef<str>>(
        &self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        caller_specs: Option<&BTreeMap<String, String>>,
    ) -> Result<Option<String>, OverrideError> {
        self.resolve_override_precompiled_in_context(
            dep_name,
            requested_spec,
            ancestors,
            &self.root_dependencies,
            caller_specs,
        )
    }

    /// Returns `true` if `dep_name` appears anywhere as a target in this `Overrides` rule set.
    #[inline]
    pub fn has_target(&self, dep_name: &str) -> bool {
        self.fast_idx.all_target_names.contains(dep_name)
    }

    /// Returns `true` if `dep_name` has any ancestor-scoped (`a > b`) override rule.
    #[inline]
    pub fn has_nested_target(&self, dep_name: &str) -> bool {
        self.fast_idx.nested_target_names.contains(dep_name)
    }

    /// Returns `true` if any override rule uses a `$ref` dependency reference.
    #[inline]
    pub fn has_references(&self) -> bool {
        self.fast_idx.has_references
    }

    /// Fast precompiled lookup in a caller context, bypassing `rules` mutation checks.
    #[inline]
    pub fn resolve_override_precompiled_in_context<T: AsRef<str>>(
        &self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        reference_root: &BTreeMap<String, String>,
        caller_specs: Option<&BTreeMap<String, String>>,
    ) -> Result<Option<String>, OverrideError> {
        if self.rules.is_empty() {
            return Ok(None);
        }
        Self::resolve_with_fast_index(
            &self.fast_idx,
            dep_name,
            requested_spec,
            ancestors,
            reference_root,
            caller_specs,
        )
    }

    /// Fast precompiled lookup bypassing `rules` mutation checks, returning a borrowed
    /// slice when the resolved spec comes directly from the compiled rule or reference map.
    #[inline]
    pub fn resolve_override_precompiled_with_caller_cow<'a, T: AsRef<str>>(
        &'a self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        caller_specs: Option<&'a BTreeMap<String, String>>,
    ) -> Result<Option<std::borrow::Cow<'a, str>>, OverrideError> {
        self.resolve_override_precompiled_in_context_cow(
            dep_name,
            requested_spec,
            ancestors,
            &self.root_dependencies,
            caller_specs,
        )
    }

    /// Fast precompiled lookup in a caller context, returning a borrowed slice when possible.
    #[inline]
    pub fn resolve_override_precompiled_in_context_cow<'a, T: AsRef<str>>(
        &'a self,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        reference_root: &'a BTreeMap<String, String>,
        caller_specs: Option<&'a BTreeMap<String, String>>,
    ) -> Result<Option<std::borrow::Cow<'a, str>>, OverrideError> {
        if self.rules.is_empty() {
            return Ok(None);
        }
        Self::resolve_with_fast_index_cow(
            &self.fast_idx,
            dep_name,
            requested_spec,
            ancestors,
            reference_root,
            caller_specs,
        )
    }

    #[inline]
    fn resolve_with_fast_index<T: AsRef<str>>(
        fast: &FastOverridesIndex,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        reference_root: &BTreeMap<String, String>,
        caller_specs: Option<&BTreeMap<String, String>>,
    ) -> Result<Option<String>, OverrideError> {
        Ok(Self::resolve_with_fast_index_cow(
            fast,
            dep_name,
            requested_spec,
            ancestors,
            reference_root,
            caller_specs,
        )?
        .map(std::borrow::Cow::into_owned))
    }

    #[inline]
    fn resolve_with_fast_index_cow<'a, T: AsRef<str>>(
        fast: &'a FastOverridesIndex,
        dep_name: &str,
        requested_spec: &str,
        ancestors: &[T],
        reference_root: &'a BTreeMap<String, String>,
        caller_specs: Option<&'a BTreeMap<String, String>>,
    ) -> Result<Option<std::borrow::Cow<'a, str>>, OverrideError> {
        use std::borrow::Cow;

        // O(1) fast check: If dep_name is not targeted anywhere in overrides, exit immediately
        if !fast.all_target_names.contains(dep_name) {
            return Ok(None);
        }

        let mut matched: Option<&str> = None;

        // 1. Check nested scoped overrides, preferring the closest matched ancestor
        //    and breaking ties in favor of deeper/more-specific ancestor chains.
        if !ancestors.is_empty() && fast.nested_target_names.contains(dep_name) {
            let mut stack_buf = [("", ""); 16];
            let mut heap_buf: Vec<(&str, &str)> = Vec::new();
            let split_ancestors: &[(&str, &str)] = if ancestors.len() <= 16 {
                for (dst, src) in stack_buf[..ancestors.len()].iter_mut().zip(ancestors.iter()) {
                    *dst = split_parent_name_ver(src.as_ref());
                }
                &stack_buf[..ancestors.len()]
            } else {
                heap_buf.reserve(ancestors.len());
                for src in ancestors {
                    heap_buf.push(split_parent_name_ver(src.as_ref()));
                }
                &heap_buf
            };
            let mut memo = if split_ancestors.len() > 4 {
                Some(fx_map_with_capacity(16))
            } else {
                None
            };
            let mut best: Option<(&str, (usize, usize))> = None;
            for i in 0..split_ancestors.len() {
                if let Some((val, (end_offset, depth))) = fast.root_node.find_in_nested_scored(
                    split_ancestors,
                    i,
                    dep_name,
                    requested_spec,
                    &mut memo,
                ) {
                    let score = (i + end_offset, depth);
                    if best.is_none_or(|(_, best_score)| score > best_score) {
                        best = Some((val, score));
                    }
                }
            }
            matched = best.map(|(val, _)| val);
        }

        // 2. If no nested override matched (or matched nested map lacked "."),
        //    check top-level global overrides.
        if matched.is_none() {
            matched = fast.root_node.find_direct(dep_name, requested_spec);
        }

        // 3. Extract the target spec string
        let Some(raw_override) = matched else {
            return Ok(None);
        };

        // 4. Fast path when not a $ reference override
        if !raw_override.starts_with('$') {
            return Ok(Some(Cow::Borrowed(raw_override)));
        }

        // 5. Resolve reference override ($pkg) if present, following chained references with cycle detection
        if let Some(first_ref) = raw_override.strip_prefix('$') {
            let direct_spec = reference_root
                .get(first_ref)
                .or_else(|| caller_specs.and_then(|specs| specs.get(first_ref)));
            if let Some(spec) = direct_spec {
                if !spec.starts_with('$') {
                    return Ok(Some(Cow::Borrowed(spec.as_str())));
                }
            }
        }
        let mut current_spec: &str = raw_override;
        let mut visited_refs = BTreeSet::new();

        while let Some(ref_name) = current_spec.strip_prefix('$') {
            if !visited_refs.insert(ref_name) {
                return Err(OverrideError::UnresolvableReference(format!(
                    "cyclic reference override ${ref_name}"
                )));
            }

            if let Some(ref_spec) = reference_root.get(ref_name) {
                current_spec = ref_spec.as_str();
            } else if let Some(caller_spec) = caller_specs.and_then(|specs| specs.get(ref_name)) {
                current_spec = caller_spec.as_str();
            } else {
                return Err(OverrideError::UnresolvableReference(ref_name.to_string()));
            }
        }

        Ok(Some(Cow::Borrowed(current_spec)))
    }
}

fn parse_override_val_depth(val: &serde_json::Value, depth: usize) -> Option<OverrideValue> {
    if depth >= MAX_OVERRIDE_DEPTH {
        return None;
    }
    match val {
        serde_json::Value::String(s) => Some(OverrideValue::Exact(s.clone())),
        serde_json::Value::Number(n) => Some(OverrideValue::Exact(n.to_string())),
        serde_json::Value::Object(_) => {
            let mut sub_map = BTreeMap::new();
            parse_overrides_into_map_depth(val, &mut sub_map, depth + 1);
            Some(OverrideValue::Nested(sub_map))
        }
        _ => None,
    }
}

fn parse_overrides_into_map(val: &serde_json::Value, rules: &mut BTreeMap<String, OverrideValue>) {
    parse_overrides_into_map_depth(val, rules, 0);
}

fn parse_overrides_into_map_depth(
    val: &serde_json::Value,
    rules: &mut BTreeMap<String, OverrideValue>,
    depth: usize,
) {
    if depth >= MAX_OVERRIDE_DEPTH {
        return;
    }
    let serde_json::Value::Object(map) = val else {
        return;
    };

    for (k, v) in map {
        let parts = split_arrow_key(k);
        if depth + parts.len() > MAX_OVERRIDE_DEPTH {
            continue;
        }
        let Some(parsed_val) = parse_override_val_depth(v, depth + parts.len() - 1) else {
            continue;
        };

        insert_override_rule_depth(rules, &parts, parsed_val, depth);
    }
}

/// Splits an override key on arrow `>` separators, preserving `@` scopes and `>=`/`>` comparators.
fn split_arrow_key(key: &str) -> Vec<String> {
    if !key.contains('>') {
        return vec![key.trim().to_string()];
    }

    let mut parts = Vec::with_capacity(2);
    let bytes = key.as_bytes();
    let mut last_idx = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'>' && !is_comparator_gt(key, i, last_idx) {
            let trimmed = key[last_idx..i].trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
            last_idx = i + 1;
        }
        i += 1;
    }

    let trimmed = key[last_idx..].trim();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_string());
    }

    if parts.is_empty() {
        vec![key.trim().to_string()]
    } else {
        parts
    }
}

/// Checks whether a `>` character at byte index `i` is a semver comparator (e.g. `>=1.0.0`, `>1.0.0`, `@ > 1.0.0`)
/// rather than an override arrow separator `>`.
fn is_comparator_gt(key: &str, i: usize, segment_start: usize) -> bool {
    let bytes = key.as_bytes();
    // 1. Always treat `>=` as a comparator
    if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
        return true;
    }

    // 2. Must be in a version context (after a version '@')
    if !has_version_context(&bytes[segment_start..i]) {
        return false;
    }

    // 3. In a version context, '>' followed by a digit or 'v' + digit is a comparator (e.g. `>1.0.0`, `> 1.0.0`)
    let mut rem = key[i + 1..].trim_start().as_bytes();
    if rem.is_empty() {
        return false;
    }
    if rem[0].is_ascii_digit() {
        return true;
    }
    if (rem[0] == b'v' || rem[0] == b'V') && rem.len() > 1 {
        rem = &rem[1..];
        return rem[0].is_ascii_digit();
    }
    false
}

/// Checks whether there is a version specifier '@' within `segment`.
/// A leading '@' (e.g. `@scope/pkg`) is a package scope prefix, not a version specifier.
fn has_version_context(segment: &[u8]) -> bool {
    let mut at_count = 0usize;
    let mut first_non_ws_is_at = false;
    let mut found_first_non_ws = false;

    for &b in segment {
        if !found_first_non_ws && !b.is_ascii_whitespace() {
            found_first_non_ws = true;
            if b == b'@' {
                first_non_ws_is_at = true;
            }
        }
        if b == b'@' {
            at_count += 1;
        }
    }

    if at_count == 0 {
        false
    } else if first_non_ws_is_at {
        at_count > 1
    } else {
        true
    }
}

fn merge_override_entry(
    map: &mut BTreeMap<String, OverrideValue>,
    target: &str,
    value: OverrideValue,
    depth: usize,
) {
    if depth >= MAX_OVERRIDE_DEPTH {
        return;
    }
    match map.get_mut(target) {
        None => {
            map.insert(target.to_string(), value);
        }
        Some(existing) => match (&mut *existing, value) {
            (OverrideValue::Exact(ref mut curr), OverrideValue::Exact(new_val)) => {
                *curr = new_val;
            }
            (OverrideValue::Nested(existing_map), OverrideValue::Exact(new_val)) => {
                existing_map.insert(".".to_string(), OverrideValue::Exact(new_val));
            }
            (OverrideValue::Exact(curr), OverrideValue::Nested(mut incoming_map)) => {
                let old_val = std::mem::take(curr);
                incoming_map.insert(".".to_string(), OverrideValue::Exact(old_val));
                *existing = OverrideValue::Nested(incoming_map);
            }
            (OverrideValue::Nested(existing_map), OverrideValue::Nested(incoming_map)) => {
                for (k, v) in incoming_map {
                    merge_override_entry(existing_map, &k, v, depth + 1);
                }
            }
        },
    }
}

/// Inserts a multi-hop override path iteratively into a nested `BTreeMap<String, OverrideValue>`.
fn insert_override_rule_depth(
    map: &mut BTreeMap<String, OverrideValue>,
    parts: &[String],
    value: OverrideValue,
    base_depth: usize,
) {
    if parts.is_empty() || base_depth + parts.len() > MAX_OVERRIDE_DEPTH {
        return;
    }

    let mut curr_map = map;
    for part in &parts[..parts.len() - 1] {
        if !curr_map.contains_key(part) {
            curr_map.insert(part.clone(), OverrideValue::Nested(BTreeMap::new()));
        } else if let Some(OverrideValue::Exact(curr)) = curr_map.get_mut(part) {
            let old_val = std::mem::take(curr);
            let mut new_map = BTreeMap::new();
            new_map.insert(".".to_string(), OverrideValue::Exact(old_val));
            curr_map.insert(part.clone(), OverrideValue::Nested(new_map));
        }
        match curr_map.get_mut(part) {
            Some(OverrideValue::Nested(sub)) => curr_map = sub,
            _ => return,
        }
    }

    let leaf = &parts[parts.len() - 1];
    merge_override_entry(curr_map, leaf, value, base_depth + parts.len() - 1);
}

impl Overrides {
    /// Whether any rule, at any depth, names `name`.
    pub fn mentions(&self, name: &str) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        if self.fast_idx_stamp == self.rules.stamp() {
            return self.fast_idx.all_target_names.contains(name);
        }
        fn walk(rules: &BTreeMap<String, OverrideValue>, name: &str, depth: usize) -> bool {
            if depth >= MAX_OVERRIDE_DEPTH {
                return false;
            }
            rules.iter().any(|(key, value)| {
                parse_key_and_spec(key).map_or(key.as_str(), |(key_name, _)| key_name) == name
                    || matches!(value, OverrideValue::Nested(nested) if walk(nested, name, depth + 1))
            })
        }
        walk(&self.rules, name, 0)
    }

    /// Fast `mentions` bypassing `rules` mutation check.
    #[inline]
    pub fn mentions_precompiled(&self, name: &str) -> bool {
        !self.rules.is_empty() && self.fast_idx.all_target_names.contains(name)
    }
}

/// Parses "name@spec" while respecting scoped package names like "@scope/pkg@^1.0.0".
fn parse_key_and_spec(key: &str) -> Option<(&str, &str)> {
    if key.starts_with('@') {
        let slash = key.find('/')?;
        let after_slash = &key[slash + 1..];
        let at = after_slash.find('@')?;
        let split_idx = slash + 1 + at;
        Some((key[..split_idx].trim(), key[split_idx + 1..].trim()))
    } else {
        let at = key.find('@')?;
        Some((key[..at].trim(), key[at + 1..].trim()))
    }
}

/// Tests whether version `v` satisfies comparator `c` under node-semver rules:
/// - `v` must satisfy the comparison operator `c.op`
/// - If `v` is a prerelease, `c` must also have a prerelease with the same (major, minor, patch) tuple
fn single_comparator_matches(c: &Comparator, v: &Version) -> bool {
    if !c.matches(v) {
        return false;
    }
    if v.is_prerelease() {
        return c.version.is_prerelease()
            && c.version.major == v.major
            && c.version.minor == v.minor
            && c.version.patch == v.patch;
    }
    true
}

/// Determines if two semver comparators intersect, matching node-semver `Comparator.prototype.intersects`.
fn comparator_intersects(c1: &Comparator, c2: &Comparator) -> bool {
    // 1. If either comparator is equality / exact version:
    if c1.op == Op::Eq {
        return single_comparator_matches(c2, &c1.version);
    }
    if c2.op == Op::Eq {
        return single_comparator_matches(c1, &c2.version);
    }

    // 2. Special case: <0.0.0 or <0.0.0-0 can match no version in semver
    if (c1.op == Op::Lt && c1.version.major == 0 && c1.version.minor == 0 && c1.version.patch == 0)
        || (c2.op == Op::Lt && c2.version.major == 0 && c2.version.minor == 0 && c2.version.patch == 0)
    {
        return false;
    }

    // 3. Same direction increasing (> or >=)
    let c1_inc = matches!(c1.op, Op::Gt | Op::Gte);
    let c2_inc = matches!(c2.op, Op::Gt | Op::Gte);
    if c1_inc && c2_inc {
        return true;
    }

    // 4. Same direction decreasing (< or <=)
    let c1_dec = matches!(c1.op, Op::Lt | Op::Lte);
    let c2_dec = matches!(c2.op, Op::Lt | Op::Lte);
    if c1_dec && c2_dec {
        return true;
    }

    // 5. Same SemVer and both sides are inclusive (<= or >=)
    if c1.version == c2.version
        && matches!(c1.op, Op::Gte | Op::Lte)
        && matches!(c2.op, Op::Gte | Op::Lte)
    {
        return true;
    }

    // 6. Opposite directions: increasing < decreasing
    if c1_inc && c2_dec && c1.version < c2.version {
        return true;
    }
    if c1_dec && c2_inc && c1.version > c2.version {
        return true;
    }

    false
}

/// Checks if a comparator set is internally satisfiable, matching node-semver `isSatisfiable`.
fn is_set_satisfiable(cs: &ComparatorSet) -> bool {
    let comps = &cs.comparators;
    for i in 0..comps.len() {
        for j in i + 1..comps.len() {
            if !comparator_intersects(&comps[i], &comps[j]) {
                return false;
            }
        }
    }
    true
}

/// Checks if two ComparatorSets intersect (every pair across sets intersects and both are satisfiable),
/// matching node-semver `Range.prototype.intersects`.
fn comparator_sets_intersect(cs1: &ComparatorSet, cs2: &ComparatorSet) -> bool {
    if !is_set_satisfiable(cs1) || !is_set_satisfiable(cs2) {
        return false;
    }
    for c1 in &cs1.comparators {
        for c2 in &cs2.comparators {
            if !comparator_intersects(c1, c2) {
                return false;
            }
        }
    }
    true
}

/// Compares a full `Version` against a stack-allocated `StackComparator` tuple.
#[inline]
fn cmp_version_to_stack(v: &Version, s: &StackComparator) -> Ordering {
    match (v.major, v.minor, v.patch).cmp(&(s.major, s.minor, s.patch)) {
        Ordering::Equal => match (v.prerelease.is_empty(), s.is_upper_pre0) {
            (true, false) => Ordering::Equal,
            (true, true) => Ordering::Greater,
            (false, false) => Ordering::Less,
            (false, true) => {
                // Compare v.prerelease against [Numeric(0)]
                let p0 = match v.prerelease.first() {
                    Some(crate::semver::version::PrereleaseId::Numeric(0)) => Ordering::Equal,
                    Some(crate::semver::version::PrereleaseId::Numeric(_)) => Ordering::Greater,
                    Some(crate::semver::version::PrereleaseId::Alpha(_)) => Ordering::Greater,
                    None => Ordering::Greater,
                };
                match p0 {
                    Ordering::Equal => v.prerelease.len().cmp(&1),
                    ord => ord,
                }
            }
        },
        ord => ord,
    }
}

#[inline]
fn eval_op_ord(op: Op, ord: Ordering) -> bool {
    match op {
        Op::Eq => ord == Ordering::Equal,
        Op::Gt => ord == Ordering::Greater,
        Op::Gte => ord != Ordering::Less,
        Op::Lt => ord == Ordering::Less,
        Op::Lte => ord != Ordering::Greater,
    }
}

#[inline]
fn single_comp_matches_stack(c: &Comparator, s: &StackComparator) -> bool {
    let rev = cmp_version_to_stack(&c.version, s).reverse();
    if !eval_op_ord(c.op, rev) {
        return false;
    }
    !s.is_upper_pre0
        || (c.version.is_prerelease()
            && c.version.major == s.major
            && c.version.minor == s.minor
            && c.version.patch == s.patch)
}

#[inline]
fn stack_comp_matches_version(s: &StackComparator, v: &Version) -> bool {
    let ord = cmp_version_to_stack(v, s);
    if !eval_op_ord(s.op, ord) {
        return false;
    }
    !v.is_prerelease()
        || (s.is_upper_pre0 && s.major == v.major && s.minor == v.minor && s.patch == v.patch)
}

#[inline]
fn cmp_stack_pair(a: &StackComparator, b: &StackComparator) -> Ordering {
    match (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch)) {
        Ordering::Equal => match (a.is_upper_pre0, b.is_upper_pre0) {
            (true, true) | (false, false) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        },
        ord => ord,
    }
}

#[inline]
fn bounds_intersect(op1: Op, is_lt0_1: bool, op2: Op, is_lt0_2: bool, ord: Ordering) -> bool {
    if is_lt0_1 || is_lt0_2 {
        return false;
    }
    let inc1 = matches!(op1, Op::Gt | Op::Gte);
    let inc2 = matches!(op2, Op::Gt | Op::Gte);
    let dec1 = matches!(op1, Op::Lt | Op::Lte);
    let dec2 = matches!(op2, Op::Lt | Op::Lte);
    (inc1 && inc2)
        || (dec1 && dec2)
        || (ord == Ordering::Equal && matches!(op1, Op::Gte | Op::Lte) && matches!(op2, Op::Gte | Op::Lte))
        || (inc1 && dec2 && ord == Ordering::Less)
        || (dec1 && inc2 && ord == Ordering::Greater)
}

#[inline]
fn stack_comparator_intersects(s1: &StackComparator, s2: &StackComparator) -> bool {
    if s1.op == Op::Eq {
        return eval_op_ord(s2.op, cmp_stack_pair(s1, s2))
            && (!s1.is_upper_pre0
                || (s2.is_upper_pre0
                    && s2.major == s1.major
                    && s2.minor == s1.minor
                    && s2.patch == s1.patch));
    }
    if s2.op == Op::Eq {
        return eval_op_ord(s1.op, cmp_stack_pair(s2, s1))
            && (!s2.is_upper_pre0
                || (s1.is_upper_pre0
                    && s1.major == s2.major
                    && s1.minor == s2.minor
                    && s1.patch == s2.patch));
    }
    bounds_intersect(
        s1.op,
        s1.op == Op::Lt && s1.major == 0 && s1.minor == 0 && s1.patch == 0,
        s2.op,
        s2.op == Op::Lt && s2.major == 0 && s2.minor == 0 && s2.patch == 0,
        cmp_stack_pair(s1, s2),
    )
}

#[inline]
fn comparator_stack_intersects(c: &Comparator, s: &StackComparator) -> bool {
    if c.op == Op::Eq {
        return stack_comp_matches_version(s, &c.version);
    }
    if s.op == Op::Eq {
        return single_comp_matches_stack(c, s);
    }
    bounds_intersect(
        c.op,
        c.op == Op::Lt && c.version.major == 0 && c.version.minor == 0 && c.version.patch == 0,
        s.op,
        s.op == Op::Lt && s.major == 0 && s.minor == 0 && s.patch == 0,
        cmp_version_to_stack(&c.version, s),
    )
}

/// Zero-allocation fast path checking if `r1` intersects a simple single-set semver string `r2_str`.
#[inline]
fn ranges_intersect_simple_str(r1: &Range, r2_str: &str) -> Option<bool> {
    if r1.sets.is_empty() {
        return Some(false);
    }
    let mut s2_buf = [StackComparator::new(Op::Eq, 0, 0, 0, false); 4];
    let s2_len = try_parse_fast_set_stack(r2_str, &mut s2_buf)?;
    let s2 = &s2_buf[..s2_len];

    // Check internal satisfiability of s2
    for i in 0..s2.len() {
        for j in i + 1..s2.len() {
            if !stack_comparator_intersects(&s2[i], &s2[j]) {
                return Some(false);
            }
        }
    }

    if r1.is_wildcard() {
        return Some(true);
    }

    if s2.len() == 1 && s2[0].is_wildcard() {
        return Some(r1.sets.iter().any(|s| {
            is_set_satisfiable(s)
                && !s.comparators.iter().any(|c| c.op == Op::Eq && c.version.is_prerelease())
        }));
    }

    for set1 in &r1.sets {
        if !is_set_satisfiable(set1) {
            continue;
        }
        let mut all_ok = true;
        'pair: for c1 in &set1.comparators {
            for c2 in s2 {
                if !comparator_stack_intersects(c1, c2) {
                    all_ok = false;
                    break 'pair;
                }
            }
        }
        if all_ok {
            return Some(true);
        }
    }
    Some(false)
}

/// Checks if two semver Ranges intersect, matching node-semver `semver.intersects(r1, r2)`.
pub fn ranges_intersect(r1: &Range, r2: &Range) -> bool {
    if r1.sets.is_empty() || r2.sets.is_empty() {
        return false;
    }
    // node-semver Comparator.prototype.intersects handles wildcard / empty comparator:
    // When r1 is wildcard, any satisfiable r2 intersects.
    if r1.is_wildcard() {
        return r2.sets.iter().any(is_set_satisfiable);
    }
    // When r2 is wildcard, r1 intersects unless r1 is exclusively an exact prerelease version
    if r2.is_wildcard() {
        return r1.sets.iter().any(|s| {
            is_set_satisfiable(s)
                && !s.comparators.iter().any(|c| c.op == Op::Eq && c.version.is_prerelease())
        });
    }

    for s1 in &r1.sets {
        for s2 in &r2.sets {
            if comparator_sets_intersect(s1, s2) {
                return true;
            }
        }
    }
    false
}

fn percent_decode(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let mut chars = s.bytes();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(h1), Some(h2)) = (h1, h2) {
                if let Ok(val) =
                    u8::from_str_radix(std::str::from_utf8(&[h1, h2]).unwrap_or(""), 16)
                {
                    bytes.push(val);
                    continue;
                }
                bytes.push(b'%');
                bytes.push(h1);
                bytes.push(h2);
            } else {
                bytes.push(b'%');
                if let Some(h1) = h1 {
                    bytes.push(h1);
                }
            }
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| s.to_string())
}

fn extract_semver_range_from_spec(spec: &str) -> Option<String> {
    let hash_idx = spec.find('#')?;
    let fragment = spec[hash_idx + 1..].trim();
    let raw = fragment
        .strip_prefix("semver:")
        .or_else(|| fragment.strip_prefix("semver%3A"))
        .or_else(|| fragment.strip_prefix("semver%3a"))?;
    Some(percent_decode(raw).trim().to_string())
}

/// Determines if the requested spec matches the pattern spec in a spec-targeted override.
#[allow(dead_code)]
pub fn spec_matches(pattern_spec: &str, requested_spec: &str) -> bool {
    PrecompiledPattern::compile(pattern_spec).matches(requested_spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_global_override() {
        let json = serde_json::json!({
            "semver": "7.5.4"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        let res = overrides
            .resolve_override("semver", "^6.3.0", &["foo", "bar"])
            .unwrap();
        assert_eq!(res, Some("7.5.4".to_string()));
    }

    #[test]
    fn test_nested_scoped_override() {
        let json = serde_json::json!({
            "foo": {
                "bar": "2.0.0"
            }
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        // Under foo: overridden to 2.0.0
        let under_foo = overrides
            .resolve_override("bar", "^1.0.0", &["foo"])
            .unwrap();
        assert_eq!(under_foo, Some("2.0.0".to_string()));

        // Under qux: not overridden
        let under_qux = overrides
            .resolve_override("bar", "^1.0.0", &["qux"])
            .unwrap();
        assert_eq!(under_qux, None);
    }

    #[test]
    fn test_reference_override_resolves_dev_dependency_first() {
        // rollup's published manifest: "overrides": { "vite": "$vite" } with vite in devDependencies.
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "name": "root",
            "version": "1.0.0",
            "dependencies": { "shared": "^1.0.0" },
            "devDependencies": { "vite": "^7.0.0", "shared": "^2.0.0" },
            "overrides": { "vite": "$vite", "shared": "$shared" }
        }))
        .unwrap();
        let overrides = Overrides::from_manifest(&manifest).unwrap();
        assert_eq!(
            overrides
                .resolve_override("vite", "^5.0.0", &["plugin"])
                .unwrap(),
            Some("^7.0.0".into())
        );
        assert_eq!(
            overrides
                .resolve_override("shared", "^1.0.0", &["plugin"])
                .unwrap(),
            Some("^2.0.0".into())
        );
    }

    #[test]
    fn test_spec_targeted_override() {
        let json = serde_json::json!({
            "debug@^2.0.0": "2.6.9"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        let match_spec = overrides.resolve_override("debug", "^2.0.0", &[]).unwrap();
        assert_eq!(match_spec, Some("2.6.9".to_string()));

        let no_match = overrides.resolve_override("debug", "^4.0.0", &[]).unwrap();
        assert_eq!(no_match, None);
    }

    #[test]
    fn test_reference_override() {
        let json = serde_json::json!({
            "foo": "$foo"
        });
        let mut root_deps = BTreeMap::new();
        root_deps.insert("foo".to_string(), "1.2.3".to_string());

        let overrides = Overrides::from_json_value(Some(&json), root_deps);

        let res = overrides
            .resolve_override("foo", "^2.0.0", &["parent"])
            .unwrap();
        assert_eq!(res, Some("1.2.3".to_string()));
    }

    #[test]
    fn test_unresolvable_reference_override_errors() {
        let json = serde_json::json!({
            "foo": "$missing"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());
        let err = overrides
            .resolve_override("foo", "^2.0.0", &["parent"])
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("Unable to resolve reference $missing"));
    }

    #[test]
    fn test_reference_override_falls_back_to_caller_package() {
        let json = serde_json::json!({
            "typescript": "$typescript"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());
        let mut caller_specs = BTreeMap::new();
        caller_specs.insert("typescript".to_string(), ">=5.0.4 <5.8".to_string());

        let res = overrides
            .resolve_override_with_caller(
                "typescript",
                "^5.5.4",
                &["dts-buddy"],
                Some(&caller_specs),
            )
            .unwrap();
        assert_eq!(res, Some(">=5.0.4 <5.8".to_string()));
    }

    #[test]
    fn test_arrow_syntax_overrides() {
        let json = serde_json::json!({
            "foo > bar": "2.0.0",
            "foo@1.0.0 > baz": "3.0.0",
            "@scope/a > @scope/b": "1.0.0",
            "a > b > c": "4.0.0",
            "nested": {
                "x > y": "5.0.0"
            }
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        // Under foo: bar is 2.0.0
        assert_eq!(
            overrides
                .resolve_override("bar", "^1.0.0", &["foo"])
                .unwrap(),
            Some("2.0.0".to_string())
        );

        // Under foo: baz is 3.0.0
        assert_eq!(
            overrides
                .resolve_override("baz", "^1.0.0", &["foo"])
                .unwrap(),
            Some("3.0.0".to_string())
        );

        // Under @scope/a: @scope/b is 1.0.0
        assert_eq!(
            overrides
                .resolve_override("@scope/b", "*", &["@scope/a"])
                .unwrap(),
            Some("1.0.0".to_string())
        );

        // Under a > b: c is 4.0.0
        assert_eq!(
            overrides
                .resolve_override("c", "^1.0.0", &["a", "b"])
                .unwrap(),
            Some("4.0.0".to_string())
        );

        // Under nested > x: y is 5.0.0
        assert_eq!(
            overrides
                .resolve_override("y", "^1.0.0", &["nested", "x"])
                .unwrap(),
            Some("5.0.0".to_string())
        );

        // Top level lookup for bar should be None
        assert_eq!(
            overrides.resolve_override("bar", "^1.0.0", &[]).unwrap(),
            None
        );
    }

    #[test]
    fn test_arrow_syntax_with_comparators_and_spaces() {
        let json = serde_json::json!({
            "foo@ >= 1.0.0 > bar": "2.0.0",
            "foo@ >1.0.0 > baz": "3.0.0",
            "foo@> 1.0.0 > qux": "4.0.0",
            "target@>=2.0.0": "2.5.0",
            "@scope/pkg @ ^1.0.0 > child": "1.2.3"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        assert_eq!(
            overrides.resolve_override("bar", "^1.0.0", &["foo"]).unwrap(),
            Some("2.0.0".to_string())
        );
        assert_eq!(
            overrides.resolve_override("baz", "^1.0.0", &["foo"]).unwrap(),
            Some("3.0.0".to_string())
        );
        assert_eq!(
            overrides.resolve_override("qux", "^1.0.0", &["foo"]).unwrap(),
            Some("4.0.0".to_string())
        );
        assert_eq!(
            overrides.resolve_override("child", "*", &["@scope/pkg"]).unwrap(),
            Some("1.2.3".to_string())
        );
        assert_eq!(
            overrides.resolve_override("target", "2.1.0", &[]).unwrap(),
            Some("2.5.0".to_string())
        );
    }

    #[test]
    fn test_workspace_spec_matches_override() {
        let json = serde_json::json!({
            "dep@^1.0.0": "1.9.9",
            "shared@*": "2.0.0"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        assert_eq!(
            overrides.resolve_override("dep", "workspace:^1.2.0", &[]).unwrap(),
            Some("1.9.9".to_string())
        );
        assert_eq!(
            overrides.resolve_override("shared", "workspace:*", &[]).unwrap(),
            Some("2.0.0".to_string())
        );
    }

    #[test]
    fn test_arrow_syntax_advanced_comparators() {
        // Direct testing of split_arrow_key for complex semver comparator patterns
        assert_eq!(
            split_arrow_key("foo@>=1.0.0 > bar"),
            vec!["foo@>=1.0.0", "bar"]
        );
        assert_eq!(
            split_arrow_key("foo@ >1.0.0 > bar"),
            vec!["foo@ >1.0.0", "bar"]
        );
        assert_eq!(
            split_arrow_key("foo@<2.0.0 >1.0.0 > bar"),
            vec!["foo@<2.0.0 >1.0.0", "bar"]
        );
        assert_eq!(
            split_arrow_key("foo@1.0.0 || >2.0.0 > bar"),
            vec!["foo@1.0.0 || >2.0.0", "bar"]
        );

        // Verification through full Overrides resolution
        let json = serde_json::json!({
            "foo@>=1.0.0 > bar": "2.0.0",
            "alpha@ >1.0.0 > beta": "3.0.0",
            "gamma@<2.0.0 >1.0.0 > delta": "4.0.0",
            "epsilon@1.0.0 || >2.0.0 > zeta": "5.0.0"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());
        assert_eq!(
            overrides.resolve_override("bar", "*", &["foo"]).unwrap(),
            Some("2.0.0".to_string())
        );
        assert_eq!(
            overrides.resolve_override("beta", "*", &["alpha"]).unwrap(),
            Some("3.0.0".to_string())
        );
        assert_eq!(
            overrides.resolve_override("delta", "*", &["gamma"]).unwrap(),
            Some("4.0.0".to_string())
        );
        assert_eq!(
            overrides.resolve_override("zeta", "*", &["epsilon"]).unwrap(),
            Some("5.0.0".to_string())
        );
    }

    #[test]
    fn test_chained_and_cyclic_reference_overrides() {
        let json = serde_json::json!({
            "pkg-a": "$pkg-b",
            "pkg-c": "$pkg-d",
            "pkg-d": "$pkg-c"
        });
        let mut root_deps = BTreeMap::new();
        root_deps.insert("pkg-b".to_string(), "$pkg-final".to_string());
        root_deps.insert("pkg-final".to_string(), "1.2.3".to_string());
        root_deps.insert("pkg-c".to_string(), "$pkg-d".to_string());
        root_deps.insert("pkg-d".to_string(), "$pkg-c".to_string());

        let overrides = Overrides::from_json_value(Some(&json), root_deps);

        // Chained reference $pkg-a -> $pkg-b -> $pkg-final -> 1.2.3
        let res = overrides.resolve_override("pkg-a", "^1.0.0", &[]).unwrap();
        assert_eq!(res, Some("1.2.3".to_string()));

        // Cyclic reference $pkg-c -> $pkg-d -> $pkg-c must return error, not hang or panic
        let err = overrides.resolve_override("pkg-c", "^1.0.0", &[]);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("cyclic"));
    }

    #[test]
    fn test_selector_range_intersection() {
        let json = serde_json::json!({
            "debug@1.2.0": "2.0.0",
            "foo@>=1.5.0 <2.0.0": "3.0.0"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        // debug@1.2.0 intersects with requested ^1.0.0
        assert_eq!(
            overrides.resolve_override("debug", "^1.0.0", &[]).unwrap(),
            Some("2.0.0".to_string())
        );

        // foo@>=1.5.0 <2.0.0 intersects with requested ^1.0.0
        assert_eq!(
            overrides.resolve_override("foo", "^1.0.0", &[]).unwrap(),
            Some("3.0.0".to_string())
        );

        // Does not match non-intersecting range
        assert_eq!(
            overrides.resolve_override("debug", "^2.0.0", &[]).unwrap(),
            None
        );
    }

    #[test]
    fn test_aliased_dependency_spec_override() {
        let json = serde_json::json!({
            "my-react@^18.0.0": "18.3.1"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        // Alias spec "npm:react@^18.2.0" unwraps and intersects with ^18.0.0
        let res = overrides
            .resolve_override("my-react", "npm:react@^18.2.0", &[])
            .unwrap();
        assert_eq!(res, Some("18.3.1".to_string()));
    }

    #[test]
    fn test_nested_override_with_intermediate_packages() {
        let json = serde_json::json!({
            "parent > target": "9.9.9"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        // Ancestor chain has an intermediate package: ["parent", "intermediate"]
        let res = overrides
            .resolve_override("target", "1.0.0", &["parent", "intermediate"])
            .unwrap();
        assert_eq!(res, Some("9.9.9".to_string()));
    }

    #[test]
    fn test_ranges_intersect_prerelease_exclusion() {
        let r1 = Range::parse("^1.0.0").unwrap();
        let r_pre = Range::parse("2.0.0-alpha.1").unwrap();
        // ^1.0.0 must NOT intersect with 2.0.0-alpha.1 per node-semver prerelease rule
        assert!(!ranges_intersect(&r1, &r_pre));

        let r2 = Range::parse("<2.0.0-beta.1").unwrap();
        // <2.0.0-beta.1 explicitly targets 2.0.0 prereleases, so it DOES intersect
        assert!(ranges_intersect(&r2, &r_pre));
    }

    #[test]
    fn test_bare_alias_spec_override() {
        let json = serde_json::json!({
            "my-react@*": "18.3.1"
        });
        let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());

        // Bare alias "npm:react" defaults to "*"
        let res = overrides
            .resolve_override("my-react", "npm:react", &[])
            .unwrap();
        assert_eq!(res, Some("18.3.1".to_string()));
    }

    #[test]
    fn test_node_semver_intersection_full_suite() {
        // Prerelease tuple matching against caret ranges:
        let r_caret = Range::parse("^1.0.0-alpha.1").unwrap();
        assert!(!ranges_intersect(&r_caret, &Range::parse("1.0.0-alpha.1").unwrap()));
        assert!(!ranges_intersect(&r_caret, &Range::parse("1.0.0-alpha.2").unwrap()));
        assert!(!ranges_intersect(&r_caret, &Range::parse("1.0.0-beta.1").unwrap()));
        assert!(ranges_intersect(&r_caret, &Range::parse("1.0.0").unwrap()));
        assert!(!ranges_intersect(&r_caret, &Range::parse("2.0.0").unwrap()));

        // Empty ranges & wildcards (node-semver semantics):
        let r_empty1 = Range::parse("").unwrap();
        let r_empty2 = Range::parse("").unwrap();
        let r_star = Range::parse("*").unwrap();
        let r_stable = Range::parse("1.0.0").unwrap();
        let r_pre = Range::parse("1.0.0-alpha.1").unwrap();
        assert!(ranges_intersect(&r_empty1, &r_empty2));
        assert!(ranges_intersect(&r_empty1, &r_star));
        assert!(ranges_intersect(&r_empty1, &r_stable));
        // * and "" intersect with prereleases when wildcard is left operand in node-semver:
        assert!(ranges_intersect(&r_empty1, &r_pre));
        assert!(ranges_intersect(&r_star, &r_pre));
        // Reverse direction: exact prerelease against wildcard does not intersect in node-semver:
        assert!(!ranges_intersect(&r_pre, &r_empty1));
        assert!(!ranges_intersect(&r_pre, &r_star));
        // node-semver normalizes >=0.0.0 (and *.*, x.x.x) to ANY, while >=0.0.0-0 has a prerelease:
        assert!(ranges_intersect(&Range::parse(">=0.0.0").unwrap(), &r_pre));
        assert!(!ranges_intersect(&r_pre, &Range::parse(">=0.0.0").unwrap()));
        assert!(!ranges_intersect(&Range::parse(">=0.0.0-0").unwrap(), &r_pre));

        // >=1.0.0-0 checks:
        let r_ge_zero = Range::parse(">=1.0.0-0").unwrap();
        assert!(ranges_intersect(&r_ge_zero, &Range::parse("<1.0.0").unwrap()));
        assert!(ranges_intersect(&r_ge_zero, &Range::parse(">=1.0.0").unwrap()));
        assert!(!ranges_intersect(&r_ge_zero, &Range::parse("<1.0.0-0").unwrap()));

        // Non-overlapping prerelease range vs wider stable range:
        let r_alpha_beta = Range::parse(">1.0.0-alpha.1 <1.0.0-beta.1").unwrap();
        let r_wide = Range::parse(">0.9.0 <2.0.0").unwrap();
        assert!(ranges_intersect(&r_alpha_beta, &r_wide));

        // Overlapping lower bounds:
        let r_alpha1_lt1 = Range::parse(">=1.0.0-alpha.1 <1.0.0").unwrap();
        let r_alpha2 = Range::parse(">=1.0.0-alpha.2").unwrap();
        assert!(ranges_intersect(&r_alpha1_lt1, &r_alpha2));

        // Multi-comparator OR ranges:
        let r_or = Range::parse("1.0.0 || 2.0.0").unwrap();
        assert!(ranges_intersect(&r_or, &Range::parse("2.0.0").unwrap()));
        assert!(!ranges_intersect(&r_or, &Range::parse("3.0.0").unwrap()));

        // Strict less than vs greater-or-equal on exact same version:
        let r_lt_alpha = Range::parse("<1.0.0-alpha.1").unwrap();
        let r_gte_alpha = Range::parse(">=1.0.0-alpha.1").unwrap();
        assert!(!ranges_intersect(&r_lt_alpha, &r_gte_alpha));

        // Impossible ranges <0.0.0 against non-wildcard comparators:
        let r_impossible = Range::parse("<0.0.0").unwrap();
        assert!(!ranges_intersect(&r_impossible, &Range::parse("<1.0.0").unwrap()));
        assert!(!ranges_intersect(&r_impossible, &Range::parse(">=1.0.0").unwrap()));
        assert!(ranges_intersect(&r_impossible, &r_star));
    }

    #[test]
    fn test_spec_matches_ancestor_prereleases_and_url_encoded_semver() {
        // Ancestor version matching rule keySpec per Arborist override-set:
        // ^1.0.0-alpha.1 satisfies 1.0.0-alpha.1 and 1.0.0-alpha.2
        assert!(spec_matches("^1.0.0-alpha.1", "1.0.0-alpha.1"));
        assert!(spec_matches("^1.0.0-alpha.1", "1.0.0-alpha.2"));
        assert!(spec_matches("^1.0.0-alpha.1", "1.0.0"));
        assert!(!spec_matches("^1.0.0-alpha.1", "2.0.0"));

        // URL-encoded #semver%3A and #semver%3a in requested spec:
        assert!(spec_matches(
            "^1.5.0",
            "git+https://github.com/org/repo.git#semver:^1.0.0"
        ));
        assert!(spec_matches(
            "^1.5.0",
            "git+https://github.com/org/repo.git#semver%3A^1.0.0"
        ));
        assert!(spec_matches(
            "^1.5.0",
            "git+https://github.com/org/repo.git#semver%3a%5E1.0.0"
        ));
        assert!(!spec_matches(
            "^2.0.0",
            "git+https://github.com/org/repo.git#semver%3A^1.0.0"
        ));

        // Symmetric workspace: prefix stripping in spec_matches:
        assert!(spec_matches("workspace:^1.0.0", "^1.2.0"));
        assert!(spec_matches("workspace:^1.0.0", "workspace:^1.2.0"));
        assert!(spec_matches("workspace:*", "^1.0.0"));
        assert!(!spec_matches("workspace:^2.0.0", "^1.2.0"));

        // Normalized wildcard variants (*.*, x.x.x) intersect with prereleases on the left:
        let r_pre = Range::parse("1.0.0-alpha.1").unwrap();
        assert!(ranges_intersect(&Range::parse("*.*").unwrap(), &r_pre));
        assert!(ranges_intersect(&Range::parse("x.x.x").unwrap(), &r_pre));
        assert!(!ranges_intersect(&r_pre, &Range::parse("*.*").unwrap()));
    }

    #[test]
    fn test_has_version_context_non_ascii_leading_byte() {
        assert!(has_version_context("é@1.0.0".as_bytes()));
        assert!(has_version_context("  é@>1.0.0".as_bytes()));
        assert!(!has_version_context("@scope/pkg".as_bytes()));
        assert!(has_version_context("@scope/pkg@1.0.0".as_bytes()));
    }
}
