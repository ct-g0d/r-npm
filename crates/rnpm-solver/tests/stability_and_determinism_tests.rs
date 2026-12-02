//! Regression tests for solver stability, cycle/oscillation guards,
//! crash-proofing on pathological specs, and 100% deterministic output.

use rnpm_core::manifest::Manifest;
use rnpm_core::workspace::WorkspaceMember;
use rnpm_solver::{
    resolve_dependency_graph, resolve_workspace_graph, InMemoryPackageProvider, Platform,
    ResolverOptions, WorkspaceDependencyGraph,
};
use std::path::PathBuf;

#[test]
fn conflicting_version_cycle_terminates_cleanly_without_oom() {
    // Oscillating conflicting-version cycle:
    // root -> A@1.0.0 -> B@1.0.0 -> A@2.0.0 -> B@2.0.0 -> A@1.0.0
    let mut provider = InMemoryPackageProvider::new();
    provider.add_version("pkg-a", "1.0.0", |v| {
        v.dependencies.insert("pkg-b".into(), "1.0.0".into());
    });
    provider.add_version("pkg-b", "1.0.0", |v| {
        v.dependencies.insert("pkg-a".into(), "2.0.0".into());
    });
    provider.add_version("pkg-a", "2.0.0", |v| {
        v.dependencies.insert("pkg-b".into(), "2.0.0".into());
    });
    provider.add_version("pkg-b", "2.0.0", |v| {
        v.dependencies.insert("pkg-a".into(), "1.0.0".into());
    });

    let mut manifest = Manifest {
        name: Some("cycle-app".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    manifest
        .dependencies
        .insert("pkg-a".into(), "1.0.0".into());

    let options = ResolverOptions {
        platform: Platform::new("linux", "x64"),
        ..Default::default()
    };

    let err = resolve_dependency_graph(&manifest, &provider, &options)
        .expect_err("unsatisfiable shadowed conflicting-version cycle must return CycleDetected");
    assert!(
        matches!(err, rnpm_solver::SolverError::CycleDetected(_)),
        "expected CycleDetected under Hoisted strategy, got: {err:?}"
    );

    // Under Nested placement strategy, A@1 -> B@1 -> A@2 -> B@2 -> A@1 is also shadowed
    // (pkg-b@2 resolves nearer pkg-a@2 before ancestor pkg-a@1) and must return CycleDetected.
    let nested_options = ResolverOptions {
        platform: Platform::new("linux", "x64"),
        install_strategy: rnpm_solver::hoisting::PlacementStrategy::Nested,
        ..Default::default()
    };
    let nested_err = resolve_dependency_graph(&manifest, &provider, &nested_options)
        .expect_err("unsatisfiable shadowed cycle under Nested strategy must return CycleDetected");
    assert!(
        matches!(nested_err, rnpm_solver::SolverError::CycleDetected(_)),
        "expected CycleDetected under Nested strategy, got: {nested_err:?}"
    );

    // By contrast, a non-shadowed cycle (A@1 -> B@1 -> A@1) has a Node-visible matching ancestor
    // and resolves cleanly in both Hoisted and Nested strategies.
    let mut visible_provider = InMemoryPackageProvider::new();
    visible_provider.add_version("pkg-a", "1.0.0", |v| {
        v.dependencies.insert("pkg-b".into(), "1.0.0".into());
    });
    visible_provider.add_version("pkg-b", "1.0.0", |v| {
        v.dependencies.insert("pkg-a".into(), "1.0.0".into());
    });
    for strat in [
        rnpm_solver::hoisting::PlacementStrategy::Hoisted,
        rnpm_solver::hoisting::PlacementStrategy::Nested,
    ] {
        let opts = ResolverOptions {
            platform: Platform::new("linux", "x64"),
            install_strategy: strat,
            ..Default::default()
        };
        let g = resolve_dependency_graph(&manifest, &visible_provider, &opts)
            .expect("visible cycle A@1 -> B@1 -> A@1 must resolve cleanly");
        let b_loc = g
            .nodes
            .values()
            .find(|n| n.name == "pkg-b")
            .expect("pkg-b placed")
            .location
            .clone();
        let resolved_a = rnpm_solver::hoisting::find_visible_node(&g, &b_loc, "pkg-a")
            .expect("pkg-a must be visible from pkg-b in Node lookup");
        assert_eq!(resolved_a.version, "1.0.0");
    }
}

#[test]
fn non_oscillating_version_conflict_preserves_npm_nesting() {
    // Normal finite conflict: root -> A@1.0.0 -> B@1.0.0 -> A@2.0.0 (leaf)
    // Must still nest A@2.0.0 under B@1.0.0 identically to npm.
    let mut provider = InMemoryPackageProvider::new();
    provider.add_version("pkg-a", "1.0.0", |v| {
        v.dependencies.insert("pkg-b".into(), "1.0.0".into());
    });
    provider.add_version("pkg-b", "1.0.0", |v| {
        v.dependencies.insert("pkg-a".into(), "2.0.0".into());
    });
    provider.add_version("pkg-a", "2.0.0", |_| {});

    let mut manifest = Manifest {
        name: Some("finite-conflict-app".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    manifest
        .dependencies
        .insert("pkg-a".into(), "1.0.0".into());

    let options = ResolverOptions {
        platform: Platform::new("linux", "x64"),
        ..Default::default()
    };

    let graph = resolve_dependency_graph(&manifest, &provider, &options).unwrap();
    assert_eq!(graph.nodes.len(), 4); // root, pkg-a@1, pkg-b@1, pkg-b/node_modules/pkg-a@2
    assert_eq!(graph.nodes["node_modules/pkg-a"].version, "1.0.0");
    assert_eq!(graph.nodes["node_modules/pkg-b"].version, "1.0.0");
    assert_eq!(
        graph.nodes["node_modules/pkg-b/node_modules/pkg-a"].version,
        "2.0.0"
    );
}

#[test]
fn deep_transitive_chain_and_deterministic_repeated_solves() {
    let mut provider = InMemoryPackageProvider::new();
    for ver in ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0", "3.0.0"] {
        provider.add_version("shared", ver, |_| {});
    }
    const CHAIN_LEN: usize = 30;
    for i in 0..CHAIN_LEN {
        let name = format!("chain-{i:02}");
        provider.add_version(&name, "1.0.0", |v| {
            if i + 1 < CHAIN_LEN {
                v.dependencies
                    .insert(format!("chain-{:02}", i + 1), "^1.0.0".into());
            }
            let shared_range = match i % 3 {
                0 => "^1.0.0",
                1 => "^2.0.0",
                _ => "^3.0.0",
            };
            v.dependencies.insert("shared".into(), shared_range.into());
        });
    }

    let mut manifest = Manifest {
        name: Some("deep-chain-app".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    manifest
        .dependencies
        .insert("chain-00".into(), "^1.0.0".into());
    manifest
        .dependencies
        .insert("shared".into(), "^1.0.0".into());

    for prefer_dedupe in [false, true] {
        let options = ResolverOptions {
            platform: Platform::new("linux", "x64"),
            prefer_dedupe,
            ..Default::default()
        };

        let baseline_graph = resolve_dependency_graph(&manifest, &provider, &options).unwrap();
        let baseline_lockfile = baseline_graph.to_lockfile_v3("deep-chain-app", Some("1.0.0"));
        let baseline_json = serde_json::to_string(&baseline_lockfile).unwrap();

        for _ in 0..5 {
            let next_graph = resolve_dependency_graph(&manifest, &provider, &options).unwrap();
            assert_eq!(baseline_graph.nodes, next_graph.nodes);
            assert_eq!(baseline_graph.edges, next_graph.edges);
            let next_lockfile = next_graph.to_lockfile_v3("deep-chain-app", Some("1.0.0"));
            let next_json = serde_json::to_string(&next_lockfile).unwrap();
            assert_eq!(baseline_json, next_json);
        }
    }
}

#[test]
fn workspace_cyclic_and_duplicate_edge_cases_are_deterministic_and_panic_free() {
    let mut m_a = Manifest {
        name: Some("@ws/a".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    m_a.dependencies
        .insert("@ws/b".into(), "workspace:*".into());
    m_a.dev_dependencies
        .insert("@ws/c".into(), "workspace:*".into());

    let mut m_b = Manifest {
        name: Some("@ws/b".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    // Production cycle @ws/a -> @ws/b -> @ws/a must still construct deterministically
    m_b.dependencies
        .insert("@ws/a".into(), "workspace:^1.0.0".into());
    m_b.dependencies
        .insert("@ws/c".into(), "^1.0.0".into());

    let mut m_c = Manifest {
        name: Some("@ws/c".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    m_c.dev_dependencies
        .insert("@ws/a".into(), "workspace:*".into());
    m_c.dependencies
        .insert("ext-leaf".into(), "^1.0.0".into());

    let members = vec![
        WorkspaceMember {
            name: "@ws/a".into(),
            version: Some("1.0.0".into()),
            path: PathBuf::from("packages/a"),
            relative_path: "packages/a".into(),
            manifest: m_a,
        },
        WorkspaceMember {
            name: "@ws/b".into(),
            version: Some("1.0.0".into()),
            path: PathBuf::from("packages/b"),
            relative_path: "packages/b".into(),
            manifest: m_b,
        },
        WorkspaceMember {
            name: "@ws/c".into(),
            version: Some("1.0.0".into()),
            path: PathBuf::from("packages/c"),
            relative_path: "packages/c".into(),
            manifest: m_c,
        },
    ];

    let ws_graph_1 = WorkspaceDependencyGraph::construct(&members).unwrap();
    let ws_graph_2 = WorkspaceDependencyGraph::construct(&members).unwrap();
    assert_eq!(ws_graph_1.topological_order, ws_graph_2.topological_order);
    assert_eq!(ws_graph_1.topological_order.len(), 3);

    let mut provider = InMemoryPackageProvider::new();
    provider.add_version("ext-leaf", "1.2.3", |_| {});

    let root = Manifest {
        name: Some("ws-root".into()),
        version: Some("1.0.0".into()),
        ..Default::default()
    };
    let options = ResolverOptions {
        platform: Platform::new("linux", "x64"),
        ..Default::default()
    };
    let resolved_1 = resolve_workspace_graph(&root, &members, &provider, &options).unwrap();
    let resolved_2 = resolve_workspace_graph(&root, &members, &provider, &options).unwrap();
    assert_eq!(resolved_1.nodes, resolved_2.nodes);
    assert_eq!(resolved_1.edges, resolved_2.edges);
    assert_eq!(resolved_1.nodes["node_modules/ext-leaf"].version, "1.2.3");
}

#[test]
fn pathological_specs_never_panic() {
    let provider = InMemoryPackageProvider::new();
    let options = ResolverOptions {
        platform: Platform::new("linux", "x64"),
        ..Default::default()
    };

    for bad_spec in [
        "",
        "   ",
        "npm:",
        "npm:@broken-scope",
        "npm:@/bad",
        ">>>not-a-valid-semver<<<",
        "workspace:../../../../etc/passwd",
    ] {
        let mut manifest = Manifest {
            name: Some("bad-spec-app".into()),
            version: Some("1.0.0".into()),
            ..Default::default()
        };
        manifest
            .dependencies
            .insert("bad-pkg".into(), bad_spec.into());
        // Must return Err cleanly (or Ok if skipped), never panic.
        let _ = resolve_dependency_graph(&manifest, &provider, &options);
    }
}
