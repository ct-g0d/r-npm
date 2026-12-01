use rnpm_config::{Config, ConfigOptions};
use std::collections::BTreeMap;
use std::fs;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn median_duration(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

#[test]
fn bench_config_load_workloads() {
    let tmp = tempdir().unwrap();

    // 1. Standalone project nested 6 levels deep (has package.json + .npmrc, no workspace root)
    let standalone_dir = tmp.path().join("a/b/c/d/e/standalone-proj");
    fs::create_dir_all(&standalone_dir).unwrap();
    fs::write(
        standalone_dir.join("package.json"),
        r#"{"name":"standalone-proj","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}"#,
    )
    .unwrap();
    fs::write(
        standalone_dir.join(".npmrc"),
        "registry=https://registry.npmjs.org/\nfund=false\naudit=false\nsave-exact=true\n",
    )
    .unwrap();

    // 2. Monorepo workspace member (workspace root has package.json + .npmrc, nested member)
    let ws_root = tmp.path().join("mono-repo");
    let ws_member = ws_root.join("packages/apps/web-app");
    fs::create_dir_all(&ws_member).unwrap();
    fs::write(
        ws_root.join("package.json"),
        r#"{"name":"mono-root","private":true,"workspaces":["packages/*/*"]}"#,
    )
    .unwrap();
    fs::write(
        ws_root.join(".npmrc"),
        "registry=https://registry.npmjs.org/\n@acme:registry=https://npm.acme.internal/\nlegacy-peer-deps=false\n",
    )
    .unwrap();
    fs::write(
        ws_member.join("package.json"),
        r#"{"name":"@acme/web-app","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(ws_member.join(".npmrc"), "save-exact=true\n").unwrap();

    // 3. Explicit ConfigOptions with userconfig, globalconfig, env_vars, cli_overrides
    let user_npmrc = tmp.path().join("user.npmrc");
    fs::write(
        &user_npmrc,
        concat!(
            "registry=https://registry.npmjs.org/\n",
            "//registry.npmjs.org/:_authToken=npm_test_1234567890abcdef\n",
            "@corp:registry=https://npm.corp.local/\n",
            "fetch-retries=3\n",
            "fetch-retry-mintimeout=10000\n",
            "progress=false\n",
        ),
    )
    .unwrap();
    let global_npmrc = tmp.path().join("global.npmrc");
    fs::write(&global_npmrc, "prefix=/usr/local\n").unwrap();

    let mut env_vars = BTreeMap::new();
    env_vars.insert("HOME".to_string(), tmp.path().to_string_lossy().into_owned());
    env_vars.insert("npm_config_loglevel".to_string(), "warn".to_string());
    env_vars.insert("npm_config_fetch_timeout".to_string(), "30000".to_string());
    let mut cli = BTreeMap::new();
    cli.insert("prefer-offline".to_string(), "true".to_string());

    let rounds = if cfg!(debug_assertions) { 20 } else { 200 };

    // Warmup
    let _ = Config::load(None).unwrap();
    let _ = Config::load(Some(&standalone_dir)).unwrap();
    let _ = Config::load(Some(&ws_member)).unwrap();

    let mut none_samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let cfg = Config::load(None).unwrap();
        none_samples.push(t0.elapsed());
        std::hint::black_box(cfg.layers.len());
    }

    let mut standalone_samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let cfg = Config::load(Some(&standalone_dir)).unwrap();
        standalone_samples.push(t0.elapsed());
        std::hint::black_box(cfg.layers.len());
    }

    let mut ws_samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let cfg = Config::load(Some(&ws_member)).unwrap();
        ws_samples.push(t0.elapsed());
        std::hint::black_box(cfg.layers.len());
    }

    let mut opts_samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let opts = ConfigOptions::new()
            .project_dir(&standalone_dir)
            .userconfig(user_npmrc.clone())
            .globalconfig(global_npmrc.clone())
            .env_vars(env_vars.clone())
            .cli_overrides(cli.clone());
        let t0 = Instant::now();
        let cfg = Config::load_with_options(opts).unwrap();
        opts_samples.push(t0.elapsed());
        std::hint::black_box(cfg.layers.len());
    }

    println!("=== RNPM-CONFIG BENCHMARK RESULTS (median) ===");
    println!(
        "load(None):                {:>8.3} us",
        median_duration(none_samples).as_secs_f64() * 1_000_000.0
    );
    println!(
        "load(standalone_deep):     {:>8.3} us",
        median_duration(standalone_samples).as_secs_f64() * 1_000_000.0
    );
    println!(
        "load(workspace_member):    {:>8.3} us",
        median_duration(ws_samples).as_secs_f64() * 1_000_000.0
    );
    println!(
        "load_with_options(full):   {:>8.3} us",
        median_duration(opts_samples).as_secs_f64() * 1_000_000.0
    );
}
