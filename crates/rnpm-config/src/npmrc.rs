use crate::error::ConfigError;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use url::Url;

pub const DEFAULT_REGISTRY: &str = "https://registry.npmjs.org/";

#[derive(Clone, PartialEq, Eq)]
pub struct Npmrc {
    /// Raw key-value configuration pairs
    pub settings: BTreeMap<String, String>,
    /// Default registry URL
    pub registry: Url,
    /// Scoped registries: e.g. "@myorg" -> "https://npm.pkg.github.com/"
    pub scoped_registries: BTreeMap<String, Url>,
    /// Auth tokens keyed by normalized URI prefix, e.g. "//registry.npmjs.org/" -> "npm_secret123"
    pub auth_tokens: BTreeMap<String, String>,
}

/// A URI-scoped TLS configuration entry (certificates and private keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedTlsEntry {
    /// Normalized URI prefix, e.g. `//registry.company.com/` or `//internal.repo/npm/`
    pub prefix: String,
    /// Inline certificate content (`:cert`) if configured.
    pub cert: Option<String>,
    /// Path to certificate file (`:certfile`) if configured.
    pub certfile: Option<String>,
    /// Inline private key content (`:key`) if configured.
    pub key: Option<String>,
    /// Path to private key file (`:keyfile`) if configured.
    pub keyfile: Option<String>,
}

impl std::fmt::Debug for Npmrc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scrubbed_tokens: BTreeMap<_, _> = self
            .auth_tokens
            .iter()
            .map(|(k, v)| (k.clone(), mask_credential(v)))
            .collect();

        let scrubbed_settings: BTreeMap<_, _> = self
            .settings
            .iter()
            .map(|(k, v)| {
                if is_sensitive_credential_key(k) {
                    (k.clone(), mask_credential(v))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();

        f.debug_struct("Npmrc")
            .field("settings", &scrubbed_settings)
            .field("registry", &self.registry)
            .field("scoped_registries", &self.scoped_registries)
            .field("auth_tokens", &scrubbed_tokens)
            .finish()
    }
}

impl Default for Npmrc {
    fn default() -> Self {
        Self {
            settings: BTreeMap::new(),
            registry: crate::default_registry_url(),
            scoped_registries: BTreeMap::new(),
            auth_tokens: BTreeMap::new(),
        }
    }
}

impl Npmrc {
    /// URI-scoped Basic credentials (base64 `user:password`), keyed like
    /// `auth_tokens`: from `//host/:_auth`, or `//host/:username` with
    /// base64 `//host/:_password`.
    pub fn basic_auths(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in &self.settings {
            if let Some(prefix) = key.strip_suffix(":_auth") {
                if prefix.starts_with("//") || prefix.contains("://") {
                    let v = value.trim();
                    if !v.is_empty() {
                        out.insert(normalize_uri_prefix(prefix), v.to_string());
                    }
                }
            } else if let Some(prefix) = key.strip_suffix(":username") {
                let password = self.settings.get(&format!("{prefix}:_password")).map(|p| {
                    data_encoding::BASE64
                        .decode(p.trim().as_bytes())
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_else(|| p.trim().to_string())
                });
                if let Some(password) = password {
                    let encoded = data_encoding::BASE64
                        .encode(format!("{}:{password}", value.trim()).as_bytes());
                    out.entry(normalize_uri_prefix(prefix)).or_insert(encoded);
                }
            }
        }
        out
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Parse .npmrc file content with environment variable substitution.
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        Self::parse_with_env(content, |var| env::var(var).ok())
    }

    /// Parse .npmrc file content with a custom environment lookup closure.
    pub fn parse_with_env<F>(content: &str, env_lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::parse_with_env_cow(content, |var| env_lookup(var).map(std::borrow::Cow::Owned))
    }

    pub(crate) fn parse_with_env_cow<'e, F>(
        content: &str,
        env_lookup: F,
    ) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<std::borrow::Cow<'e, str>>,
    {
        let mut npmrc = Self::new();

        for line in content.lines() {
            let trimmed = line.trim();
            // Skip comments and empty lines
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }

            // Skip section headers: e.g. [section]
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                continue;
            }

            // Split key and value on '='
            let (raw_key, raw_val) = if let Some(idx) = trimmed.find('=') {
                (&trimmed[..idx], Some(&trimmed[idx + 1..]))
            } else {
                (trimmed, None)
            };

            let decoded_key = decode_ini_field_cow(raw_key);
            if decoded_key.is_empty() {
                if raw_val.is_some() {
                    return Err(ConfigError::InvalidLine(format!("Empty key in: '{trimmed}'")));
                }
                continue;
            }

            let decoded_val = match raw_val {
                Some(v) => decode_ini_field_cow(v),
                None => std::borrow::Cow::Borrowed("true"),
            };

            // Interpolate environment variables
            let key = interpolate_env_cow(&decoded_key, &env_lookup);
            let value = interpolate_env_cow(&decoded_val, &env_lookup);

            // Do not let an unset/empty interpolated credential env var clobber
            // tokens configured in earlier lines or lower-precedence .npmrc layers.
            if value.trim().is_empty()
                && decoded_val.trim() != value.trim()
                && is_sensitive_credential_key(&key)
            {
                continue;
            }

            npmrc.set(&key, &value)?;
        }

        Ok(npmrc)
    }

    /// Read and parse an .npmrc file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Ok(Self::from_file_if_exists(path.as_ref())?.unwrap_or_default())
    }

    pub(crate) fn from_file_if_exists(path: &Path) -> Result<Option<Self>, ConfigError> {
        Self::from_file_if_exists_with_env_cow(path, |var| {
            env::var(var).ok().map(std::borrow::Cow::Owned)
        })
    }

    #[allow(dead_code)]
    pub(crate) fn from_file_if_exists_with_env<F>(
        path: &Path,
        env_lookup: F,
    ) -> Result<Option<Self>, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_file_if_exists_with_env_cow(path, |var| {
            env_lookup(var).map(std::borrow::Cow::Owned)
        })
    }

    pub(crate) fn from_file_if_exists_with_env_cow<'e, F>(
        path: &Path,
        env_lookup: F,
    ) -> Result<Option<Self>, ConfigError>
    where
        F: Fn(&str) -> Option<std::borrow::Cow<'e, str>>,
    {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(ConfigError::Io {
                    path: path.to_path_buf(),
                    source: err,
                });
            }
        };

        Self::parse_with_env_cow(&content, env_lookup).map(Some)
    }

    /// Set a key-value setting and update parsed registry/auth structures.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        let key_trimmed = key.trim();
        let value_trimmed = value.trim();

        if key_trimmed.is_empty() {
            return Err(ConfigError::InvalidLine(
                "Configuration key cannot be empty".to_string(),
            ));
        }

        // Prevent newline and null injection in configuration keys and values
        if key_trimmed
            .as_bytes()
            .iter()
            .any(|&b| b == b'\n' || b == b'\r' || b == 0)
            || value_trimmed
                .as_bytes()
                .iter()
                .any(|&b| b == b'\n' || b == b'\r' || b == 0)
        {
            return Err(ConfigError::InvalidLine(format!(
                "Configuration line contains forbidden control character (newline or null): '{key_trimmed}'"
            )));
        }

        // 1. Check if key is the default registry
        if key_trimmed == "registry" {
            if value_trimmed == DEFAULT_REGISTRY
                || value_trimmed == "https://registry.npmjs.org"
                || value_trimmed == "https://registry.npmjs.org/"
            {
                self.registry = crate::default_registry_url();
            } else if let Ok(mut reg_url) = Url::parse(value_trimmed) {
                ensure_trailing_slash(&mut reg_url);
                self.registry = reg_url;
            }
            self.settings
                .insert(key_trimmed.to_string(), value_trimmed.to_string());
            return Ok(());
        }

        // 2. Check if key is a scoped registry: e.g. "@myorg:registry", "@myorg/registry", or "myorg:registry"
        if key_trimmed.ends_with("registry") {
            if let Some(scope) = crate::parse_scoped_registry_key(key_trimmed) {
                if let Ok(mut reg_url) = Url::parse(value_trimmed) {
                    ensure_trailing_slash(&mut reg_url);
                    self.scoped_registries
                        .insert(scope.to_ascii_lowercase(), reg_url);
                }
                self.settings
                    .insert(key_trimmed.to_string(), value_trimmed.to_string());
                return Ok(());
            }
        }

        // 3. Check if key is URI-scoped auth: e.g. "//registry.npmjs.org/:_authToken" or "https://registry.npmjs.org/:_authToken"
        if let Some(uri_prefix) = key_trimmed.strip_suffix(":_authToken") {
            let norm_prefix = normalize_uri_prefix(uri_prefix);
            if value_trimmed
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(ConfigError::InvalidLine(
                    "Auth token contains illegal whitespace or control characters".to_string(),
                ));
            }
            if !value_trimmed.is_empty() {
                self.auth_tokens
                    .insert(norm_prefix, value_trimmed.to_string());
                self.settings
                    .insert(key_trimmed.to_string(), value_trimmed.to_string());
            }
            return Ok(());
        }

        // Array key notation (e.g. "min-release-age-exclude[]" or any "key[]")
        if let Some(base_key) = key_trimmed.strip_suffix("[]") {
            let base_key = base_key.trim();
            if let Some(existing) = self.settings.get_mut(base_key) {
                if !existing.is_empty() {
                    existing.push(',');
                }
                existing.push_str(value_trimmed);
            } else {
                self.settings
                    .insert(base_key.to_string(), value_trimmed.to_string());
            }
            if let Some(existing) = self.settings.get_mut(key_trimmed) {
                if !existing.is_empty() {
                    existing.push(',');
                }
                existing.push_str(value_trimmed);
            } else {
                self.settings
                    .insert(key_trimmed.to_string(), value_trimmed.to_string());
            }
            return Ok(());
        }

        // Multiple min-release-age-exclude lines without brackets append as comma-separated
        if key_trimmed == "min-release-age-exclude" || key_trimmed == "min_release_age_exclude" {
            let alt_key = if key_trimmed == "min-release-age-exclude" {
                "min_release_age_exclude"
            } else {
                "min-release-age-exclude"
            };
            if let Some(existing) = self.settings.get_mut(key_trimmed) {
                if !existing.is_empty() {
                    existing.push(',');
                }
                existing.push_str(value_trimmed);
                return Ok(());
            } else if let Some(existing) = self.settings.get_mut(alt_key) {
                if !existing.is_empty() {
                    existing.push(',');
                }
                existing.push_str(value_trimmed);
                return Ok(());
            }
        }

        // Fallback: general setting
        self.settings
            .insert(key_trimmed.to_string(), value.to_string());
        Ok(())
    }

    /// Merge another Npmrc configuration into this one. The other config's settings take precedence.
    pub fn merge(&mut self, other: Npmrc) {
        if self.settings.is_empty()
            && self.scoped_registries.is_empty()
            && self.auth_tokens.is_empty()
            && (other.settings.contains_key("registry") || self.registry == other.registry)
        {
            *self = other;
            return;
        }
        if other.settings.contains_key("registry") {
            self.registry = other.registry;
        }
        for (scope, url) in other.scoped_registries {
            self.scoped_registries.insert(scope, url);
        }
        for (uri, token) in other.auth_tokens {
            if !token.is_empty() {
                self.auth_tokens.insert(uri, token);
            }
        }
        for (k, v) in other.settings {
            if v.trim().is_empty() && is_sensitive_credential_key(&k) {
                continue;
            }
            self.settings.insert(k, v);
        }
    }

    /// Determine the registry URL to use for a given package name.
    /// Scoped package definitions in .npmrc take strict precedence over the default registry.
    pub fn registry_for_package(&self, package_name: &str) -> &Url {
        let pkg_trimmed = package_name.trim();
        if pkg_trimmed.starts_with('@') {
            let scope_part = if let Some(slash_idx) = pkg_trimmed.find('/') {
                &pkg_trimmed[..slash_idx]
            } else if let Some(enc_idx) = pkg_trimmed.to_ascii_lowercase().find("%2f") {
                &pkg_trimmed[..enc_idx]
            } else {
                pkg_trimmed
            };

            let scope_lower = scope_part.to_ascii_lowercase();
            if let Some(scoped_url) = self.scoped_registries.get(&scope_lower) {
                return scoped_url;
            }
        }
        &self.registry
    }

    /// Check if a package name matches a configured scoped registry.
    pub fn has_scoped_registry(&self, package_name: &str) -> bool {
        let pkg_trimmed = package_name.trim();
        if pkg_trimmed.starts_with('@') {
            let scope_part = if let Some(slash_idx) = pkg_trimmed.find('/') {
                &pkg_trimmed[..slash_idx]
            } else if let Some(enc_idx) = pkg_trimmed.to_ascii_lowercase().find("%2f") {
                &pkg_trimmed[..enc_idx]
            } else {
                pkg_trimmed
            };
            let scope_lower = scope_part.to_ascii_lowercase();
            return self.scoped_registries.contains_key(&scope_lower);
        }
        false
    }

    /// Retrieve the auth token for a package by looking up its assigned registry (scoped or default).
    pub fn get_auth_token_for_package(&self, package_name: &str) -> Option<&str> {
        let registry = self.registry_for_package(package_name);
        self.get_auth_token(registry)
    }

    /// Compute the package metadata URL using scoped registry precedence and safe package encoding.
    pub fn package_metadata_url(&self, package_name: &str) -> Result<Url, ConfigError> {
        validate_package_name(package_name).map_err(|e| ConfigError::InvalidLine(e.to_string()))?;
        let registry = self.registry_for_package(package_name);
        let encoded = encode_package_name(package_name);
        let base_str = registry.as_str().trim_end_matches('/');
        let url_str = format!("{base_str}/{encoded}");
        Url::parse(&url_str).map_err(ConfigError::InvalidUrl)
    }

    /// Retrieve the auth token for a registry URL if configured.
    /// Performs longest-prefix matching for scoped registry paths down to root,
    /// falling back to the global `_authToken` setting if present.
    pub fn get_auth_token(&self, registry_url: &Url) -> Option<&str> {
        let host = registry_url.host_str()?;
        let port_part = if let Some(port) = registry_url.port() {
            format!(":{port}")
        } else {
            String::new()
        };

        let path = registry_url.path();
        let host_lower = host.to_ascii_lowercase();
        let prefixes = generate_path_prefixes(path);

        for prefix in &prefixes {
            if !port_part.is_empty() {
                let cand1 = format!("//{host_lower}{port_part}{prefix}");
                if let Some(token) = self.auth_tokens.get(&cand1) {
                    return Some(token.as_str());
                }
            } else {
                let cand2 = format!("//{host_lower}{prefix}");
                if let Some(token) = self.auth_tokens.get(&cand2) {
                    return Some(token.as_str());
                }
            }
        }

        // Global _authToken setting fallback
        if let Some(token) = self
            .settings
            .get("_authToken")
            .or_else(|| self.settings.get("_authtoken"))
        {
            return Some(token.as_str());
        }

        None
    }

    /// Retrieve the Basic auth credential for a registry URL if configured.
    /// Supports exact and scoped path prefix matching from `basic_auths()`,
    /// falling back to global `_auth` or `username` + `_password` / `password`.
    pub fn get_basic_auth(&self, registry_url: &Url) -> Option<String> {
        let host = registry_url.host_str()?;
        let port_part = if let Some(port) = registry_url.port() {
            format!(":{port}")
        } else {
            String::new()
        };

        let path = registry_url.path();
        let host_lower = host.to_ascii_lowercase();

        let basic_map = self.basic_auths();
        let prefixes = generate_path_prefixes(path);

        for prefix in &prefixes {
            if !port_part.is_empty() {
                let cand1 = format!("//{host_lower}{port_part}{prefix}");
                if let Some(auth) = basic_map.get(&cand1) {
                    return Some(auth.clone());
                }
            } else {
                let cand2 = format!("//{host_lower}{prefix}");
                if let Some(auth) = basic_map.get(&cand2) {
                    return Some(auth.clone());
                }
            }
        }

        // Global _auth fallback
        if let Some(auth) = self.settings.get("_auth") {
            let v = auth.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }

        // Global username + _password / password fallback
        if let Some(user) = self.settings.get("username") {
            let pass_opt = self
                .settings
                .get("_password")
                .or_else(|| self.settings.get("password"));
            if let Some(p) = pass_opt {
                let password = data_encoding::BASE64
                    .decode(p.trim().as_bytes())
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_else(|| p.trim().to_string());
                let encoded = data_encoding::BASE64
                    .encode(format!("{}:{password}", user.trim()).as_bytes());
                return Some(encoded);
            }
        }

        None
    }

    /// Enumerate all scoped TLS entries (`//host/path/:cert`, `:certfile`, `:key`, `:keyfile`)
    /// grouped by normalized URI prefix.
    pub fn scoped_tls_entries(&self) -> Vec<ScopedTlsEntry> {
        let mut by_prefix: BTreeMap<String, ScopedTlsEntry> = BTreeMap::new();

        for (k, v) in &self.settings {
            let v_clean = v.trim();
            if v_clean.is_empty() || v_clean == "null" {
                continue;
            }

            let (raw_prefix, kind) = if let Some(p) = k.strip_suffix(":certfile") {
                (p, 1)
            } else if let Some(p) = k.strip_suffix(":cert") {
                (p, 0)
            } else if let Some(p) = k.strip_suffix(":keyfile") {
                (p, 3)
            } else if let Some(p) = k.strip_suffix(":key") {
                (p, 2)
            } else {
                continue;
            };

            if raw_prefix.starts_with("//") || raw_prefix.contains("://") {
                let norm = normalize_uri_prefix(raw_prefix);
                let entry = by_prefix.entry(norm.clone()).or_insert_with(|| ScopedTlsEntry {
                    prefix: norm,
                    cert: None,
                    certfile: None,
                    key: None,
                    keyfile: None,
                });
                match kind {
                    0 => entry.cert = Some(v_clean.to_string()),
                    1 => entry.certfile = Some(v_clean.to_string()),
                    2 => entry.key = Some(v_clean.to_string()),
                    3 => entry.keyfile = Some(v_clean.to_string()),
                    _ => {}
                }
            }
        }

        by_prefix.into_values().collect()
    }

    /// Clean public helper returning all scoped TLS configurations as tuples of:
    /// `(prefix, cert, certfile, key, keyfile)`
    #[allow(clippy::type_complexity)]
    pub fn scoped_tls_configs(
        &self,
    ) -> Vec<(String, Option<String>, Option<String>, Option<String>, Option<String>)> {
        self.scoped_tls_entries()
            .into_iter()
            .map(|entry| (entry.prefix, entry.cert, entry.certfile, entry.key, entry.keyfile))
            .collect()
    }

    /// Retrieve any of the given suffix keys performing longest-prefix matching
    /// on registry URL paths down to host root. For each prefix in descending order
    /// of specificity, all given suffix keys are tested in order.
    pub fn get_scoped_setting_any<'a>(
        &'a self,
        registry_url: &Url,
        suffix_keys: &[&str],
    ) -> Option<&'a str> {
        let host = registry_url.host_str()?;
        let port_part = if let Some(port) = registry_url.port() {
            format!(":{port}")
        } else {
            String::new()
        };

        let path = registry_url.path();
        let host_lower = host.to_ascii_lowercase();
        let prefixes = generate_path_prefixes(path);

        for prefix in &prefixes {
            for suffix_key in suffix_keys {
                if !port_part.is_empty() {
                    let cand1 = format!("//{host_lower}{port_part}{prefix}:{suffix_key}");
                    if let Some(val) = self.settings.get(&cand1) {
                        return Some(val.as_str());
                    }
                    if prefix.ends_with('/') {
                        let no_slash = &prefix[..prefix.len() - 1];
                        let cand1_no_slash =
                            format!("//{host_lower}{port_part}{no_slash}:{suffix_key}");
                        if let Some(val) = self.settings.get(&cand1_no_slash) {
                            return Some(val.as_str());
                        }
                    }
                } else {
                    let cand2 = format!("//{host_lower}{prefix}:{suffix_key}");
                    if let Some(val) = self.settings.get(&cand2) {
                        return Some(val.as_str());
                    }
                    if prefix.ends_with('/') {
                        let no_slash = &prefix[..prefix.len() - 1];
                        let cand3 = format!("//{host_lower}{no_slash}:{suffix_key}");
                        if let Some(val) = self.settings.get(&cand3) {
                            return Some(val.as_str());
                        }
                    }
                }
            }
        }
        None
    }

    /// Retrieve a URI-scoped configuration value (e.g. `:certfile`, `:keyfile`, `:ca`, `:cafile`, `:proxy`)
    /// performing longest-prefix matching on registry URL paths down to host root.
    pub fn get_scoped_setting(&self, registry_url: &Url, suffix_key: &str) -> Option<&str> {
        self.get_scoped_setting_any(registry_url, &[suffix_key])
    }

    /// Retrieve the SSL certificate file configured for a registry URL,
    /// falling back to global `certfile` or `cert` setting.
    pub fn get_cert(&self, registry_url: &Url) -> Option<&str> {
        self.get_scoped_setting_any(registry_url, &["certfile", "cert"])
            .or_else(|| self.settings.get("certfile").map(|s| s.as_str()))
            .or_else(|| self.settings.get("cert").map(|s| s.as_str()))
            .filter(|s| !s.is_empty() && *s != "null")
    }

    /// Retrieve the SSL private key file configured for a registry URL,
    /// falling back to global `keyfile` or `key` setting.
    pub fn get_key(&self, registry_url: &Url) -> Option<&str> {
        self.get_scoped_setting_any(registry_url, &["keyfile", "key"])
            .or_else(|| self.settings.get("keyfile").map(|s| s.as_str()))
            .or_else(|| self.settings.get("key").map(|s| s.as_str()))
            .filter(|s| !s.is_empty() && *s != "null")
    }

    /// Retrieve the CA certificate or CA file configured for a registry URL,
    /// falling back to global `cafile` or `ca` setting.
    pub fn get_ca(&self, registry_url: &Url) -> Option<&str> {
        self.get_scoped_setting_any(registry_url, &["ca", "cafile"])
            .or_else(|| self.settings.get("ca").map(|s| s.as_str()))
            .or_else(|| self.settings.get("cafile").map(|s| s.as_str()))
            .filter(|s| !s.is_empty() && *s != "null")
    }

    /// Retrieve a proxy configured for a registry URL via URI-scoped setting (`:proxy` or `:https-proxy`),
    /// falling back to global settings.
    pub fn get_proxy_for_registry(&self, registry_url: &Url) -> Option<&str> {
        let is_https = registry_url.scheme() == "https";
        if is_https {
            self.get_scoped_setting_any(registry_url, &["https-proxy", "https_proxy", "proxy"])
                .or_else(|| self.settings.get("https-proxy").map(|s| s.as_str()))
                .or_else(|| self.settings.get("https_proxy").map(|s| s.as_str()))
                .or_else(|| self.settings.get("proxy").map(|s| s.as_str()))
                .filter(|s| !s.is_empty() && *s != "null")
        } else {
            self.get_scoped_setting_any(
                registry_url,
                &[
                    "proxy",
                    "http-proxy",
                    "http_proxy",
                    "https-proxy",
                    "https_proxy",
                ],
            )
            .or_else(|| self.settings.get("proxy").map(|s| s.as_str()))
            .or_else(|| self.settings.get("http-proxy").map(|s| s.as_str()))
            .or_else(|| self.settings.get("http_proxy").map(|s| s.as_str()))
            .or_else(|| self.settings.get("https-proxy").map(|s| s.as_str()))
            .or_else(|| self.settings.get("https_proxy").map(|s| s.as_str()))
            .filter(|s| !s.is_empty() && *s != "null")
        }
    }

    /// Returns a copy of the settings map with all sensitive tokens safely redacted.
    pub fn scrubbed_settings(&self) -> BTreeMap<String, String> {
        if self.settings.is_empty() {
            return BTreeMap::new();
        }
        self.settings
            .iter()
            .map(|(k, v)| {
                if is_sensitive_credential_key(k) {
                    (k.clone(), "[REDACTED]".to_string())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect()
    }

    /// Formats the configuration into an .npmrc-compatible string with all credentials safely redacted.
    pub fn format_scrubbed(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("registry={}\n", self.registry));
        for (scope, url) in &self.scoped_registries {
            out.push_str(&format!("{scope}:registry={url}\n"));
        }
        for prefix in self.auth_tokens.keys() {
            out.push_str(&format!("{prefix}:_authToken=[REDACTED]\n"));
        }
        for (k, v) in &self.settings {
            if k == "registry"
                || k.ends_with(":registry")
                || k.ends_with("/registry")
                || k.ends_with(":_authToken")
            {
                continue;
            }
            if is_sensitive_credential_key(k) {
                out.push_str(&format!("{k}=[REDACTED]\n"));
            } else {
                out.push_str(&format!("{k}={v}\n"));
            }
        }
        out
    }
}

/// Decodes an ini key or value string according to npm / ini rules:
/// - Strips quotes (double quotes with JSON unescaping, single quotes stripped).
/// - If unquoted, strips inline comments starting with unescaped ';' or '#'.
/// - Unescapes '\;', '\#', and '\\'.
pub fn decode_ini_field(raw: &str) -> String {
    decode_ini_field_cow(raw).into_owned()
}

fn decode_ini_field_cow(raw: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return std::borrow::Cow::Borrowed("");
    }

    // Double-quoted string: try JSON unescaping; fallback to stripping quotes
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if let Ok(unquoted) = serde_json::from_str::<String>(trimmed) {
            return std::borrow::Cow::Owned(unquoted);
        }
        return std::borrow::Cow::Borrowed(inner);
    }

    // Single-quoted string: strip quotes
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return std::borrow::Cow::Borrowed(inner);
    }

    // Fast path for unquoted fields without escapes or inline comments
    if !trimmed
        .as_bytes()
        .iter()
        .any(|&b| b == b';' || b == b'#' || b == b'\\')
    {
        return std::borrow::Cow::Borrowed(trimmed);
    }

    // Unquoted: walk the string to find the first unescaped ';' or '#' (inline comment)
    let mut unesc = String::with_capacity(trimmed.len());
    let mut esc = false;

    for c in trimmed.chars() {
        if esc {
            if c == ';' || c == '#' || c == '\\' {
                unesc.push(c);
            } else {
                unesc.push('\\');
                unesc.push(c);
            }
            esc = false;
        } else if c == ';' || c == '#' {
            break;
        } else if c == '\\' {
            esc = true;
        } else {
            unesc.push(c);
        }
    }
    if esc {
        unesc.push('\\');
    }
    std::borrow::Cow::Owned(unesc.trim().to_string())
}

fn generate_path_prefixes(path: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        prefixes.push("/".to_string());
        prefixes.push(String::new());
        return prefixes;
    }

    let norm_path = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };

    let segments: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    for i in (1..=segments.len()).rev() {
        let sub = segments[..i].join("/");
        prefixes.push(format!("/{sub}/"));
        prefixes.push(format!("/{sub}"));
    }
    prefixes.push("/".to_string());
    prefixes.push(String::new());
    prefixes
}

fn ensure_trailing_slash(url: &mut Url) {
    if !url.path().ends_with('/') {
        let new_path = format!("{}/", url.path());
        url.set_path(&new_path);
    }
}

fn normalize_uri_prefix(prefix: &str) -> String {
    let mut p = prefix.trim();
    if let Some(rest) = p.strip_prefix("https://") {
        p = rest;
    } else if let Some(rest) = p.strip_prefix("http://") {
        p = rest;
    } else if let Some(rest) = p.strip_prefix("//") {
        p = rest;
    }

    let (host_part, path_part) = if let Some(slash_idx) = p.find('/') {
        (&p[..slash_idx], &p[slash_idx..])
    } else {
        (p, "/")
    };

    let host_lower = host_part.to_ascii_lowercase();
    let mut normalized_path = path_part.to_string();
    if !normalized_path.ends_with('/') {
        normalized_path.push('/');
    }

    format!("//{host_lower}{normalized_path}")
}

/// Helper to percent-encode a URI component (RFC 3986 unreserved characters).
fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{:02x}", b);
            }
        }
    }
    out
}

/// Encodes a package name according to npm registry rules:
/// Scoped packages `@scope/pkg` are encoded as `@<encoded_scope>%2f<encoded_pkg>`.
/// Unscoped packages `pkg` have special characters safely percent-encoded.
pub fn encode_package_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('@') {
        if let Some((scope, pkg)) = rest.split_once('/') {
            let enc_scope = percent_encode_component(scope);
            let enc_pkg = if pkg.contains('/') {
                pkg.split('/')
                    .map(percent_encode_component)
                    .collect::<Vec<_>>()
                    .join("%2f")
            } else {
                percent_encode_component(pkg)
            };
            return format!("@{enc_scope}%2f{enc_pkg}");
        }
    }
    percent_encode_component(name)
}

/// Validates a package name against malicious patterns such as path traversal (`..`),
/// backslashes, empty names, Unicode spoofing, and control characters.
pub fn validate_package_name(name: &str) -> Result<(), ConfigError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidLine(
            "Package name cannot be empty".to_string(),
        ));
    }

    if trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(ConfigError::InvalidLine(format!(
            "Package name contains illegal control or escape characters: '{trimmed}'"
        )));
    }

    // Reject non-ASCII characters (e.g. Cyrillic homoglyphs, zero-width spaces, fullwidth characters, RTL overrides)
    if !trimmed.is_ascii() {
        return Err(ConfigError::InvalidLine(format!(
            "Package name contains forbidden non-ASCII or spoofed characters: '{trimmed}'"
        )));
    }

    // Check for encoded path traversal sequences (%2e, %2f, %5c)
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%2e%2e")
        || lower.contains("..%2f")
        || lower.contains("%2f..")
        || lower.contains("%5c")
    {
        return Err(ConfigError::InvalidLine(format!(
            "Package name contains forbidden path traversal component: '{name}'"
        )));
    }

    let unverified = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let segments: Vec<&str> = unverified.split('/').collect();

    // Check for empty segments (e.g. leading slash, trailing slash, double slash, empty scope)
    if trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || unverified.starts_with('/')
        || unverified.ends_with('/')
        || segments.iter().any(|s| s.is_empty())
    {
        return Err(ConfigError::InvalidLine(format!(
            "Package name contains invalid slash formatting: '{name}'"
        )));
    }

    // A scoped package must have exactly one slash (@scope/pkg); unscoped package must have 0 slashes
    if trimmed.starts_with('@') {
        if segments.len() != 2 {
            return Err(ConfigError::InvalidLine(format!(
                "Scoped package must contain exactly one slash: '{name}'"
            )));
        }
    } else if segments.len() != 1 {
        return Err(ConfigError::InvalidLine(format!(
            "Unscoped package cannot contain slashes: '{name}'"
        )));
    }

    for segment in segments {
        if segment == "."
            || segment == ".."
            || segment.starts_with("..")
            || segment.ends_with("..")
            || segment.eq_ignore_ascii_case("%2e")
            || segment.eq_ignore_ascii_case("%2e%2e")
        {
            return Err(ConfigError::InvalidLine(format!(
                "Package name contains forbidden path traversal component: '{name}'"
            )));
        }
    }

    Ok(())
}

/// Interpolates `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `$VAR`, and supports `\${VAR}` / `$$` escaping.
/// Safe against multi-byte UTF-8 boundaries, nested braces, and empty string evaluations.
pub fn interpolate_env<F>(input: &str, lookup: &F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    interpolate_env_cow(input, &|var| lookup(var).map(std::borrow::Cow::Owned)).into_owned()
}

fn interpolate_env_cow<'a, 'e, F>(input: &'a str, lookup: &F) -> std::borrow::Cow<'a, str>
where
    F: Fn(&str) -> Option<std::borrow::Cow<'e, str>>,
{
    if !input.as_bytes().contains(&b'$') {
        return std::borrow::Cow::Borrowed(input);
    }

    let mut result = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some(&(_, next_ch)) = chars.peek() {
                if next_ch == '$' {
                    chars.next();
                    result.push('$');
                    continue;
                }
            }
            result.push('\\');
            continue;
        }

        if ch == '$' {
            if let Some(&(_, next_ch)) = chars.peek() {
                if next_ch == '{' {
                    chars.next(); // consume '{'
                    let rest = &input[idx + 2..];

                    // Balance braces to find matching '}'
                    let mut depth = 1usize;
                    let mut close_rel = None;
                    for (rel_idx, c) in rest.char_indices() {
                        if c == '{' {
                            depth += 1;
                        } else if c == '}' {
                            depth -= 1;
                            if depth == 0 {
                                close_rel = Some(rel_idx);
                                break;
                            }
                        }
                    }

                    if let Some(close_rel) = close_rel {
                        let expr = &rest[..close_rel];
                        // Advance iterator past '}'
                        while let Some((c_idx, _)) = chars.peek() {
                            if *c_idx > idx + 2 + close_rel {
                                break;
                            }
                            chars.next();
                        }

                        // Split var_name and raw_default at top level (depth 0 within expr)
                        let mut split_pos = None;
                        let mut is_colon_dash = false;
                        let mut inner_depth = 0usize;
                        let expr_chars: Vec<(usize, char)> = expr.char_indices().collect();
                        for i in 0..expr_chars.len() {
                            let (c_idx, c) = expr_chars[i];
                            if c == '{' {
                                inner_depth += 1;
                            } else if c == '}' {
                                inner_depth = inner_depth.saturating_sub(1);
                            } else if inner_depth == 0 {
                                if c == ':'
                                    && i + 1 < expr_chars.len()
                                    && expr_chars[i + 1].1 == '-'
                                {
                                    split_pos = Some(c_idx);
                                    is_colon_dash = true;
                                    break;
                                } else if c == '-' && split_pos.is_none() {
                                    split_pos = Some(c_idx);
                                    is_colon_dash = false;
                                    break;
                                }
                            }
                        }

                        let (var_name, default_val, use_default_if_empty) = match split_pos {
                            Some(pos) => {
                                let v = &expr[..pos];
                                let d = if is_colon_dash {
                                    &expr[pos + 2..]
                                } else {
                                    &expr[pos + 1..]
                                };
                                (v, Some(d), is_colon_dash)
                            }
                            None => (expr, None, false),
                        };

                        let var_name = var_name.trim();
                        let is_optional = var_name.ends_with('?');
                        let clean_var_name = if is_optional {
                            &var_name[..var_name.len() - 1]
                        } else {
                            var_name
                        };
                        let is_valid_name = !clean_var_name.is_empty()
                            && clean_var_name
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_');

                        if is_valid_name {
                            let looked_up = lookup(clean_var_name);
                            let val = match looked_up {
                                Some(v) => {
                                    if use_default_if_empty && v.is_empty() {
                                        default_val
                                            .map(|d| interpolate_env_cow(d, lookup).into_owned())
                                            .unwrap_or_else(|| v.into_owned())
                                    } else {
                                        v.into_owned()
                                    }
                                }
                                None => default_val
                                    .map(|d| interpolate_env_cow(d, lookup).into_owned())
                                    .unwrap_or_default(),
                            };
                            result.push_str(&val);
                        } else if default_val.is_some() && var_name.is_empty() {
                            result.push_str(&interpolate_env_cow(default_val.unwrap(), lookup));
                        } else {
                            // Invalid syntax or empty without default, preserve literal
                            result.push_str("${");
                            result.push_str(expr);
                            result.push('}');
                        }
                        continue;
                    } else {
                        // Unclosed '${'
                        result.push('$');
                        result.push('{');
                        continue;
                    }
                } else if next_ch == '$' {
                    chars.next();
                    result.push('$');
                    continue;
                }
            }
        }

        result.push(ch);
    }

    std::borrow::Cow::Owned(result)
}

/// Redact sensitive tokens and passwords from configuration strings, logs, or error traces.
pub fn scrub_credentials(text: &str) -> String {
    let mut result = text.to_string();

    // 1. Redact Bearer tokens
    result = replace_bearer(&result);

    // 2. Redact Basic authorization tokens
    result = replace_basic_auth(&result);

    // 3. Redact credentials embedded in URLs
    result = replace_url_credentials(&result);

    // 4. Redact npm / ghp tokens
    result = replace_npm_tokens(&result);

    // 5. Redact :_authToken=<val> and other key-value credentials
    for key in &[
        "_authtoken",
        "_authToken",
        "authtoken",
        "password",
        "_password",
        "secret",
        "token",
        "_auth",
        "npm_token",
        "ci_auth_key",
        "auth_key",
    ] {
        result = replace_kv_pairs(&result, key);
    }

    result
}

#[inline]
fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Checks if a key name corresponds to a sensitive credential.
pub fn is_sensitive_credential_key(key: &str) -> bool {
    let raw = key.as_bytes();
    if raw.len() < 4 {
        return false;
    }
    let mut stack = [0u8; 128];
    let mut heap = Vec::new();
    let lower: &mut [u8] = if raw.len() <= stack.len() {
        &mut stack[..raw.len()]
    } else {
        heap.resize(raw.len(), 0);
        &mut heap
    };
    let mut mask = 0u32;
    for (dst, &b) in lower.iter_mut().zip(raw.iter()) {
        let lb = b.to_ascii_lowercase();
        *dst = lb;
        if lb.is_ascii_lowercase() {
            mask |= 1u32 << (lb - b'a');
        }
    }

    const fn lmask(s: &[u8]) -> u32 {
        let mut m = 0u32;
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c.is_ascii_lowercase() {
                m |= 1u32 << (c - b'a');
            }
            i += 1;
        }
        m
    }

    const MASK_PASSWORD: u32 = lmask(b"password");
    const MASK_SECRET: u32 = lmask(b"secret");
    const MASK_TOKEN: u32 = lmask(b"token");
    const MASK_APIKEY: u32 = lmask(b"apikey");
    const MASK_AUTH: u32 = lmask(b"auth");

    if (mask & MASK_PASSWORD) == MASK_PASSWORD && bytes_contain(lower, b"password") {
        return true;
    }
    if (mask & MASK_SECRET) == MASK_SECRET && bytes_contain(lower, b"secret") {
        return true;
    }
    if (mask & MASK_TOKEN) == MASK_TOKEN && bytes_contain(lower, b"token") {
        return true;
    }
    if (mask & MASK_APIKEY) == MASK_APIKEY
        && (bytes_contain(lower, b"apikey") || bytes_contain(lower, b"api_key"))
    {
        return true;
    }
    if (mask & MASK_AUTH) == MASK_AUTH && bytes_contain(lower, b"auth") {
        if bytes_contain(lower, b"auth_key")
            || bytes_contain(lower, b"auth_token")
            || bytes_contain(lower, b"_authtoken")
            || bytes_contain(lower, b"_auth")
        {
            return true;
        }
        return !bytes_contain(lower, b"author")
            && !bytes_contain(lower, b"auth-type")
            && !bytes_contain(lower, b"auth_type");
    }
    false
}

/// Masks a credential for display (e.g. "npm_1234567890abcdef" -> "npm_***cdef").
pub fn mask_credential(token: &str) -> String {
    let char_count = token.chars().count();
    if char_count == 0 {
        return String::new();
    }
    if char_count <= 6 {
        return "[REDACTED]".to_string();
    }
    let prefix = if token.starts_with("npm_") {
        "npm_***"
    } else if token.starts_with("ghp_") {
        "ghp_***"
    } else {
        "***"
    };
    let skip_count = char_count.saturating_sub(4);
    let tail_start = token.char_indices().nth(skip_count).map(|(i, _)| i).unwrap_or(0);
    let tail = &token[tail_start..];
    format!("{prefix}{tail}")
}

fn replace_bearer(text: &str) -> String {
    let mut out = String::new();
    let lower = text.to_ascii_lowercase();
    let mut last_idx = 0;

    for (idx, _) in lower.match_indices("bearer ") {
        if idx < last_idx {
            continue;
        }
        out.push_str(&text[last_idx..idx + 7]);
        let remainder = &text[idx + 7..];
        let end_token = remainder
            .find(|c: char| {
                c.is_whitespace() || c == '"' || c == '\'' || c == '\n' || c == '\r' || c == ';'
            })
            .unwrap_or(remainder.len());
        out.push_str("[REDACTED]");
        last_idx = idx + 7 + end_token;
    }
    out.push_str(&text[last_idx..]);
    out
}

fn replace_basic_auth(text: &str) -> String {
    let mut out = String::new();
    let lower = text.to_ascii_lowercase();
    let mut last_idx = 0;

    for (idx, _) in lower.match_indices("basic ") {
        if idx < last_idx {
            continue;
        }
        out.push_str(&text[last_idx..idx + 6]);
        let remainder = &text[idx + 6..];
        let end_token = remainder
            .find(|c: char| {
                c.is_whitespace() || c == '"' || c == '\'' || c == '\n' || c == '\r' || c == ';'
            })
            .unwrap_or(remainder.len());
        out.push_str("[REDACTED]");
        last_idx = idx + 6 + end_token;
    }
    out.push_str(&text[last_idx..]);
    out
}

fn replace_url_credentials(text: &str) -> String {
    let mut out = String::new();
    let mut last_idx = 0;
    let mut curr_idx = 0;

    while curr_idx < text.len() {
        let next_http = text[curr_idx..].find("http://").map(|i| curr_idx + i);
        let next_https = text[curr_idx..].find("https://").map(|i| curr_idx + i);

        let next_match = match (next_http, next_https) {
            (Some(i1), Some(i2)) => {
                if i1 < i2 {
                    Some((i1, "http://"))
                } else {
                    Some((i2, "https://"))
                }
            }
            (Some(i1), None) => Some((i1, "http://")),
            (None, Some(i2)) => Some((i2, "https://")),
            (None, None) => None,
        };

        let Some((abs_scheme_idx, scheme)) = next_match else {
            break;
        };

        let after_scheme_idx = abs_scheme_idx + scheme.len();
        let after_scheme = &text[after_scheme_idx..];
        let end_auth = after_scheme.find(|c: char| {
            c == '/'
                || c == '?'
                || c == '#'
                || c.is_whitespace()
                || c == '"'
                || c == '\''
                || c == '\\'
                || c == '\n'
                || c == '\r'
        });
        let auth_slice = match end_auth {
            Some(len) => &after_scheme[..len],
            None => after_scheme,
        };

        if let Some(at_idx) = auth_slice.find('@') {
            let userinfo = &auth_slice[..at_idx];
            out.push_str(&text[last_idx..after_scheme_idx]);
            if let Some((user, _pass)) = userinfo.split_once(':') {
                out.push_str(user);
                out.push_str(":[REDACTED]");
            } else {
                out.push_str("[REDACTED]");
            }
            out.push('@');
            last_idx = after_scheme_idx + at_idx + 1;
            curr_idx = last_idx;
        } else {
            curr_idx = after_scheme_idx;
        }
    }
    out.push_str(&text[last_idx..]);
    out
}

fn replace_npm_tokens(text: &str) -> String {
    let mut out = String::new();
    let mut last_idx = 0;

    for (idx, _) in text.match_indices("npm_") {
        if idx < last_idx {
            continue;
        }
        let remainder = &text[idx + 4..];
        let end_token = remainder
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .unwrap_or(remainder.len());
        if end_token >= 16 {
            out.push_str(&text[last_idx..idx]);
            out.push_str("npm_[REDACTED]");
            last_idx = idx + 4 + end_token;
        }
    }
    out.push_str(&text[last_idx..]);
    out
}

fn replace_kv_pairs(text: &str, key_name: &str) -> String {
    let mut out = String::new();
    let lower = text.to_ascii_lowercase();
    let mut last_idx = 0;

    for (idx, _) in lower.match_indices(key_name) {
        if idx < last_idx {
            continue;
        }
        let after_key = &text[idx + key_name.len()..];
        let mut chars = after_key.char_indices().peekable();
        while let Some(&(_, c)) = chars.peek() {
            if c == ' ' || c == '\t' {
                chars.next();
            } else {
                break;
            }
        }
        let sep_match = match chars.peek() {
            Some(&(sep_idx, '=')) | Some(&(sep_idx, ':')) => Some(sep_idx),
            _ => None,
        };
        if sep_match.is_some() {
            chars.next(); // consume '=' or ':'
            while let Some(&(_, c)) = chars.peek() {
                if c == ' ' || c == '\t' {
                    chars.next();
                } else {
                    break;
                }
            }
            let val_start = chars.peek().map(|&(i, _)| i).unwrap_or(after_key.len());
            let val_slice = &after_key[val_start..];
            if val_slice.starts_with('"') || val_slice.starts_with('\'') {
                let quote = val_slice.chars().next().unwrap();
                let inner = &val_slice[1..];
                let mut closing_offset = None;
                let mut escaped = false;
                for (ci, ch) in inner.char_indices() {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if ch == '\\' {
                        escaped = true;
                    } else if ch == quote {
                        closing_offset = Some(ci);
                        break;
                    } else if ch == '\n' || ch == '\r' {
                        break;
                    }
                }
                let (val_len, replacement) = match closing_offset {
                    Some(end_q) => (1 + end_q + 1, format!("{quote}[REDACTED]{quote}")),
                    None => {
                        let end_line = val_slice
                            .find(['\n', '\r'])
                            .unwrap_or(val_slice.len());
                        (end_line, format!("{quote}[REDACTED]{quote}"))
                    }
                };
                out.push_str(&text[last_idx..idx + key_name.len() + val_start]);
                out.push_str(&replacement);
                last_idx = idx + key_name.len() + val_start + val_len;
            } else {
                let end_token = val_slice
                    .find(|c: char| {
                        c.is_whitespace()
                            || c == ';'
                            || c == '&'
                            || c == '\n'
                            || c == '\r'
                    })
                    .unwrap_or(val_slice.len());

                out.push_str(&text[last_idx..idx + key_name.len() + val_start]);
                out.push_str("[REDACTED]");
                last_idx = idx + key_name.len() + val_start + end_token;
            }
        }
    }
    out.push_str(&text[last_idx..]);
    out
}

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Represents an individual rule for proxy bypass matching (NO_PROXY).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoProxyRule {
    /// Wildcard `*`: matches every target
    All,
    /// Domain/hostname suffix, e.g. `.example.com`, `example.com`, `localhost`
    Domain {
        suffix: String,
        port: Option<u16>,
    },
    /// Exact IP address with optional port
    ExactIp {
        ip: IpAddr,
        port: Option<u16>,
    },
    /// IPv4 CIDR network subnet
    Ipv4Cidr {
        network: u32,
        mask: u32,
        port: Option<u16>,
    },
    /// IPv6 CIDR network subnet
    Ipv6Cidr {
        network: u128,
        mask: u128,
        port: Option<u16>,
    },
}

impl NoProxyRule {
    pub fn parse(entry: &str) -> Option<Self> {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return None;
        }

        if trimmed == "*" {
            return Some(Self::All);
        }

        // Check for CIDR: e.g. 10.0.0.0/8 or 10.0.0.0/8:8080 or fd00::/8
        if let Some((cidr_part, maybe_port)) = trimmed.split_once(':') {
            if cidr_part.contains('/') && maybe_port.chars().all(|c| c.is_ascii_digit()) {
                let port = maybe_port.parse::<u16>().ok();
                if let Some(rule) = Self::parse_cidr(cidr_part, port) {
                    return Some(rule);
                }
            }
        }
        if trimmed.contains('/') {
            if let Some(rule) = Self::parse_cidr(trimmed, None) {
                return Some(rule);
            }
        }

        // Check for IPv6 bracketed with port: [::1]:8080 or [::1]
        if let Some(stripped) = trimmed.strip_prefix('[') {
            if let Some((ip_str, rest)) = stripped.split_once(']') {
                let port = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                let clean_ip = ip_str.trim();
                if let Ok(ip) = clean_ip.parse::<IpAddr>() {
                    return Some(Self::ExactIp { ip, port });
                }
            }
        }

        // Check for host:port
        let (host_part, port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
            if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') {
                (h, p.parse::<u16>().ok())
            } else {
                (trimmed, None)
            }
        } else {
            (trimmed, None)
        };

        // Check if host_part is an exact IP
        let clean_host = host_part.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            return Some(Self::ExactIp { ip, port });
        }

        // Domain / hostname rule
        let norm_host = host_part.to_ascii_lowercase();
        let norm_suffix = norm_host
            .trim_start_matches('*')
            .trim_end_matches('.')
            .to_string();

        if norm_suffix.is_empty() {
            return Some(Self::All);
        }

        Some(Self::Domain {
            suffix: norm_suffix,
            port,
        })
    }

    fn parse_cidr(cidr: &str, port: Option<u16>) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.split_once('/')?;
        let clean_ip_str = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
        let prefix_len = prefix_str.parse::<u32>().ok()?;

        if let Ok(ipv4) = clean_ip_str.parse::<Ipv4Addr>() {
            if prefix_len > 32 {
                return None;
            }
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            let network = u32::from(ipv4) & mask;
            return Some(Self::Ipv4Cidr {
                network,
                mask,
                port,
            });
        }

        if let Ok(ipv6) = clean_ip_str.parse::<Ipv6Addr>() {
            if prefix_len > 128 {
                return None;
            }
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            let network = u128::from(ipv6) & mask;
            return Some(Self::Ipv6Cidr {
                network,
                mask,
                port,
            });
        }

        None
    }

    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
        match self {
            Self::All => true,
            Self::ExactIp { ip, port: rule_port } => {
                if rule_port.is_some() && *rule_port != port {
                    return false;
                }
                if let Ok(target_ip) = clean_host.parse::<IpAddr>() {
                    target_ip == *ip
                } else {
                    false
                }
            }
            Self::Ipv4Cidr { network, mask, port: rule_port } => {
                if rule_port.is_some() && *rule_port != port {
                    return false;
                }
                if let Ok(target_ip) = clean_host.parse::<Ipv4Addr>() {
                    (u32::from(target_ip) & mask) == *network
                } else {
                    false
                }
            }
            Self::Ipv6Cidr { network, mask, port: rule_port } => {
                if rule_port.is_some() && *rule_port != port {
                    return false;
                }
                if let Ok(target_ip) = clean_host.parse::<Ipv6Addr>() {
                    (u128::from(target_ip) & mask) == *network
                } else {
                    false
                }
            }
            Self::Domain { suffix, port: rule_port } => {
                if rule_port.is_some() && *rule_port != port {
                    return false;
                }
                let host_domain = clean_host.trim_end_matches('.').to_ascii_lowercase();
                let clean_suffix = suffix.trim_start_matches('.').to_ascii_lowercase();

                if host_domain == clean_suffix {
                    return true;
                }
                if host_domain.ends_with(&format!(".{clean_suffix}")) {
                    return true;
                }
                false
            }
        }
    }
}

/// Matcher that evaluates target URLs or host/port pairs against configured NO_PROXY rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoProxyMatcher {
    rules: Vec<NoProxyRule>,
}

impl NoProxyMatcher {
    pub fn parse(no_proxy_str: &str) -> Self {
        let mut rules = Vec::new();
        for item in no_proxy_str.split(&[',', ' ', ';'][..]) {
            if let Some(rule) = NoProxyRule::parse(item) {
                rules.push(rule);
            }
        }
        Self { rules }
    }

    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        self.rules.iter().any(|r| r.matches(host, port))
    }

    pub fn matches_url(&self, url: &Url) -> bool {
        let host = match url.host_str() {
            Some(h) => h,
            None => return false,
        };
        let port = url.port_or_known_default();
        self.matches(host, port)
    }
}
