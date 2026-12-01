use anyhow::Result;
use reqwest::Url;
use std::path::Path;

use super::client_helper::{format_http_error, CommandClient, RegistryAuth};

pub(crate) async fn run(
    current_dir: &Path,
    registry: Option<String>,
    scope: Option<String>,
) -> Result<()> {
    let config = rnpm_config::Config::load(Some(current_dir)).unwrap_or_default();
    let registry_url = if let Some(ref reg_str) = registry {
        Url::parse(reg_str).map_err(|e| {
            anyhow::anyhow!("npm error code EINVALIDURL\nnpm error Invalid registry URL: {e}")
        })?
    } else if let Some(ref sc) = scope {
        let sc_norm = if sc.starts_with('@') {
            sc.clone()
        } else {
            format!("@{sc}")
        };
        config
            .npmrc
            .scoped_registries
            .get(&sc_norm.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| config.npmrc.registry.clone())
    } else {
        config.npmrc.registry.clone()
    };

    let token = config.npmrc.get_auth_token(&registry_url);
    let token = match token {
        Some(t) => t.to_string(),
        None => {
            let registry_url = display_url(&registry_url);
            return Err(anyhow::anyhow!(
                "npm error code ENEEDAUTH\nnpm error need auth not logged in to {registry_url}, so can't log out"
            ));
        }
    };

    let mut endpoint = registry_url.clone();
    endpoint.set_fragment(None);
    endpoint
        .path_segments_mut()
        .map_err(|_| anyhow::anyhow!("npm error code EINVALIDURL\nnpm error Invalid logout endpoint"))?
        .pop_if_empty()
        .extend(["-", "user", "token"]);
    let mut target = endpoint.clone();
    target
        .path_segments_mut()
        .map_err(|_| anyhow::anyhow!("npm error code EINVALIDURL\nnpm error Invalid logout endpoint"))?
        .push(&token);
    let mut client = CommandClient::with_config(config, Some(registry_url.as_str()))?;
    client.auth = Some(RegistryAuth::Bearer(token));
    let resp = client
        .request(reqwest::Method::DELETE, target, None)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;

    if !resp.status().is_success() {
        // A registry can echo the request path in its response body.
        return Err(format_http_error("DELETE", &display_url(&endpoint), resp.status(), ""));
    }

    let auth_key = auth_key_for_registry(&registry_url);
    let user_npmrc = rnpm_config::get_default_user_npmrc();
    if user_npmrc.is_file() {
        rnpm_config::delete_config_value_from_file(&user_npmrc, &auth_key)?;
        if std::fs::read_to_string(&user_npmrc)?.trim().is_empty() {
            std::fs::remove_file(&user_npmrc)?;
        }
    }
    let local_npmrc = current_dir.join(".npmrc");
    if local_npmrc.is_file() {
        let _ = rnpm_config::delete_config_value_from_file(&local_npmrc, &auth_key);
    }

    Ok(())
}

fn display_url(url: &Url) -> Url {
    let mut output = url.clone();
    let _ = output.set_username("");
    let _ = output.set_password(None);
    output.set_query(None);
    output.set_fragment(None);
    output
}

pub(crate) fn auth_key_for_registry(registry: &Url) -> String {
    let host = registry.host_str().unwrap_or_default();
    let port = registry.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = if registry.path().is_empty() {
        "/".to_string()
    } else {
        format!("{}/", registry.path().trim_end_matches('/'))
    };
    format!("//{host}{port}{path}:_authToken")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_diagnostic_omits_credentials() {
        let url = Url::parse("https://dummy:dummy@example.test/npm/?token=dummy#dummy").unwrap();
        assert_eq!(display_url(&url).as_str(), "https://example.test/npm/");
    }
}
