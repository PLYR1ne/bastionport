//! User-facing product names.
//!
//! [`BRAND`] is the only place crates read a display name, a CLI prefix, a
//! config directory, a user-agent token, or a homepage. [`CODENAME`] stays the
//! internal name until trademark clearance. A public rename edits this file.

/// Product names, CLI tokens, and the homepage placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrandMetadata {
    pub codename: &'static str,
    pub display_name: &'static str,
    pub cli_prefix: &'static str,
    pub config_dir_name: &'static str,
    pub user_agent_prefix: &'static str,
    pub homepage_url: &'static str,
}

/// Internal codename. Governance records use this word. It is not a trademark.
pub const CODENAME: &str = "ENKI";

/// Name printed in help, version banners, and the tray. Pre-release, this matches
/// [`CODENAME`]. The public brand replaces it here after clearance.
pub const DISPLAY_NAME: &str = "ENKI";

/// Lowercase token for binaries, config directories, and package labels.
pub const CLI_PREFIX: &str = "enki";

/// Single path segment for on-disk configuration. No absolute path and no slash.
pub const CONFIG_DIR_NAME: &str = "enki";

/// Token at the start of a User-Agent string. No URL.
pub const USER_AGENT_PREFIX: &str = "ENKI";

/// Homepage placeholder. `TBD` is not a production URL.
pub const HOMEPAGE_URL: &str = "TBD";

/// The brand every crate should read.
pub const BRAND: BrandMetadata = BrandMetadata {
    codename: CODENAME,
    display_name: DISPLAY_NAME,
    cli_prefix: CLI_PREFIX,
    config_dir_name: CONFIG_DIR_NAME,
    user_agent_prefix: USER_AGENT_PREFIX,
    homepage_url: HOMEPAGE_URL,
};

impl BrandMetadata {
    pub const fn current() -> Self {
        BRAND
    }

    /// Branded command name, for example `enki-agent`.
    pub fn command_name(self, component: &str) -> String {
        format!("{}-{component}", self.cli_prefix)
    }

    /// Version banner shared by the binaries.
    pub fn version_banner(self, component: &str, version: &str) -> String {
        format!(
            "{command} {version} ({display})\ncodename: {codename}\nhomepage: {homepage}\nconfig_dir: {config}\nuser_agent: {agent}",
            command = self.command_name(component),
            display = self.display_name,
            codename = self.codename,
            homepage = self.homepage_url,
            config = self.config_dir_name,
            agent = self.user_agent(component, version),
        )
    }

    /// `PREFIX/version (component)`.
    pub fn user_agent(self, component: &str, version: &str) -> String {
        format!("{}/{} ({component})", self.user_agent_prefix, version)
    }
}

/// True when `value` would publish a real homepage or an embedded secret.
pub fn brand_field_is_public_safe(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.contains("://") || lower.contains("http:") || lower.contains("https:") {
        return false;
    }
    const SECRET_MARKERS: &[&str] = &[
        "begin private",
        "begin rsa",
        "api_key",
        "api-key",
        "secret",
        "password",
        "ghp_",
        "sk_live",
        "akia",
        "xoxb-",
        "xoxp-",
    ];
    !SECRET_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// True when `value` is one path segment: letters, digits, and hyphens.
pub fn is_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_constants_are_consistent_and_carry_no_secrets_or_production_urls() {
        let brand = BrandMetadata::current();
        assert_eq!(brand, BRAND);
        assert_eq!(brand.codename, CODENAME);
        assert_eq!(brand.display_name, DISPLAY_NAME);
        assert_eq!(brand.cli_prefix, CLI_PREFIX);
        assert_eq!(brand.config_dir_name, CONFIG_DIR_NAME);
        assert_eq!(brand.user_agent_prefix, USER_AGENT_PREFIX);
        assert_eq!(brand.homepage_url, HOMEPAGE_URL);

        for field in [
            CODENAME,
            DISPLAY_NAME,
            CLI_PREFIX,
            CONFIG_DIR_NAME,
            USER_AGENT_PREFIX,
            HOMEPAGE_URL,
        ] {
            assert!(!field.is_empty());
            assert!(
                brand_field_is_public_safe(field),
                "{field} leaks a secret or a production URL"
            );
            assert!(!field.contains('/'), "{field} embeds a path or URL");
            assert!(!field.contains(' '), "{field} embeds whitespace");
        }

        assert!(is_path_segment(CLI_PREFIX));
        assert!(is_path_segment(CONFIG_DIR_NAME));
        assert_eq!(CLI_PREFIX, CONFIG_DIR_NAME);
        assert_eq!(CLI_PREFIX, CODENAME.to_ascii_lowercase());
        assert_eq!(USER_AGENT_PREFIX, CODENAME);
        assert_eq!(HOMEPAGE_URL, "TBD");
        assert_eq!(DISPLAY_NAME, CODENAME);

        let banner = BRAND.version_banner("agent", "0.1.0");
        assert!(banner.contains("enki-agent 0.1.0"));
        assert!(banner.contains(DISPLAY_NAME));
        assert!(banner.contains("homepage: TBD"));
        assert!(banner.contains(&BRAND.user_agent("agent", "0.1.0")));
        assert!(!banner.to_ascii_lowercase().contains("https:"));
        assert!(!banner.to_ascii_lowercase().contains("http:"));
    }
}
