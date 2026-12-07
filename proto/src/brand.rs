//! User-facing product names.
//!
//! [`BRAND`] is the only place crates read a display name, a CLI prefix, a
//! config directory, a user-agent token, or a homepage. [`CODENAME`] stays the
//! internal name. The public name is [`DISPLAY_NAME`].

/// Product names, CLI tokens, and the homepage.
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

/// Name printed in help, version banners, and the tray.
pub const DISPLAY_NAME: &str = "Bastionport";

/// Lowercase token for user-facing CLI labels and the config directory.
/// Crate names, installed binaries, and the Unix service account stay `enki`.
pub const CLI_PREFIX: &str = "bastionport";

/// Single path segment for on-disk configuration. No absolute path and no slash.
pub const CONFIG_DIR_NAME: &str = "bastionport";

/// Token at the start of a User-Agent string. No URL.
pub const USER_AGENT_PREFIX: &str = "Bastionport";

/// The only homepage URL the brand allowlist accepts.
const ALLOWED_HOMEPAGE_URL: &str = "https://darkport.one/#bastionport";

/// Public homepage. The allowlist in [`brand_field_is_public_safe`] accepts this
/// exact string and rejects every other URL.
pub const HOMEPAGE_URL: &str = ALLOWED_HOMEPAGE_URL;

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

    /// Branded command label, for example `bastionport-agent`.
    /// The installed binary name stays `enki-agent`.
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

/// True when `value` carries no secret marker and no URL other than
/// `https://darkport.one/#bastionport`.
pub fn brand_field_is_public_safe(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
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
    if SECRET_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return false;
    }
    if lower.contains("://") || lower.contains("http:") || lower.contains("https:") {
        return value == ALLOWED_HOMEPAGE_URL;
    }
    true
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
    fn brand_constants_are_consistent_and_allow_only_the_cleared_homepage() {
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
        ] {
            assert!(!field.is_empty());
            assert!(
                brand_field_is_public_safe(field),
                "{field} leaks a secret or a production URL"
            );
            assert!(!field.contains('/'), "{field} embeds a path or URL");
            assert!(!field.contains(' '), "{field} embeds whitespace");
            assert!(!field.contains(':'), "{field} embeds a URL scheme");
        }

        assert_eq!(CODENAME, "ENKI");
        assert_eq!(DISPLAY_NAME, "Bastionport");
        assert_eq!(USER_AGENT_PREFIX, "Bastionport");
        assert_eq!(DISPLAY_NAME, USER_AGENT_PREFIX);
        assert_ne!(DISPLAY_NAME, CODENAME);
        assert_eq!(CLI_PREFIX, "bastionport");
        assert_eq!(CONFIG_DIR_NAME, "bastionport");
        assert_eq!(CLI_PREFIX, CONFIG_DIR_NAME);
        assert_ne!(CLI_PREFIX, CODENAME.to_ascii_lowercase());
        assert!(is_path_segment(CLI_PREFIX));
        assert!(is_path_segment(CONFIG_DIR_NAME));

        assert_eq!(HOMEPAGE_URL, "https://darkport.one/#bastionport");
        assert_eq!(HOMEPAGE_URL, ALLOWED_HOMEPAGE_URL);
        assert!(brand_field_is_public_safe(HOMEPAGE_URL));
        assert!(!HOMEPAGE_URL.contains(' '));

        let banner = BRAND.version_banner("agent", "0.1.0");
        assert!(banner.contains("bastionport-agent 0.1.0 (Bastionport)"));
        assert!(banner.contains("codename: ENKI"));
        assert!(banner.contains("homepage: https://darkport.one/#bastionport"));
        assert!(banner.contains("config_dir: bastionport"));
        assert!(banner.contains("user_agent: Bastionport/0.1.0 (agent)"));
        assert_eq!(banner.matches("://").count(), 1);
        assert!(!banner.to_ascii_lowercase().contains("http:"));
        assert!(!banner.to_ascii_lowercase().contains("password"));
        assert!(!banner.to_ascii_lowercase().contains("secret"));
    }

    #[test]
    fn homepage_allowlist_accepts_only_the_exact_cleared_url() {
        assert!(brand_field_is_public_safe(
            "https://darkport.one/#bastionport"
        ));

        let rejected = [
            "https://example.com",
            "https://darkport.one",
            "https://darkport.one/",
            "https://darkport.one/#bastion",
            "https://darkport.one/#bastionport/",
            "https://darkport.one/#bastionport/extra",
            "https://darkport.one/#bastionports",
            "https://darkport.one/#bastionport?x=1",
            "https://darkport.one/#bastionport#more",
            "https://darkport.one/#Bastionport",
            "HTTPS://darkport.one/#bastionport",
            "http://darkport.one/#bastionport",
            "https://darkport.one.evil/#bastionport",
            "https://darkport.one/#bastionward",
            " https://darkport.one/#bastionport",
            "https://darkport.one/#bastionport ",
            "https://darkport.one/#bastionport\n",
            "https://darkport.one/#bastionport/password",
            "http://127.0.0.1",
            "http://example",
            "not-a-url https://darkport.one/#bastionport",
            "password",
            "api_key",
            "api-key",
            "begin private key",
            "BEGIN RSA PRIVATE KEY",
        ];
        for value in rejected {
            assert!(
                !brand_field_is_public_safe(value),
                "{value} must stay off the homepage allowlist"
            );
        }

        // Token shapes are built from pieces so the source file does not hold
        // a contiguous credential the secret scan would treat as live.
        let github_token = concat!("gh", "p_", "abcdefghijklmnop");
        let live_key = concat!("sk_", "live_", "abcdefghijklmnop");
        let access_key = concat!("AK", "IA", "IOSFODNN7EXAMPLE");
        let bot_token = concat!("xo", "xb-", "1234567890");
        let user_token = concat!("xo", "xp-", "1234567890");
        let userinfo_url = concat!("https://user:", "pass@", "darkport.one/#bastionport");
        let leaked_homepage = format!("https://darkport.one/#bastionport {github_token}");
        for value in [
            github_token,
            live_key,
            access_key,
            bot_token,
            user_token,
            userinfo_url,
            leaked_homepage.as_str(),
        ] {
            assert!(
                !brand_field_is_public_safe(value),
                "{value} must stay off the homepage allowlist"
            );
        }

        assert!(brand_field_is_public_safe("Bastionport"));
        assert!(brand_field_is_public_safe("bastionport"));
        assert!(brand_field_is_public_safe("ENKI"));
        assert!(brand_field_is_public_safe("TBD"));
    }
}
