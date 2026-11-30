//! Offline validation of `bridges.yaml` and the embedded migrations.
//!
//! This module reads text the caller already has. It does not open a socket
//! or a database connection.

use enki_proto::load_bridges_yaml;

use crate::migrations;

/// Validate bridge invariants and the embedded migration set.
///
/// `file_enabled` must stay false. A true flag is a failed check even when
/// every exit criterion would otherwise be met.
pub fn check_deployment(bridges_yaml: &str) -> Result<String, String> {
    let document = load_bridges_yaml(bridges_yaml).map_err(|error| error.to_string())?;
    if document.file_enabled {
        return Err(
            "file_enabled must stay false until offline enrollment exit criteria are met".into(),
        );
    }
    let migrations = migrations();
    if migrations.len() != 3 {
        return Err(format!("expected 3 migrations, found {}", migrations.len()));
    }
    let mut report = format!(
        "\
bridges: ok
schema: {schema}
file_enabled: false
bridge_count: {count}
migrations: {count_migrations}
",
        schema = document.schema,
        count = document.bridges.len(),
        count_migrations = migrations.len(),
    );
    for (index, sql) in migrations.iter().enumerate() {
        let number = index + 1;
        if sql.trim().is_empty() || !sql.contains("CREATE TABLE") {
            return Err(format!("migration {number} is incomplete"));
        }
        report.push_str(&format!("migration_{number:04}: ok\n"));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_bridges_and_migrations_pass() {
        let report = check_deployment(include_str!("../../bridges.yaml")).unwrap();
        assert!(report.contains("file_enabled: false"));
        assert!(report.contains("migrations: 3"));
        assert!(report.contains("migration_0001: ok"));
        assert!(report.contains("migration_0003: ok"));
        assert!(report.contains("bridge_count: 3"));
    }

    #[test]
    fn enabling_the_bridge_file_fails_the_check() {
        let text =
            include_str!("../../bridges.yaml").replace("file_enabled: false", "file_enabled: true");
        assert!(check_deployment(&text).is_err());
    }
}
