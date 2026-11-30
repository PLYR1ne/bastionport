//! Local control-plane binary.
//!
//! Prints the embedded Postgres migration count and exits. It does not open a
//! socket or a database connection.

#![forbid(unsafe_code)]

fn main() {
    let migrations = enki_server::migration_count();
    println!("enki-server local control plane ready ({migrations} postgres migration embedded)");
    println!("Postgres remains the system of record. This process does not open a connection.");
}
