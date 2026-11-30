//! Local control-plane binary.
//!
//! `check` validates `bridges.yaml` and the embedded migrations. `serve` binds
//! `127.0.0.1` and requires mutual TLS. Postgres stays outside this process.

#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use enki_proto::{
    decode_hex_array, parse_cli, CertifiedIdentity, ClientPinSet, SpkiPin, BRAND, LOOPBACK_V4,
};
use enki_server::{
    check_deployment, parse_seed, require_loopback_postgres_dsn, run_control_plane,
    run_durable_control_plane, LocalControlPlane, PostgresStore, DEFAULT_LISTEN_PORT,
};

fn main() -> ExitCode {
    let parsed = match parse_cli(std::env::args()) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    if parsed.help {
        print!("{}", help_text());
        return ExitCode::SUCCESS;
    }
    if parsed.version {
        print!(
            "{}",
            BRAND.version_banner("server", env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }
    match parsed.command.as_deref() {
        Some("check") => {
            let path = parsed.option("bridges").unwrap_or("bridges.yaml");
            match fs::read_to_string(path) {
                Ok(text) => match check_deployment(&text) {
                    Ok(report) => {
                        print!("{report}");
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("{error}");
                        ExitCode::from(1)
                    }
                },
                Err(error) => {
                    eprintln!("check: {error}");
                    ExitCode::from(1)
                }
            }
        }
        Some("serve") => match run_serve(&parsed) {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(1)
            }
        },
        Some(command) => {
            eprintln!("unknown command {command}");
            ExitCode::from(2)
        }
        None => {
            let command = BRAND.command_name("server");
            eprintln!("usage: {command} --help");
            ExitCode::from(2)
        }
    }
}

fn run_serve(parsed: &enki_proto::CliRequest) -> Result<std::convert::Infallible, String> {
    let port = match parsed.option("port") {
        Some(value) => value
            .parse::<u16>()
            .map_err(|_| format!("invalid port {value}"))?,
        None => DEFAULT_LISTEN_PORT,
    };
    let cert = required(parsed, "cert")?;
    let key = required(parsed, "key")?;
    let pin = required(parsed, "client-pin")?;
    let lease_seed = required(parsed, "lease-seed")?;
    let enrollment_seed = required(parsed, "enrollment-seed")?;
    let identity = load_identity(cert, key)?;
    let clients = load_pin(pin)?;
    let lease = parse_seed(&fs::read(lease_seed).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    let enrollment = parse_seed(&fs::read(enrollment_seed).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    let in_memory = parsed.option("in-memory").is_some();
    let dsn = parsed.option("postgres-dsn");
    if in_memory && dsn.is_some() {
        return Err("serve accepts either --postgres-dsn or --in-memory".to_string());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    if in_memory {
        let mut plane =
            LocalControlPlane::bootstrap(&lease, &enrollment).map_err(|error| error.to_string())?;
        return runtime
            .block_on(run_control_plane(port, &identity, &clients, &mut plane))
            .map_err(|error| error.to_string());
    }
    let dsn =
        dsn.ok_or("serve requires --postgres-dsn with host 127.0.0.1, or --in-memory for tests")?;
    require_loopback_postgres_dsn(dsn).map_err(|error| error.to_string())?;
    let store = PostgresStore::connect(dsn).map_err(|error| error.to_string())?;
    let plane = LocalControlPlane::open(Arc::new(Mutex::new(store)), &lease, &enrollment)
        .map_err(|error| error.to_string())?;
    runtime
        .block_on(run_durable_control_plane(port, &identity, &clients, plane))
        .map_err(|error| error.to_string())
}

fn required<'a>(parsed: &'a enki_proto::CliRequest, name: &str) -> Result<&'a str, String> {
    parsed
        .option(name)
        .ok_or_else(|| format!("serve requires --{name}; mtls and owner-held seeds are mandatory"))
}

fn load_identity(cert_path: &str, key_path: &str) -> Result<CertifiedIdentity, String> {
    let cert = fs::read(cert_path).map_err(|error| error.to_string())?;
    let key = fs::read(key_path).map_err(|error| error.to_string())?;
    CertifiedIdentity::from_der(cert, key).map_err(|error| error.to_string())
}

fn load_pin(path: &str) -> Result<ClientPinSet, String> {
    let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let bytes = decode_hex_array::<32>(text.trim()).map_err(|error| error.to_string())?;
    Ok(ClientPinSet::only(SpkiPin::from_bytes(bytes)))
}

fn help_text() -> String {
    let banner = BRAND.version_banner("server", env!("CARGO_PKG_VERSION"));
    let command = BRAND.command_name("server");
    format!(
        "\
{banner}
Local sovereign control plane. The default listen address is {LOOPBACK_V4}.
Mutual TLS is required. Bridges stay disabled. `serve` persists to loopback Postgres.

Usage:
  {command} --help
  {command} --version
  {command} check [--bridges <path>]
  {command} serve --cert <der> --key <pkcs8> --client-pin <hex> --lease-seed <file> --enrollment-seed <file> --postgres-dsn <dsn> [--port <port>]
  {command} serve --in-memory --cert <der> --key <pkcs8> --client-pin <hex> --lease-seed <file> --enrollment-seed <file>
"
    )
}
