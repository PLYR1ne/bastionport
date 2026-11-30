//! Metadata-only relay binary.
//!
//! `check` validates the per-org limit policy and the loopback listen address.
//! `serve` binds `127.0.0.1` and accepts mutual TLS only. It does not start
//! when the certificate, key, or client pin is missing.

#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use enki_proto::{
    bind_loopback_port, decode_hex_array, parse_cli, CertifiedIdentity, ClientPinSet, SpkiPin,
    BRAND, LOOPBACK_V4,
};
use enki_relay::{parse_relay_config, serve_one, OrgRateLimiter, RelaySettings, SessionBroker};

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
            BRAND.version_banner("relay", env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }
    let settings = match load_settings(parsed.option("config")) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    match parsed.command.as_deref() {
        Some("check") => match settings.report() {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(1)
            }
        },
        Some("serve") => match run_serve(settings) {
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
            let command = BRAND.command_name("relay");
            eprintln!("usage: {command} --help");
            ExitCode::from(2)
        }
    }
}

fn load_settings(path: Option<&str>) -> Result<RelaySettings, String> {
    match path {
        Some(path) => {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            parse_relay_config(&text).map_err(|error| error.to_string())
        }
        None => Ok(RelaySettings::defaults()),
    }
}

fn run_serve(settings: RelaySettings) -> Result<std::convert::Infallible, String> {
    if !settings.mtls_ready() {
        return Err(
            "serve requires identity_cert, identity_key, and client_pin; mtls is mandatory"
                .to_string(),
        );
    }
    let policy = settings.policy().map_err(|error| error.to_string())?;
    let identity = load_identity(
        settings.identity_cert.as_deref().unwrap(),
        settings.identity_key.as_deref().unwrap(),
    )?;
    let clients = load_pin(settings.client_pin.as_deref().unwrap())?;
    let broker = Mutex::new(SessionBroker::new(OrgRateLimiter::new(policy)));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async move {
        let (listener, addr) = bind_loopback_port(settings.listen_port)
            .await
            .map_err(|error| error.to_string())?;
        println!("listening {addr} mtls=required host={LOOPBACK_V4}");
        loop {
            let now = unix_now();
            match serve_one(&broker, &listener, &identity, &clients, now).await {
                Ok(permit) => println!("forwarded {}", permit.session_id),
                Err(error) => eprintln!("{error}"),
            }
        }
    })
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn help_text() -> String {
    let banner = BRAND.version_banner("relay", env!("CARGO_PKG_VERSION"));
    let command = BRAND.command_name("relay");
    format!(
        "\
{banner}
Metadata-only rendezvous relay. The default listen address is {LOOPBACK_V4}.
Mutual TLS is required. Frame contents are not inspected.

Usage:
  {command} --help
  {command} --version
  {command} check [--config <path>]
  {command} serve [--config <path>]
"
    )
}
