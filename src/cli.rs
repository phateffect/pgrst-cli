use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use clap::{ArgGroup, Parser, Subcommand, error::ErrorKind};
use serde::Serialize;

use crate::auth;
use crate::config::Config;
use crate::error::AppError;

#[derive(Debug, Parser)]
#[command(name = "pgrst", version, about = "Auth-aware PostgREST CLI")]
pub struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[arg(long, global = true, conflicts_with = "interactive")]
    pub non_interactive: bool,
    #[arg(long, global = true)]
    pub interactive: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Login {
        database: String,
        #[arg(long)]
        force: bool,
    },
    #[command(group(ArgGroup::new("target").required(true).args(["database", "all"])))]
    Logout {
        database: Option<String>,
        #[arg(long)]
        all: bool,
    },
    Databases {
        #[arg(long)]
        json: bool,
    },
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    #[command(external_subcommand)]
    Request(Vec<OsString>),
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    Status { database: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interaction {
    Interactive,
    NonInteractive,
}

impl Cli {
    pub fn interaction(&self) -> Interaction {
        if self.interactive {
            Interaction::Interactive
        } else if self.non_interactive || !std::io::stdin().is_terminal() {
            Interaction::NonInteractive
        } else {
            Interaction::Interactive
        }
    }
}

#[derive(Clone, Debug, Parser)]
#[command(name = "pgrst")]
pub struct RequestArgs {
    pub database: String,
    pub method: String,
    pub path: String,
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,
    #[arg(short = 'd', long = "data", value_name = "DATA")]
    pub data: Option<String>,
    #[arg(short = 'i', long = "include")]
    pub include: bool,
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: Option<u64>,
}

impl RequestArgs {
    pub fn parse_external(args: Vec<OsString>) -> Result<Self, AppError> {
        let values = std::iter::once(OsString::from("pgrst")).chain(args);
        Self::try_parse_from(values).map_err(|error| {
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = error.print();
                std::process::exit(0);
            }
            AppError::invalid(error.to_string())
        })
    }
}

#[derive(Serialize)]
struct DatabaseEntry {
    database: String,
    server: String,
    url: String,
}

pub fn print_databases(
    config: &Config,
    json: bool,
    writer: &mut impl Write,
) -> Result<(), AppError> {
    let entries = config
        .databases
        .keys()
        .map(|database| {
            let resolved = config.resolve(database)?;
            let url = resolved.database_url().to_string();
            Ok(DatabaseEntry {
                database: database.clone(),
                server: resolved.server,
                url,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;

    let output = if json {
        format!(
            "{}\n",
            serde_json::to_string(&entries).map_err(|error| AppError::internal(format!(
                "cannot encode database list: {error}"
            )))?
        )
    } else {
        let mut output = "DATABASE  SERVER  URL\n".to_string();
        for entry in entries {
            output.push_str(&format!(
                "{:<9} {:<7} {}\n",
                entry.database, entry.server, entry.url
            ));
        }
        output
    };
    writer.write_all(output.as_bytes()).or_else(|error| {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            Ok(())
        } else {
            Err(AppError::internal(format!("cannot write output: {error}")))
        }
    })
}

pub async fn handle_auth(
    config: &Config,
    command: AuthCommand,
    store: &auth::store::TokenStore,
    output: &mut impl Write,
) -> Result<(), AppError> {
    match command {
        AuthCommand::Status { database } => auth::status(config, &database, store, output).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dynamic_request_command() {
        let cli = Cli::try_parse_from([
            "pgrst",
            "--non-interactive",
            "foo",
            "get",
            "/sellers?limit=10",
            "-H",
            "Accept: application/json",
            "-d",
            "{}",
            "--timeout",
            "12",
        ])
        .unwrap();
        assert_eq!(cli.interaction(), Interaction::NonInteractive);
        let Command::Request(args) = cli.command else {
            panic!("expected request command");
        };
        let request = RequestArgs::parse_external(args).unwrap();
        assert_eq!(request.database, "foo");
        assert_eq!(request.method, "get");
        assert_eq!(request.path, "/sellers?limit=10");
        assert_eq!(request.headers, ["Accept: application/json"]);
        assert_eq!(request.data.as_deref(), Some("{}"));
        assert_eq!(request.timeout, Some(12));
    }

    #[test]
    fn validates_logout_target() {
        assert!(Cli::try_parse_from(["pgrst", "logout"]).is_err());
        assert!(Cli::try_parse_from(["pgrst", "logout", "foo"]).is_ok());
        assert!(Cli::try_parse_from(["pgrst", "logout", "--all"]).is_ok());
        assert!(Cli::try_parse_from(["pgrst", "logout", "foo", "--all"]).is_err());
    }

    #[test]
    fn parses_reserved_commands() {
        assert!(Cli::try_parse_from(["pgrst", "login", "foo", "--force"]).is_ok());
        assert!(Cli::try_parse_from(["pgrst", "databases", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["pgrst", "auth", "status", "foo"]).is_ok());
    }
}
