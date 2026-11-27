pub mod auth;
pub mod cli;
pub mod config;
pub mod error;
pub mod transport;

use std::io::Write;
use std::path::PathBuf;

use auth::store::TokenStore;
use clap::Parser;
use cli::{Cli, Command, RequestArgs};
use config::Config;
use error::AppError;

pub async fn run() -> Result<(), AppError> {
    run_from(std::env::args_os(), std::env::var_os("PGRST_CONFIG")).await
}

pub async fn run_from<I, T>(args: I, env_config: Option<std::ffi::OsString>) -> Result<(), AppError>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let store = TokenStore::new(default_credential_dir()?);
    let mut stdout = std::io::stdout().lock();
    run_inner(args, env_config, &store, &mut stdout).await
}

#[cfg(test)]
pub(crate) async fn run_from_with_store<I, T>(
    args: I,
    env_config: Option<std::ffi::OsString>,
    store: &TokenStore,
    output: &mut impl Write,
) -> Result<(), AppError>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    run_inner(args, env_config, store, output).await
}

async fn run_inner<I, T>(
    args: I,
    env_config: Option<std::ffi::OsString>,
    store: &TokenStore,
    output: &mut impl Write,
) -> Result<(), AppError>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = Cli::parse_from(args);
    let config_path = config::config_path(cli.config.as_deref(), env_config)?;
    let config = Config::load(&config_path)?;
    config.emit_warnings();
    let interaction = cli.interaction();

    match cli.command {
        Command::Login { database, force } => {
            auth::login(&config, &database, force, interaction, store).await
        }
        Command::Logout { database, all } => auth::logout(&config, database, all, store).await,
        Command::Databases { json } => cli::print_databases(&config, json, output),
        Command::Auth { command } => cli::handle_auth(&config, command, store, output).await,
        Command::Request(args) => {
            let request = RequestArgs::parse_external(args)?;
            transport::execute(&config, request, interaction, store, output).await
        }
    }
}

pub fn default_credential_dir() -> Result<PathBuf, AppError> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Internal("HOME is not set".to_string()))?;
    Ok(PathBuf::from(home).join(".config/pgrst"))
}

#[cfg(test)]
mod acceptance;
