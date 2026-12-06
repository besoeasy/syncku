mod config;
mod crypto;
mod event;
mod rabta;
mod state;
mod sync;
mod util;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "syncku", version, about = "Sync a folder over Rabta relays")]
struct Cli {
    #[arg(default_value = ".")]
    folder: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,
    #[arg(short = 'q', long)]
    quiet: bool,
}

#[derive(Subcommand, Debug)]
enum Command { Init, Status }

fn init_logging(cli: &Cli) {
    let level = if cli.quiet { "warn" } else { match cli.verbose { 0 => "info", 1 => "debug", _ => "trace" } };
    std::env::set_var("RUST_LOG", level);
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default());
    builder.format_timestamp_millis();
    builder.init();
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(&cli);
    let folder = cli.folder.canonicalize().with_context(|| format!("folder not found: {}", cli.folder.display()))?;
    match cli.command {
        Some(Command::Init) => {
            let (config, machine) = config::ensure_config(&folder)?;
            println!("owner: {}", config.owner());
            println!("machine tag: {}", machine.tag);
            println!("relay: {}", config.relay_base());
        }
        Some(Command::Status) => {
            let config = config::Config::load(&folder)?;
            let state = state::State::load(&folder)?;
            println!("folder: {}", folder.display());
            println!("owner: {}", config.owner());
            println!("relay: {}", config.relay_base());
            println!("files tracked: {}", state.files.len());
        }
        None => {
            let (config, machine) = config::ensure_config(&folder)?;
            let mut ctx = sync::SyncCtx::new(folder, config, machine)?;
            ctx.run()?;
        }
    }
    Ok(())
}
