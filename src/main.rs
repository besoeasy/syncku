mod config;
mod crypto;
mod event;
mod rabta;
mod state;
mod sync;
mod util;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{Config, Machine};
use crate::sync::SyncCtx;

#[derive(Parser, Debug)]
#[command(
    name = "syncku",
    version,
    about = "Uncensorable Syncthing alternative that uses 10 MB RAM",
    subcommand_precedence_over_arg = true
)]
struct Cli {
    /// Folder to sync (defaults to the current directory)
    #[arg(value_name = "FOLDER")]
    folder: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,

    /// Show debug logs (-vv for trace)
    #[arg(long, short = 'v', global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Only show warnings and errors
    #[arg(long, short = 'q', global = true)]
    quiet: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Sync a folder (the default when no subcommand is given)
    Sync {
        /// Folder to sync (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// Create syncku.json and a machine tag, then exit
    Init {
        /// Folder to initialize (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// Show config, identity and state, then exit
    Status {
        /// Folder to inspect (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// Re-publish every file once
    Repair {
        /// Folder to repair (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// Generate a new machine tag, then exit
    NewTag {
        /// Folder whose machine tag is rotated (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let Cli {
        folder: top_folder,
        command,
        verbose,
        quiet,
    } = Cli::parse();

    let (command, sub_folder) = match command {
        Some(command) => {
            let folder = match &command {
                Command::Sync { folder }
                | Command::Init { folder }
                | Command::Status { folder }
                | Command::Repair { folder }
                | Command::NewTag { folder } => folder.clone(),
            };
            (Some(command), folder)
        }
        None => (None, None),
    };
    let folder = sub_folder
        .or(top_folder)
        .unwrap_or_else(|| PathBuf::from("."));

    init_logging(&folder, verbose, quiet);

    match command {
        Some(Command::Init { .. }) => init(&folder),
        Some(Command::Status { .. }) => sync::print_status(&folder),
        Some(Command::NewTag { .. }) => {
            let machine = Machine::rotate(&folder)?;
            println!("new machine tag: {}", machine.tag);
            Ok(())
        }
        Some(Command::Repair { .. }) => run_sync(folder, true, true),
        Some(Command::Sync { .. }) | None => run_sync(folder, false, false),
    }
}

fn init_logging(folder: &Path, verbose: u8, quiet: bool) {
    let config_level = Config::load_optional(folder)
        .ok()
        .flatten()
        .map(|config| config.log_level)
        .unwrap_or_else(|| "info".to_string());
    let default_level = if quiet {
        "warn"
    } else {
        match verbose {
            0 => config_level.as_str(),
            1 => "debug",
            _ => "trace",
        }
    };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default_level))
        .format(|buf, record| {
            use std::io::Write;
            let level = record.level();
            let style = buf.default_level_style(level);
            writeln!(
                buf,
                "{} {style}{:<5}{style:#} {}",
                buf.timestamp_millis(),
                level,
                record.args()
            )
        })
        .init();
}

fn init(folder: &Path) -> Result<()> {
    std::fs::create_dir_all(folder)
        .with_context(|| format!("create {}", folder.display()))?;
    let path = Config::path(folder);
    if path.exists() {
        bail!("{} already exists; remove it first", path.display());
    }
    let config = Config::create(folder, None)?;
    let machine = Machine::load_or_create(folder)?;
    println!("created {}", path.display());
    println!("owner:       {}", config.owner());
    println!("machine tag: {}", machine.tag);
    println!("relay:       {}", config.relay_base());
    println!("copy syncku.json to the same folder on other machines to join");
    Ok(())
}

fn run_sync(folder: PathBuf, once: bool, force: bool) -> Result<()> {
    if !folder.exists() {
        bail!("folder does not exist: {}", folder.display());
    }
    let config = match Config::load_optional(&folder)? {
        Some(config) => config,
        None => {
            println!(
                "no syncku.json in {}; creating a new identity",
                folder.display()
            );
            println!("copy syncku.json to the same folder on other machines to join");
            Config::create(&folder, None)?
        }
    };
    let machine = Machine::load_or_create(&folder)?;
    let idle_secs = config.idle_timeout_secs;
    let forever = idle_secs == 0;
    let idle_timeout = if forever {
        Duration::from_secs(u64::MAX)
    } else {
        Duration::from_secs(idle_secs)
    };
    let mut ctx = SyncCtx::new(
        folder,
        config,
        machine,
        idle_timeout,
        forever,
        once,
        force,
    )?;
    ctx.run()
}
