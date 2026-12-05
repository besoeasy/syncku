mod config;
mod crypto;
mod event;
mod manifest;
mod rabta;
mod state;
mod sync;
mod trash;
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

    /// Allow a scan to delete most tracked files (when the folder was really emptied)
    #[arg(long)]
    force_deletes: bool,

    /// Show debug logs (-vv for trace)
    #[arg(long, short = 'v', global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Only show warnings and errors
    #[arg(long, short = 'q', global = true)]
    quiet: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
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
    /// Check files against the last synced state using hashes
    Verify {
        /// Folder to verify (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// Generate a new machine tag, then exit
    NewTag {
        /// Folder whose machine tag is rotated (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// List trashed files, or restore one
    Restore {
        /// Folder to restore into (defaults to the current directory)
        #[arg(value_name = "FOLDER")]
        folder: Option<PathBuf>,
        /// Trashed path to restore (lists the trash when omitted)
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
    },
}

fn main() -> Result<()> {
    let Cli {
        folder: top_folder,
        command,
        force_deletes,
        verbose,
        quiet,
    } = Cli::parse();

    let (command, sub_folder, restore_path) = match command {
        Some(command) => {
            let folder = match &command {
                Command::Init { folder }
                | Command::Status { folder }
                | Command::Verify { folder }
                | Command::NewTag { folder }
                | Command::Restore { folder, .. } => folder.clone(),
            };
            let restore_path = match &command {
                Command::Restore { path, .. } => path.clone(),
                _ => None,
            };
            (Some(command), folder, restore_path)
        }
        None => (None, None, None),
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
        Some(Command::Verify { .. }) => sync::verify_folder(&folder),
        Some(Command::Restore { .. }) => restore(&folder, restore_path.as_deref()),
        None => run_sync(folder, force_deletes),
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
    let config = Config::create(folder)?;
    let machine = Machine::load_or_create(folder)?;
    println!("created {}", path.display());
    println!("owner:       {}", config.owner());
    println!("machine tag: {}", machine.tag);
    println!("relay:       {}", config.relay_base());
    println!("copy syncku.json to the same folder on other machines to join");
    Ok(())
}

fn restore(folder: &Path, path: Option<&str>) -> Result<()> {
    let _lock = lock_folder(folder)?;
    let now = util::now_secs();
    let ttl = match Config::load_optional(folder)? {
        Some(config) => config.trash_ttl_secs()?,
        None => trash::parse_ttl(trash::DEFAULT_TTL)?,
    };
    trash::prune(folder, now, ttl)?;
    match path {
        None => {
            let entries = trash::list(folder)?;
            if entries.is_empty() {
                println!("trash is empty");
                return Ok(());
            }
            for entry in entries {
                println!(
                    "{:>5} ago  {:>9}  {}",
                    human_age(now - entry.at),
                    human_size(entry.size),
                    util::decode_rel_path(&entry.path).display()
                );
            }
            Ok(())
        }
        Some(path) => {
            let rel = util::encode_rel_path(Path::new(path));
            let dest = trash::restore(folder, &rel, now, ttl)?;
            println!("restored {}", dest.display());
            Ok(())
        }
    }
}

/// Hold the folder lock while `restore` moves files, so a running sync cannot
/// race it.
fn lock_folder(folder: &Path) -> Result<std::fs::File> {
    crate::state::State::prepare_dirs(folder)?;
    let path = crate::state::State::lock_path(folder);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    if lock.try_lock().is_err() {
        bail!(
            "another syncku instance is already running in {}",
            folder.display()
        );
    }
    Ok(lock)
}

fn human_age(secs: i64) -> String {
    let secs = secs.max(0);
    if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn run_sync(folder: PathBuf, force_deletes: bool) -> Result<()> {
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
            Config::create(&folder)?
        }
    };
    let machine = Machine::load_or_create(&folder)?;
    let idle_secs = config.idle_timeout_secs;
    let idle_timeout = if idle_secs == 0 {
        Duration::MAX
    } else {
        Duration::from_secs(idle_secs)
    };
    let mut ctx = SyncCtx::new(folder, config, machine, idle_timeout)?;
    ctx.force_deletes = force_deletes;
    ctx.run()
}
