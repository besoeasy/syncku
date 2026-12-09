use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

use syncku::config::{self, Config, Machine};
use syncku::relay::{HttpRelay, Relay};
use syncku::state::State;
use syncku::sync::SyncCtx;
use syncku::trash;

#[derive(Parser, Debug)]
#[command(
    name = "syncku",
    version,
    about = "Sync a folder directly with peers, relay fallback via Rabta"
)]
struct Cli {
    /// Folder to sync (when no subcommand is given)
    folder: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(short = 'v', long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
    #[arg(short = 'q', long, global = true)]
    quiet: bool,
    /// Disable direct connections; use the Rabta relay for everything
    #[arg(long = "no-direct", global = true)]
    no_direct: bool,
    /// Allow a scan that lost most synced files to tombstone them
    #[arg(long = "force-deletes", global = true)]
    force_deletes: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Sync a folder (default when no subcommand is given)
    Sync {
        #[arg(default_value = ".")]
        folder: PathBuf,
    },
    /// Create syncku.json and a machine tag, then exit
    Init {
        #[arg(default_value = ".")]
        folder: PathBuf,
    },
    /// Show config, identity and state, then exit
    Status {
        #[arg(default_value = ".")]
        folder: PathBuf,
    },
    /// Compare the folder against the last synced state
    Verify {
        #[arg(default_value = ".")]
        folder: PathBuf,
    },
    /// Generate a new machine tag for this folder, then exit
    #[command(name = "new-tag")]
    NewTag {
        #[arg(default_value = ".")]
        folder: PathBuf,
    },
    /// List trashed files, or restore one with --path
    Restore {
        #[arg(default_value = ".")]
        folder: PathBuf,
        #[arg(long)]
        path: Option<String>,
    },
}

enum Action {
    Sync,
    Init,
    Status,
    Verify,
    NewTag,
    Restore(Option<String>),
}

fn resolve(cli: &Cli) -> Result<(PathBuf, Action)> {
    let (folder, action) = match &cli.command {
        None => (
            cli.folder.clone().unwrap_or_else(|| PathBuf::from(".")),
            Action::Sync,
        ),
        Some(Command::Sync { folder }) => (folder.clone(), Action::Sync),
        Some(Command::Init { folder }) => (folder.clone(), Action::Init),
        Some(Command::Status { folder }) => (folder.clone(), Action::Status),
        Some(Command::Verify { folder }) => (folder.clone(), Action::Verify),
        Some(Command::NewTag { folder }) => (folder.clone(), Action::NewTag),
        Some(Command::Restore { folder, path }) => (folder.clone(), Action::Restore(path.clone())),
    };
    // `syncku <folder> <command>` (subcommand folder left at its default ".")
    // and `syncku <command> <folder>` are both fine; two different explicit
    // folders are not.
    let folder = if cli.command.is_some() {
        match &cli.folder {
            Some(f) if folder == PathBuf::from(".") || folder == *f => f.clone(),
            Some(_) => {
                bail!("specify the folder either before or after the subcommand, not both")
            }
            None => folder,
        }
    } else {
        folder
    };
    let canonical = folder
        .canonicalize()
        .with_context(|| format!("folder not found: {}", folder.display()))?;
    Ok((canonical, action))
}

fn init_logging(cli: &Cli, config_level: Option<&str>) {
    let configured = config_level.unwrap_or("info");
    let level_owned: String = if cli.quiet {
        "warn".to_string()
    } else if cli.verbose == 1 {
        "debug".to_string()
    } else if cli.verbose >= 2 {
        "trace".to_string()
    } else if std::env::var_os("RUST_LOG").is_none() {
        configured.to_string()
    } else {
        String::new() // respect explicit RUST_LOG
    };
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default());
    builder.format_timestamp_millis();
    if !level_owned.is_empty() {
        std::env::set_var("RUST_LOG", &level_owned);
        builder = env_logger::Builder::from_env(env_logger::Env::default());
        builder.format_timestamp_millis();
    }
    let _ = builder.try_init();
}

fn load_for_logging(folder: &std::path::Path) -> Option<Config> {
    Config::load(folder).ok()
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let (folder, action) = resolve(&cli)?;

    match action {
        Action::Init => {
            let cfg = load_for_logging(&folder);
            init_logging(&cli, cfg.as_ref().map(|c| c.log_level.as_str()));
            let (config, machine) = config::ensure_config(&folder)?;
            println!("folder: {}", folder.display());
            println!("owner: {}", config.owner());
            println!("machine tag: {}", machine.tag);
            println!("relay: {}", config.relay_base());
            println!("listen: {}", config.listen);
            println!("idle_timeout_secs: {}", config.idle_timeout_secs);
        }
        Action::Status => {
            let cfg = load_for_logging(&folder);
            init_logging(&cli, cfg.as_ref().map(|c| c.log_level.as_str()));
            let config = Config::load(&folder)?;
            let state = State::load(&folder)?;
            let machine_note = match Machine::load(&folder) {
                Ok(m) => m.tag,
                Err(_) => "<not created yet>".to_string(),
            };
            println!("folder: {}", folder.display());
            println!("owner: {}", config.owner());
            println!("relay: {}", config.relay_base());
            println!("listen: {}", config.listen);
            println!("machine tag: {}", machine_note);
            println!("files tracked: {}", state.synced.len());
            println!("directories tracked: {}", state.synced_dirs.len());
            println!("tombstones: {}", state.tombs.len());
            println!("pending downloads: {}", state.pending.len());
            println!("trashed files: {}", trash::list_trash(&folder).len());
        }
        Action::Verify => {
            let cfg = load_for_logging(&folder);
            init_logging(&cli, cfg.as_ref().map(|c| c.log_level.as_str()));
            // Config must exist for verify to mean anything.
            let _ = Config::load(&folder)?;
            let report = syncku::scan::verify_folder(&folder)?;
            for p in &report.changed {
                println!("changed: {p}");
            }
            for p in &report.missing {
                println!("missing: {p}");
            }
            for p in &report.new {
                println!("new: {p}");
            }
            println!(
                "changed: {}  missing: {}  new: {}",
                report.changed.len(),
                report.missing.len(),
                report.new.len()
            );
            if !report.changed.is_empty() || !report.missing.is_empty() || !report.new.is_empty() {
                bail!("folder differs from last synced state");
            }
        }
        Action::NewTag => {
            let cfg = load_for_logging(&folder);
            init_logging(&cli, cfg.as_ref().map(|c| c.log_level.as_str()));
            let _ = Config::load(&folder)?;
            let (old, new) = config::rotate_tag(&folder)?;
            println!("machine tag: {old} -> {new}");
            println!("restart any running syncku for this folder to use the new tag");
        }
        Action::Restore(ref path) => {
            let cfg = load_for_logging(&folder);
            init_logging(&cli, cfg.as_ref().map(|c| c.log_level.as_str()));
            match path {
                None => {
                    let entries = trash::list_trash(&folder);
                    if entries.is_empty() {
                        println!("trash is empty");
                    }
                    for e in entries {
                        println!(
                            "{} ({} bytes, {}s old)",
                            e.rel,
                            e.size,
                            syncku::util::now_secs() - e.mtime
                        );
                    }
                }
                Some(rel) => {
                    let dest = trash::restore_trash(&folder, rel)?;
                    println!("restored {}", dest.display());
                }
            }
        }
        Action::Sync => {
            let (mut config, machine) = config::ensure_config(&folder)?;
            init_logging(&cli, Some(&config.log_level.clone()));
            if cli.no_direct {
                config.listen = "off".to_string();
            }
            let relay =
                Arc::new(HttpRelay::new(&config.relay_base(), &config.owner())) as Arc<dyn Relay>;
            let mut ctx =
                SyncCtx::with_transport(folder, config, machine, relay, cli.force_deletes)?;
            ctx.run()?;
        }
    }
    Ok(())
}
