mod config;
mod crypto;
mod event;
mod rabta;
mod state;
mod sync;
mod util;

use anyhow::{bail, Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{Config, Machine};
use crate::sync::SyncCtx;

#[derive(Parser, Debug)]
#[command(
    name = "syncku",
    version,
    about = "Uncensorable Syncthing alternative that uses 10 MB RAM"
)]
struct Cli {
    /// Folder to sync (defaults to the current directory)
    #[arg(value_name = "FOLDER", default_value = ".")]
    folder: PathBuf,

    /// Keep running instead of exiting after the idle timeout
    #[arg(long, short = 'f')]
    forever: bool,

    /// Run one sync cycle and exit
    #[arg(long)]
    once: bool,

    /// Idle timeout in seconds (0 = forever)
    #[arg(long)]
    idle_timeout: Option<u64>,

    /// Create syncku.json and a machine tag, then exit
    #[arg(long)]
    init: bool,

    /// Show config, identity and state, then exit
    #[arg(long)]
    status: bool,

    /// Re-publish every file once (forces a full repair pass)
    #[arg(long)]
    repair: bool,

    /// Generate a new machine tag, then exit
    #[arg(long)]
    new_tag: bool,

    /// Relay base URL (default https://rabta.space)
    #[arg(long)]
    relay: Option<String>,

    /// Announce metadata only; upload file content when a peer asks for it
    #[arg(long, conflicts_with = "eager")]
    on_demand: bool,

    /// Upload file content immediately instead of waiting for a peer request
    #[arg(long)]
    eager: bool,

    /// Overwrite an existing syncku.json when used with --init
    #[arg(long)]
    force: bool,

    /// Show debug logs (-vv for trace)
    #[arg(long, short = 'v', action = clap::ArgAction::Count)]
    verbose: u8,

    /// Only show warnings and errors
    #[arg(long, short = 'q')]
    quiet: bool,
}

fn main() -> Result<()> {
    // Accept the documented "-forever" spelling as well as "--forever".
    let args: Vec<String> = std::env::args()
        .map(|arg| {
            if arg == "-forever" {
                "--forever".to_string()
            } else {
                arg
            }
        })
        .collect();
    let cli = Cli::parse_from(args);

    let default_level = if cli.quiet {
        "warn"
    } else {
        match cli.verbose {
            0 => "info",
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

    let folder = cli.folder.clone();
    if cli.init {
        std::fs::create_dir_all(&folder)
            .with_context(|| format!("create {}", folder.display()))?;
        let path = Config::path(&folder);
        if path.exists() && !cli.force {
            bail!("{} already exists (use --force to overwrite)", path.display());
        }
        let config = Config::create(&folder, cli.relay.clone())?;
        let machine = Machine::load_or_create(&folder)?;
        println!("created {}", path.display());
        println!("owner:       {}", config.owner());
        println!("machine tag: {}", machine.tag);
        println!("relay:       {}", config.relay_base());
        println!("copy syncku.json to the same folder on other machines to join");
        return Ok(());
    }

    if !folder.exists() {
        bail!("folder does not exist: {}", folder.display());
    }

    if cli.status {
        return sync::print_status(&folder);
    }

    if cli.new_tag {
        let machine = Machine::rotate(&folder)?;
        println!("new machine tag: {}", machine.tag);
        return Ok(());
    }

    let mut config = match Config::load_optional(&folder)? {
        Some(config) => config,
        None => {
            println!(
                "no syncku.json in {}; creating a new identity",
                folder.display()
            );
            println!("copy syncku.json to the same folder on other machines to join");
            Config::create(&folder, cli.relay.clone())?
        }
    };
    if let Some(relay) = &cli.relay {
        config.relay = relay.clone();
        config.validate()?;
    }
    if cli.eager {
        config.on_demand = false;
    }
    if cli.on_demand {
        config.on_demand = true;
    }
    let machine = Machine::load_or_create(&folder)?;
    let idle_secs = cli.idle_timeout.unwrap_or(config.idle_timeout_secs);
    let forever = cli.forever || idle_secs == 0;
    let idle_timeout = if forever {
        Duration::from_secs(u64::MAX)
    } else {
        Duration::from_secs(idle_secs)
    };
    let once = cli.once || cli.repair;
    let force = cli.repair;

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
