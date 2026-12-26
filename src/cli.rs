use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use thiserror::Error;

use crate::config::{Config, ConfigError};
use crate::logging::Logger;
use crate::stop;
use crate::tunnel::{self, TunnelError};

#[derive(Parser)]
#[command(
    name = "wisp",
    version,
    about = "Wisp: a small WireGuard config runner",
    long_about = "Wisp runs WireGuard .conf files without using the official WireGuard client or wg tools."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Open the GUI
    Gui,
    /// Parse and validate a config file; no network connection is made
    Validate {
        /// WireGuard .conf file
        config: PathBuf,
    },
    /// Run the tunnel; press Ctrl+C for clean shutdown
    Connect {
        /// WireGuard .conf file
        config: PathBuf,
    },
}

#[derive(Debug, Error)]
enum AppError {
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Tunnel(#[from] TunnelError),
    #[error("could not install Ctrl+C handler: {0}")]
    Signal(#[from] ctrlc::Error),
    #[error("GUI error: {0}")]
    Gui(String),
}

pub fn main_entry() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("[Wisp ERROR] {error}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Gui) {
        Command::Gui => {
            detach_console_for_gui();
            Logger::init_console_utf8();
            crate::gui::run().map_err(|e| AppError::Gui(e.to_string()))
        }
        Command::Validate { config } => {
            Logger::init_console_utf8();
            let config = Config::from_path(&config)?;
            print_summary(&config);
            Ok(())
        }
        Command::Connect { config } => {
            Logger::init_console_utf8();
            let config = Config::from_path(&config)?;
            print_summary(&config);
            stop::reset();
            stop::install_handler()?;
            let logger = Logger::console();
            let result = tunnel::connect(&config, tunnel::ConnectOptions::default(), logger);
            result.map_err(AppError::Tunnel)
        }
    }
}

fn detach_console_for_gui() {
    #[cfg(windows)]
    {
        use windows::Win32::System::Console::GetConsoleWindow;
        use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
        // SAFETY: GetConsoleWindow returns the current process console window handle (or null).
        // ShowWindow is called with that handle and SW_HIDE; no invalid pointers are used.
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }
}

fn print_summary(config: &Config) {
    let addresses = config
        .addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let dns = config
        .dns
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "[Wisp] Config OK: endpoint {}:{} | addresses {} | DNS {} | MTU {} | IPv6 {} | ignored hooks {}",
        config.endpoint.host,
        config.endpoint.port,
        addresses,
        dns,
        config.mtu,
        if config.ipv6_enabled { "on" } else { "off" },
        config.ignored_hook_count
    );
}
