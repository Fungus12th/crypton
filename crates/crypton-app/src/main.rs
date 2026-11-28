#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod cli;
mod explorer;
mod gui;
mod mount_bridge;

use std::path::PathBuf;

fn detect_initial_vault_dir() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join(".crypton").exists() {
        return cwd;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join(".crypton").exists() {
                return dir.to_path_buf();
            }
        }
    }
    cwd
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || (args.len() == 2 && (args[1] == "--gui" || args[1] == "-g")) {
        let initial_dir = detect_initial_vault_dir();
        if let Err(e) = gui::launch_gui(initial_dir) {
            eprintln!("GUI error: {e}");
            std::process::exit(1);
        }
    } else {
        mount_bridge::attach_parent_console();
        cli::run_cli();
    }
}
