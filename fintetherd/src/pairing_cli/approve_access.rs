//! Owner approval of a changed access.toml. `fintetherd connect` refuses an
//! allow-list that does not match the last approval, so an edit only takes
//! effect after the owner has seen it at a terminal.
use super::{inert, yes};
use crate::pairing_cli::terminal::Cancellation;
use anyhow::{anyhow, bail, Result};
use fintether_agent::access::{self, AccessFile, AllowEntry, AllowKind};
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let dir = match values.as_slice() {
        [] => PathBuf::from("./fintetherd-data"),
        [flag, path] if flag == "--data-dir" && !path.is_empty() => PathBuf::from(path),
        _ => bail!("usage: fintetherd approve-access [--data-dir PATH]"),
    };
    let path = dir.join("access.toml");
    let file = access::load_path(&path).map_err(|e| anyhow!("access.toml cannot be used: {e}"))?;
    if access::load_approved(&path).is_ok() {
        println!("access.toml already matches the approved allow-list.");
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("approve-access requires an interactive terminal, including over SSH");
    }
    print!("{}", summary(&file));
    #[cfg(windows)]
    if file
        .entries
        .iter()
        .any(|entry| matches!(entry.kind, AllowKind::Workspace { .. }))
    {
        println!("Workspace shell entries will not run on Windows.");
    }
    let cancel = Cancellation::new()?;
    if !yes(&cancel
        .prompt("Approve this allow-list? [y/N]: ", false, 8)
        .await?)
    {
        bail!("not approved; the device keeps refusing this access.toml");
    }
    // The file is read again, so an edit made during the prompt is not approved unseen.
    if access::load_path(&path).ok().as_ref() != Some(&file) {
        bail!("access.toml changed while you were reading it; run approve-access again");
    }
    access::approve(&path).map_err(|e| anyhow!("approval could not be saved: {e}"))?;
    println!("Approved. A running `fintetherd connect` picks it up within a few seconds.");
    Ok(())
}

fn folders(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| inert(&p.display().to_string()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn entry_lines(entry: &AllowEntry) -> String {
    let mut out = format!("- {}: {}\n", entry.name, inert(&entry.description));
    match &entry.kind {
        AllowKind::Workspace { folders: dirs } => {
            out.push_str(&format!(
                "    any shell command, starting in: {}\n",
                folders(dirs)
            ));
        }
        AllowKind::Command { run, cwd, .. } => {
            let argv: Vec<String> = run.iter().map(|part| inert(part)).collect();
            out.push_str(&format!("    runs: {}\n", argv.join(" ")));
            if let Some(cwd) = cwd {
                out.push_str(&format!("    in: {}\n", folders(std::slice::from_ref(cwd))));
            }
        }
        AllowKind::Computer(spec) => {
            out.push_str(&format!(
                "    computer-use program: {}\n",
                inert(&spec.program.display().to_string())
            ));
            out.push_str("    one action per call; the agent cannot choose the program or pass a shell command\n");
            match spec.interface {
                access::ComputerInterface::Cli => {
                    out.push_str("    interface: command line, then the program exits\n");
                    for action in &spec.actions {
                        let argv = spec
                            .argv
                            .get(action)
                            .map(|v| v.join(" "))
                            .unwrap_or_default();
                        out.push_str(&format!(
                            "    action {action}: {} {}\n",
                            inert(&spec.program.display().to_string()),
                            inert(&argv)
                        ));
                    }
                }
                access::ComputerInterface::Mcp => {
                    let prefix = spec.mcp_args.join(" ");
                    out.push_str(&format!(
                        "    interface: local MCP server, started for one action and then stopped ({})\n",
                        if prefix.is_empty() {
                            "no extra arguments".to_string()
                        } else {
                            inert(&prefix)
                        }
                    ));
                    for action in &spec.actions {
                        let tool = spec
                            .mcp_tool
                            .get(action)
                            .map(String::as_str)
                            .unwrap_or(action);
                        out.push_str(&format!("    action {action}: MCP tool {tool}\n"));
                    }
                }
            }
            out.push_str(
                "    FinShield: not used; screen capture and input under confinement are unverified\n",
            );
        }
    }
    out.push_str(&format!("    timeout: {}\n", entry.timeout_label));
    out.push_str(&format!(
        "    network when confined by FinShield: {}\n",
        if entry.network { "on" } else { "off" }
    ));
    if !entry.read.is_empty() {
        out.push_str(&format!(
            "    extra readable folders: {}\n",
            folders(&entry.read)
        ));
    }
    if !entry.write.is_empty() {
        out.push_str(&format!(
            "    extra writable folders: {}\n",
            folders(&entry.write)
        ));
    }
    if !entry.env.is_empty() {
        out.push_str(&format!(
            "    environment variables passed on: {}\n",
            entry.env.join(", ")
        ));
    }
    out
}

/// Everything an agent could do with this file, in the owner's terms.
fn summary(file: &AccessFile) -> String {
    let mut out = String::from("This allow-list lets the bound agent run:\n");
    for entry in &file.entries {
        out.push_str(&entry_lines(entry));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_shows_what_each_entry_grants() {
        // A Windows allow-list rejects `/srv/app`; it is not an absolute path there.
        let (app, cache, notes) = if cfg!(windows) {
            (r"C:\srv\app", r"C:\var\cache\app", r"C:\srv\notes")
        } else {
            ("/srv/app", "/var/cache/app", "/srv/notes")
        };
        let file = access::load_str(&format!(
            "[[allow]]\nname=\"app\"\ndescription=\"Work on the app\"\nshell=true\nin=['{app}']\nnetwork=true\nwrite=['{cache}']\nenv=[\"CARGO_HOME\"]\n\n[[allow]]\nname=\"notes\"\ndescription=\"Search\\u001b[2J notes\"\nrun=[\"rg\",\"{{query}}\"]\nin='{notes}'\ntimeout=\"5m\"\nargs={{query=\"text\"}}\n",
        ))
        .unwrap();
        let text = summary(&file);
        assert!(text.contains("- app: Work on the app"));
        assert!(text.contains(&format!("any shell command, starting in: {app}")));
        assert!(text.contains("network when confined by FinShield: on"));
        assert!(text.contains(&format!("extra writable folders: {cache}")));
        assert!(text.contains("environment variables passed on: CARGO_HOME"));
        assert!(text.contains("runs: rg {query}"));
        assert!(text.contains("timeout: 5m"));
        assert!(text.contains("network when confined by FinShield: off"));
        assert!(!text.contains('\u{1b}'), "terminal escapes must be inert");
    }

    #[test]
    fn summary_shows_a_computer_use_program_and_its_actions() {
        let program = if cfg!(windows) {
            r"C:\usr\local\bin\usecomputer"
        } else {
            "/usr/local/bin/usecomputer"
        };
        let file = access::load_str(&format!(
            "[[allow]]\nname=\"desk\"\ndescription=\"This screen\"\nprogram='{program}'\nactions=[\"screenshot\",\"click\"]\nenv=[\"DISPLAY\"]\n\n[allow.argv]\nscreenshot=[\"screenshot\",\"{{output}}\"]\nclick=[\"click\",\"-x\",\"{{x}}\",\"-y\",\"{{y}}\"]\n",
        ))
        .unwrap();
        let text = summary(&file);
        assert!(text.contains(&format!("computer-use program: {program}")));
        assert!(text.contains("action screenshot:"));
        assert!(text.contains("{output}"));
        assert!(text.contains("action click:"));
        assert!(text.contains("DISPLAY"));
        assert!(text.contains("unverified"));
        assert!(text.contains("cannot choose the program"));
    }
}
