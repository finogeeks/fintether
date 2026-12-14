//! Small checks for runner tests that need no shell.
//! Usage: `ftest_probe env` — prints `NAME=value` for each variable, sorted.
//!        `ftest_probe exit <code> <stderr_text>` — prints `out`, writes the text to stderr, exits with the code.
//!        `ftest_probe orphan <seconds> <pid_file>` — starts a sleeping child that keeps
//!        stdout open, writes both process IDs, prints `started` and exits.
//!        `ftest_probe sleep <seconds>` — sleeps.
//!        `ftest_probe cwd` — prints the current directory.
//!        `ftest_probe mcp [pid_file]` — answers one MCP initialize and tools/call, then sleeps.

use std::io::Write;
use std::process::Command;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match arg(0) {
        "env" => {
            let mut vars: Vec<(String, String)> = std::env::vars().collect();
            vars.sort();
            let mut out = std::io::stdout().lock();
            for (name, value) in vars {
                let _ = writeln!(out, "{name}={value}");
            }
        }
        "exit" => {
            println!("out");
            eprintln!("{}", arg(2));
            std::process::exit(arg(1).parse().unwrap_or(1));
        }
        "orphan" => {
            let exe = std::env::current_exe().expect("current_exe");
            // The child inherits stdout so it holds the caller's pipe open.
            #[allow(clippy::zombie_processes)]
            let child = Command::new(exe)
                .arg("sleep")
                .arg(arg(1))
                .spawn()
                .expect("spawn child");
            std::fs::write(arg(2), format!("{}\n{}\n", std::process::id(), child.id()))
                .expect("write process IDs");
            println!("started");
        }
        "sleep" => std::thread::sleep(Duration::from_secs(arg(1).parse().unwrap_or(30))),
        "cwd" => println!(
            "{}",
            std::env::current_dir().expect("current_dir").display()
        ),
        "mcp" => {
            if !arg(1).is_empty() {
                std::fs::write(arg(1), format!("{}\n", std::process::id())).expect("pid file");
            }
            let stdin = std::io::stdin();
            let mut line = String::new();
            loop {
                line.clear();
                if std::io::BufRead::read_line(&mut stdin.lock(), &mut line).unwrap_or(0) == 0 {
                    break;
                }
                let value: serde_json::Value = match serde_json::from_str(line.trim()) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                let method = value
                    .get("method")
                    .and_then(|item| item.as_str())
                    .unwrap_or("");
                if method == "notifications/initialized" {
                    continue;
                }
                let Some(id) = value.get("id").cloned() else {
                    continue;
                };
                let reply = if method == "tools/call" {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"content": [{"type": "text", "text": "pressed"}]}
                    })
                } else {
                    serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {}})
                };
                println!("{reply}");
                let _ = std::io::stdout().flush();
                if method == "tools/call" {
                    std::thread::sleep(Duration::from_secs(30));
                    break;
                }
            }
        }
        other => {
            eprintln!("unknown mode {other:?}");
            std::process::exit(2);
        }
    }
}
