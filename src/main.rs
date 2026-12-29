//! CLI boundary. Input is data and is never passed to an interpreter.
mod bash;
mod policy;

use serde_json::{Value, json};
use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "Usage: shellbrake check <command> | hook | --version";

fn event_response(event: &Value) -> Result<Value, &'static str> {
    let field = |name: &str| {
        event
            .get(name)
            .and_then(Value::as_str)
            .ok_or("invalid hook event")
    };
    if field("hook_event_name")? != "PreToolUse" || field("tool_name")? != "Bash" {
        return Ok(json!({}));
    }
    let script = event
        .pointer("/tool_input/command")
        .and_then(Value::as_str)
        .ok_or("missing Bash command")?;
    let Some(issue) = bash::check(script) else {
        // Leave the caller's own permission checks intact.
        return Ok(json!({}));
    };
    Ok(json!({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": issue.message()
    }}))
}

fn run(args: &[String]) -> Result<u8, &'static str> {
    match args {
        [op] if op == "hook" => {
            let event =
                serde_json::from_reader(io::stdin().lock()).map_err(|_| "invalid hook JSON")?;
            let mut out = io::stdout().lock();
            writeln!(out, "{}", event_response(&event)?).map_err(|_| "failed to write decision")?;
        }
        [op, text] if op == "check" => {
            if let Some(issue) = bash::check(text) {
                println!("deny  {}", issue.message());
                return Ok(1);
            }
            println!("pass");
        }
        [op] if matches!(op.as_str(), "-V" | "--version") => {
            println!("shellbrake {}", env!("CARGO_PKG_VERSION"))
        }
        [op] if matches!(op.as_str(), "-h" | "--help") => println!("{USAGE}"),
        _ => return Err(USAGE),
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("shellbrake: {error}");
            ExitCode::from(2)
        }
    }
}
