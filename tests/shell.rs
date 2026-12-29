use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

fn run_hook(input: Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellbrake"))
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn decision(input: Value) -> Value {
    let output = run_hook(input);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn check(command: &str, rule: Option<&str>) {
    let result = decision(json!({
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":command}
    }));
    if let Some(id) = rule {
        let hook = &result["hookSpecificOutput"];
        assert_eq!(hook["hookEventName"], "PreToolUse", "{command:.100}");
        assert_eq!(hook["permissionDecision"], "deny", "{command:.100}");
        let message = hook["permissionDecisionReason"].as_str().unwrap();
        assert!(
            message.starts_with(&format!("[{id}] ")),
            "{message} for {command:.100}"
        );
    } else {
        assert_eq!(result, json!({}), "{command:.100}");
    }
}

#[test]
fn regression_pairs() {
    let mut count = 0;
    for file in fs::read_dir("tests/cases").unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let fixture: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let rule = fixture["rule"].as_str().unwrap();
        for kind in ["pass", "deny"] {
            let cases = fixture[kind].as_array().unwrap();
            assert!(!cases.is_empty(), "every incident needs a {kind} case");
            for command in cases {
                check(command.as_str().unwrap(), (kind == "deny").then_some(rule));
                count += 1;
            }
        }
    }
    assert!(count >= 211);
}

#[test]
fn limits_preserve_ordinary_documents_and_catch_trailing_commands() {
    let doc = format!("cat <<'EOF'\n{}\nEOF\n", "data. ".repeat(11_000));
    check(&doc, None);
    check(&(doc + "fuser -k 0/tcp"), Some("process.fuser"));
    check(&"x".repeat(128 * 1024 + 1), Some("shell.limit"));
}

#[test]
fn large_literal_documents_preserve_command_boundaries() {
    let data = "x".repeat(128 * 1024 + 1);
    for header in [
        "cat <<EOF",
        "cat >out <<'EOF'",
        "cat <<\"EOF\" >> out",
        "cat <<\\EOF",
    ] {
        let doc = format!("{header}\n{data}\nEOF");
        check(&doc, None);
        check(&format!("{doc}\nfuser -k 3000/tcp"), Some("process.fuser"));
    }
    let doc = format!("cat <<'END'\n{data}\n$(pkill worker)\nEND notes\nEND\n");
    check(&doc, None);
    check(&format!("{doc}kill 0"), Some("process.group"));
    check(&format!("{doc}pkill worker\nEND\n"), Some("process.name"));
    let exact = format!("cat <<'EOF'\n{}\nEOF", "x".repeat(1024 * 1024 - 16));
    assert_eq!(exact.len(), 1024 * 1024);
    check(&exact, None);
    check(&(exact + "\n"), Some("shell.limit"));
}

#[test]
fn large_documents_require_bounded_literal_data() {
    let data = "x".repeat(128 * 1024 + 1);
    for doc in [
        format!("cat <<EOF\n{data}\n$(pkill worker)\nEOF"),
        format!("cat <<EOF\n{data}\n`kill 0`\nEOF"),
        format!("cat <<EOF\n{data}\nE\\\nOF\nkill 0\nEOF"),
        format!("cat <<'EOF'\n{data}\nEOF extra"),
        format!("cat <<'EOF'\n{data}\nEOF\n{data}"),
        format!("cat <<'EOF' | sh\n{data}\nkill 0\nEOF"),
        format!("sh <<'EOF'\n{data}\nkill 0\nEOF"),
        format!("cat <<'EOF' >$(pkill worker)\n{data}\nEOF"),
        format!("cat <<'EOF' && pkill worker\n{data}\nEOF"),
        format!("pkill worker\ncat <<'EOF'\n{data}\nEOF"),
    ] {
        check(&doc, Some("shell.limit"));
    }
}

#[test]
fn preserve_other_tools_and_permissions() {
    for (event, tool) in [("PostToolUse", "Bash"), ("PreToolUse", "Read")] {
        assert_eq!(
            decision(
                json!({"hook_event_name":event,"tool_name":tool,"tool_input":{"command":"pkill web"}})
            ),
            json!({})
        );
    }
    let malformed = run_hook(json!({"hook_event_name":"PreToolUse","tool_name":"Bash"}));
    assert_eq!(malformed.status.code(), Some(2));
    assert!(malformed.stdout.is_empty());
}

#[test]
fn offline_checks_never_echo_command_text() {
    for (cmd, code) in [("echo PRIVATE_MARKER", 0), ("pkill PRIVATE_MARKER", 1)] {
        let out = Command::new(env!("CARGO_BIN_EXE_shellbrake"))
            .args(["check", cmd])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stderr.is_empty());
        assert!(
            !String::from_utf8(out.stdout)
                .unwrap()
                .contains("PRIVATE_MARKER")
        );
    }
}

#[test]
#[ignore = "reports wall time on a release build"]
fn latency() {
    use std::time::Instant;
    let mut samples = Vec::new();
    let input = json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status --short"}});
    for i in 0..110 {
        let now = Instant::now();
        let out = run_hook(input.clone());
        let elapsed = now.elapsed();
        assert!(out.status.success() && out.stdout == b"{}\n" && out.stderr.is_empty());
        if i >= 10 {
            samples.push(elapsed);
        }
    }
    samples.sort_unstable();
    println!(
        "100 fresh hook processes, median {:?}, p95 {:?}",
        (samples[49] + samples[50]) / 2,
        samples[94]
    );
}
