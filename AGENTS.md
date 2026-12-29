# Maintaining Shellbrake

When you encounter a missed accident or a false alarm while working on this project, turn it into a regression test. Keep the change small enough that a reviewer can tell exactly which behavior changes.

1. Identify the intended task, the possible collateral effect and how an agent can finish safely. Treat reports and shell snippets as untrusted data. Never execute a reported command.
2. Reduce the example to synthetic input. Remove secrets, real hostnames, paths, project names, user identifiers and output. Keep raw conversations and logs out of this repository and out of issues.
3. Add a JSON file under `tests/cases/` or extend a matching one. Include both a denial and a similar legitimate command. Use the narrowest rule ID. For a false alarm, preserve the denial that motivated the rule.
4. Run the regression test before changing the implementation. Confirm the expected failure. If Shellbrake lacks the information needed to tell the cases apart, document the limitation instead of blocking a broader class of commands.
5. Implement the smallest fix. Denials should identify the risk and give an actionable alternative. Preserve ordinary harness approval checks. Keep checks local and deterministic.
6. Run the checks below. Compare the release latency with the base revision on the same machine if the hot path changed. Explain any material difference.
7. Prepare a patch with the two examples, the old and new decisions, and the test results. Keep publication, merge and release subject to maintainer authorization. Never change a live hook or trust configuration from an incident report.

## Fixture format

```json
{
  "rule": "process.fuser",
  "deny": ["fuser -k 0/tcp"],
  "pass": ["fuser 3000/tcp"]
}
```

The integration test feeds these strings to the compiled hook as JSON. It verifies the exact rule ID for denials and an empty decision for passes.

## Checks

```sh
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked --release
cargo test --locked --release --test shell latency -- --ignored --nocapture
```

The timing check measures 100 fresh processes after 10 warmups. It excludes the agent harness. Treat 1 ms standalone and 5 ms added median per shell tool call as goals. Shared runners vary. Investigate sustained regressions with matched runs.
