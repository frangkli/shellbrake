use crate::bash::Word;

#[derive(Debug, PartialEq, Eq)]
pub enum Rule {
    Port,
    Name,
    Group,
    Lookup,
    Limit,
}

impl Rule {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Port => {
                "[process.fuser] The port may belong to another job. Use your task handle. If you lost it, run fuser without -k. Check the command and start time with ps and the directory with pwdx. Use kill only on a PID you know you started, or choose another port."
            }
            Self::Name => {
                "[process.name] A name or parent can match other jobs. Inspect matches with pgrep -a. Use your task handle or verify the command, working directory and start time before stopping a single PID you started."
            }
            Self::Group => {
                "[process.group] A group can include other jobs. Use your task handle. If you lost it, inspect the group with ps and stop only a positive PID you know you started."
            }
            Self::Lookup => {
                "[process.lookup] A lookup can match other jobs. Run it separately and inspect each match with ps. Use your task handle or stop a single PID you know you started."
            }
            Self::Limit => {
                "[shell.limit] This command exceeds the parser limits. Split it into smaller calls or use a file editing tool for large text."
            }
        }
    }
}

pub struct Program<'a> {
    pub name: &'a str,
    args: &'a [Word],
    xargs: bool,
}

fn takes_value(tool: &str, flag: &str) -> bool {
    match tool {
        "env" => matches!(flag, "-u" | "--unset" | "-C" | "--chdir" | "-a" | "--argv0"),
        "sudo" | "doas" => matches!(
            flag,
            "-u" | "--user"
                | "-g"
                | "--group"
                | "-C"
                | "-D"
                | "-h"
                | "-p"
                | "-t"
                | "-r"
                | "--chdir"
                | "--host"
                | "--prompt"
        ),
        "timeout" => matches!(flag, "-s" | "--signal" | "-k" | "--kill-after"),
        "xargs" => matches!(
            flag,
            "-n" | "-P"
                | "-I"
                | "-L"
                | "-s"
                | "-a"
                | "-d"
                | "--max-args"
                | "--max-procs"
                | "--max-lines"
                | "--arg-file"
                | "--delimiter"
        ),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "time" => matches!(flag, "-f" | "-o" | "--format" | "--output"),
        "exec" => flag == "-a",
        "stdbuf" => matches!(
            flag,
            "-i" | "-o" | "-e" | "--input" | "--output" | "--error"
        ),
        _ => false,
    }
}

// Each wrapper consumes its own options before handing off to a program.
// Stop at the first ordinary executable. Its arguments are data.
pub fn program(mut words: &[Word]) -> Option<Program<'_>> {
    let mut xargs = false;
    loop {
        let (first, rest) = words.split_first()?;
        let name = first.text.rsplit('/').next()?;
        words = rest;
        match name {
            "busybox" => continue,
            "mise" if matches!(rest.first()?.text.as_str(), "exec" | "x") => {
                let separator = rest.iter().position(|w| w.text == "--")?;
                words = &rest[separator + 1..];
                continue;
            }
            "nix" if matches!(rest.first()?.text.as_str(), "shell" | "develop") => {
                let separator = rest
                    .iter()
                    .position(|w| matches!(w.text.as_str(), "-c" | "--command"))?;
                words = &rest[separator + 1..];
                continue;
            }
            "xargs" => xargs = true,
            "env" | "sudo" | "doas" | "timeout" | "command" | "builtin" | "exec" | "nohup"
            | "time" | "nice" | "stdbuf" | "setsid" => {}
            _ => {
                return Some(Program {
                    name,
                    args: words,
                    xargs,
                });
            }
        }
        while let Some((option, rest)) = words.split_first() {
            let flag = option.text.as_str();
            if flag == "--" {
                words = rest;
                break;
            }
            if !flag.starts_with('-') {
                break;
            }
            if name == "env" && flag == "-S" {
                return Some(Program {
                    name,
                    args: rest,
                    xargs,
                });
            }
            if name == "command" && (flag.contains('v') || flag.contains('V')) {
                return None;
            }
            words = if takes_value(name, flag) {
                rest.get(1..)?
            } else {
                rest
            };
        }
        if name == "timeout" {
            words = words.get(1..)?;
        }
        if matches!(name, "env" | "sudo") {
            while words.first().is_some_and(|w| w.text.contains('=')) {
                words = &words[1..];
            }
        }
    }
}

pub fn inspect(
    words: &[Word],
    piped_lookup: bool,
    depth: usize,
    script: &mut impl FnMut(&str) -> Option<Rule>,
) -> Option<Rule> {
    if depth >= 8 {
        return Some(Rule::Limit);
    }
    let Program { name, args, xargs } = program(words)?;
    match name {
        "fuser" => {
            for w in args {
                let flag = w.text.as_str();
                if flag == "--kill"
                    || flag.strip_prefix('-').is_some_and(|s| {
                        s.contains('k')
                            && s.bytes()
                                .all(|b| b.is_ascii_alphabetic() || matches!(b, b'4' | b'6'))
                    })
                {
                    return Some(Rule::Port);
                }
            }
        }
        "pkill" | "killall" if informational(name, args) || (!xargs && probe(name, args)) => {}
        "pkill" | "killall" | "killall5" => return Some(Rule::Name),
        "kill" => return signal(args, xargs && piped_lookup),
        "bash" | "sh" | "dash" | "zsh" | "ksh" | "ash" => {
            let mut opts = args.iter();
            while let Some(word) = opts.next() {
                let opt = word.text.as_str();
                if opt == "--" || !opt.starts_with(['-', '+']) {
                    break;
                }
                if matches!(opt, "-O" | "+O" | "-o" | "+o" | "--rcfile" | "--init-file") {
                    opts.next();
                    continue;
                }
                if opt.starts_with('-') && !opt.starts_with("--") && opt.contains('c') {
                    return script(&opts.next()?.text);
                }
            }
        }
        "eval" => {
            return script(
                &args
                    .iter()
                    .map(|w| w.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        "env" => {
            // The split-string option constructs argv, not a shell script.
            let (split, tail) = args.split_first()?;
            let expanded: Vec<_> = split
                .text
                .split_ascii_whitespace()
                .map(|s| Word {
                    text: s.to_owned(),
                    lookup: false,
                    uncertain: split.uncertain || s.contains(['$', '\\']),
                })
                .chain(tail.iter().cloned())
                .collect();
            return inspect(&expanded, piped_lookup, depth + 1, script);
        }
        "find" => {
            let mut rest = args;
            while let Some(i) = rest
                .iter()
                .position(|w| matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
            {
                rest = &rest[i + 1..];
                let end = rest
                    .iter()
                    .position(|w| matches!(w.text.as_str(), ";" | "+"))
                    .unwrap_or(rest.len());
                if let Some(issue) = inspect(&rest[..end], false, depth + 1, script) {
                    return Some(issue);
                }
                rest = &rest[end..];
            }
        }
        _ => {}
    }
    None
}

// A zero in target or option-value position is not necessarily a probe.
// In particular, pkill -s 0 selects the current session.
fn zero_signal<'a>(name: &str, args: &'a [Word]) -> Option<&'a [Word]> {
    let (first, rest) = args.split_first()?;
    match (name, first.literal()?) {
        (_, "-0" | "--signal=0") | ("kill" | "killall", "-s0") | ("kill", "-n0") => Some(rest),
        (_, "--signal") | ("kill" | "killall", "-s") | ("kill", "-n") => {
            let (value, tail) = rest.split_first()?;
            (value.literal() == Some("0")).then_some(tail)
        }
        _ => None,
    }
}

fn informational(name: &str, args: &[Word]) -> bool {
    let [arg] = args else {
        return false;
    };
    matches!(
        (name, arg.literal()),
        (_, Some("--help" | "--version" | "-V"))
            | ("pkill", Some("-h"))
            | ("killall", Some("-l" | "--list-signals"))
    )
}

fn probe(name: &str, args: &[Word]) -> bool {
    let Some(rest) = zero_signal(name, args) else {
        return false;
    };
    // A later option (even an abbreviated --signal) can override zero.
    // Accept known filters and literal operands, or an explicit end of options.
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match (name, word.literal()) {
            (_, Some("--")) => return true,
            (_, Some(s)) if !s.starts_with('-') => {}
            ("kill", Some(s)) if s.parse::<i64>().is_ok() => {}
            ("kill", None) if word.lookup_only() => {}
            ("killall", Some("-q" | "--quiet")) => {}
            ("pkill", Some("-x" | "--exact" | "-f" | "--full" | "-fx" | "-xf")) => {}
            ("pkill", Some("-P" | "--parent" | "-g" | "--pgroup" | "-s" | "--session")) => {
                if !words
                    .next()
                    .and_then(Word::literal)
                    .is_some_and(|s| s.parse::<u32>().is_ok())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn signal(args: &[Word], piped_lookup: bool) -> Option<Rule> {
    if probe("kill", args) {
        return None;
    }
    // The leading negative number selects a signal. In target position
    // negative numbers address groups and zero addresses the current group.
    let start = match args.first().map(|w| w.text.as_str()) {
        Some("-l" | "-L" | "--list" | "--table") => return None,
        Some("-s" | "-n" | "--signal") => 2,
        Some(s) if s.starts_with('-') => 1,
        _ => 0,
    };
    for target in args.get(start..)? {
        if target.text.parse::<i64>().is_ok_and(|pid| pid <= 0) {
            return Some(Rule::Group);
        }
        if target.lookup {
            return Some(Rule::Lookup);
        }
    }
    piped_lookup.then_some(Rule::Lookup)
}
