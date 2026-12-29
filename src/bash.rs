//! Walk executable nodes in a Bash syntax tree. Keep the source of a PID
//! separate from its text so literal examples cannot act like substitutions.
use crate::policy::{self, Rule};
use std::ops::ControlFlow;
use tree_sitter::{Node, ParseOptions, Parser};

const EXPANSION: &str = "\u{fffc}";

#[derive(Clone, Default)]
pub struct Word {
    pub text: String,
    pub lookup: bool,
    // Expansions and partially decoded escapes can't prove a probe is safe.
    pub uncertain: bool,
}

impl Word {
    pub fn literal(&self) -> Option<&str> {
        // A placeholder can survive another parse through bash -c or eval.
        (!self.uncertain && !self.text.contains(EXPANSION)).then_some(&self.text)
    }

    pub fn lookup_only(&self) -> bool {
        self.lookup && self.text == EXPANSION
    }
}

const MAX_SCRIPT_BYTES: usize = 128 * 1024;
const MAX_WITH_DOCUMENT: usize = 1024 * 1024;
const MAX_SCRIPTS: usize = 8;

pub fn check(mut source: &str) -> Option<Rule> {
    if source.len() > MAX_SCRIPT_BYTES {
        let Some(rest) = after_literal_document(source) else {
            return Some(Rule::Limit);
        };
        source = rest;
    }
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .expect("compatible Bash grammar");
    scan(&mut parser, source, 0)
}

// Accept only cat with one heredoc and at most one plain output path.
fn cat_marker(header: &str) -> Option<&str> {
    let space = [' ', '\t'];
    let (before, after) = header
        .trim_start_matches(space)
        .strip_prefix("cat")?
        .split_once("<<")?;
    let (marker, output) = after.split_at(after.find('>').unwrap_or(after.len()));
    let redirect = match (before.trim_matches(space), output) {
        ("", redirect) | (redirect, "") => redirect,
        _ => return None,
    };
    if !redirect.is_empty() {
        let path = redirect
            .strip_prefix(">>")
            .or_else(|| redirect.strip_prefix('>'))?
            .trim_matches(space);
        if path.is_empty()
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        {
            return None;
        }
    }

    Some(marker.trim_matches(space))
}

// Only discount the body of a leading cat. Parse everything after its first
// exact delimiter line with the normal script and parser limits.
fn after_literal_document(source: &str) -> Option<&str> {
    if source.len() > MAX_WITH_DOCUMENT || source.contains('\0') {
        return None;
    }
    let (header, body) = source.split_once('\n')?;
    let marker = cat_marker(header)?;
    let delimiter = match marker.as_bytes() {
        [b'\\', ..] => &marker[1..],
        [b'\'', .., b'\''] | [b'"', .., b'"'] => &marker[1..marker.len() - 1],
        _ => marker,
    };
    if delimiter.is_empty()
        || !delimiter
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let mut rest = body;
    for line in body.split_inclusive('\n') {
        rest = &rest[line.len()..];
        if line.trim_end_matches('\n') == delimiter {
            return (header.len() + 1 + rest.len() <= MAX_SCRIPT_BYTES).then_some(rest);
        }
        // Unquoted heredocs expand substitutions and can join lines before
        // Bash looks for the delimiter. Leave these subject to the usual cap.
        if marker == delimiter && line.contains(['$', '`', '\\']) {
            return None;
        }
    }
    None
}

fn scan(parser: &mut Parser, source: &str, level: usize) -> Option<Rule> {
    if level >= MAX_SCRIPTS {
        return Some(Rule::Limit);
    }
    // Bound parser work even on short, ambiguous or malformed input.
    let mut budget = 40_000usize;
    let mut progress = |_: &tree_sitter::ParseState| {
        if budget == 0 {
            return ControlFlow::Break(());
        }
        budget -= 1;
        ControlFlow::Continue(())
    };
    let options = ParseOptions::new().progress_callback(&mut progress);
    let bytes = source.as_bytes();
    let Some(tree) =
        parser.parse_with_options(&mut |offset, _| &bytes[offset..], None, Some(options))
    else {
        return Some(Rule::Limit);
    };
    let mut cursor = tree.walk();
    let mut depth = 0;
    loop {
        let node = cursor.node();
        if depth > 256 {
            return Some(Rule::Limit);
        }
        if node.kind() == "command" {
            let words = arguments(node, source, true);
            let piped = node.parent().is_some_and(|p| p.kind() == "pipeline")
                && node
                    .prev_named_sibling()
                    .is_some_and(|n| is_lookup(n, source));
            if let Some(rule) =
                policy::inspect(&words, piped, 0, &mut |body| scan(parser, body, level + 1))
            {
                return Some(rule);
            }
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return None;
            }
            depth -= 1;
        }
    }
}

// A redirection can be attached to a whole list. Only its final command
// receives the words after the redirection target.
fn trailing_redirects(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = node.parent()?;
        match parent.kind() {
            "redirected_statement" if parent.child_by_field_name("body") == Some(node) => {
                return Some(parent);
            }
            "list" | "pipeline" | "negated_command" if node.next_named_sibling().is_none() => {
                node = parent
            }
            _ => return None,
        }
    }
}

fn arguments(node: Node<'_>, source: &str, track: bool) -> Vec<Word> {
    let mut words = Vec::new();
    let Some(name) = node.child_by_field_name("name") else {
        return words;
    };
    let mut previous_end = 0;
    let mut push = |part: Node<'_>| {
        // Bash removes unquoted line continuations before splitting words.
        // A space on either side still separates the two arguments.
        let gap = source
            .get(previous_end..part.start_byte())
            .unwrap_or_default();
        if words.is_empty() || gap.is_empty() || !gap.trim_start_matches("\\\n").is_empty() {
            words.push(Word::default());
        }
        decode(part, source, words.last_mut().unwrap(), track);
        previous_end = part.end_byte();
    };
    push(name);
    let mut cursor = node.walk();
    for arg in node.children_by_field_name("argument", &mut cursor) {
        push(arg);
    }
    if let Some(parent) = trailing_redirects(node) {
        let mut outer = parent.walk();
        for redirect in parent.children_by_field_name("redirect", &mut outer) {
            for arg in redirect
                .children_by_field_name("destination", &mut cursor)
                .skip(1)
            {
                push(arg);
            }
            for arg in redirect.children_by_field_name("argument", &mut cursor) {
                push(arg);
            }
        }
    }
    words
}

fn is_lookup(mut node: Node<'_>, source: &str) -> bool {
    while matches!(
        node.kind(),
        "pipeline" | "redirected_statement" | "command_substitution"
    ) {
        let Some(first) = node.named_child(0) else {
            return false;
        };
        node = first;
    }
    if node.kind() != "command" {
        return false;
    }
    let words = arguments(node, source, false);
    policy::program(&words)
        .is_some_and(|call| matches!(call.name, "pgrep" | "pidof" | "fuser" | "lsof"))
}

fn decode(node: Node<'_>, source: &str, word: &mut Word, track: bool) {
    let raw = &source[node.byte_range()];
    match node.kind() {
        "command_name" | "concatenation" | "string" => {
            let mut cursor = node.walk();
            for part in node.named_children(&mut cursor) {
                decode(part, source, word, track);
            }
        }
        "raw_string" => word.text.push_str(raw.trim_matches('\'')),
        "ansi_c_string" => {
            word.uncertain |= raw.contains('\\');
            unescape(
                raw.trim_start_matches('$').trim_matches('\''),
                &mut word.text,
                Quote::Ansi,
            );
        }
        "string_content" => unescape(raw, &mut word.text, Quote::Double),
        "word" | "number" => {
            word.uncertain |= raw.starts_with(['*', '?', '[', '{']);
            unescape(raw, &mut word.text, Quote::Bare);
        }
        _ => {
            if track && node.kind() == "command_substitution" && is_lookup(node, source) {
                word.lookup = true;
            }
            // Retain an opaque place for an unknown expansion. Dropping it
            // could turn an unrelated word into a program name or a flag.
            word.text.push_str(EXPANSION);
        }
    }
}

#[derive(PartialEq, Eq)]
enum Quote {
    Bare,
    Double,
    Ansi,
}

fn unescape(raw: &str, to: &mut String, quote: Quote) {
    if !raw.contains('\\') {
        to.push_str(raw);
        return;
    }
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            to.push(c);
            continue;
        }
        let Some(c) = chars.next() else {
            to.push('\\');
            break;
        };
        if c == '\n' {
            continue;
        }
        if quote == Quote::Double && !matches!(c, '$' | '`' | '"' | '\\') {
            to.push('\\');
        }
        if quote == Quote::Ansi {
            match c {
                'x' | '0'..='7' => {
                    let (base, mut value) = if c == 'x' {
                        (16, 0)
                    } else {
                        (8, c.to_digit(8).unwrap())
                    };
                    for _ in 0..2 {
                        let Some(d) = chars.peek().and_then(|c| c.to_digit(base)) else {
                            break;
                        };
                        value = value * base + d;
                        chars.next();
                    }
                    to.push(char::from(value as u8));
                    continue;
                }
                'n' => {
                    to.push('\n');
                    continue;
                }
                't' => {
                    to.push('\t');
                    continue;
                }
                _ => {}
            }
        }
        to.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_fragments_preserve_argument_boundaries() {
        // Render the same executable and flag multiple ways. Every variant has
        // both a dangerous use and a harmless appearance as data.
        for name in [
            "fuser",
            "fu'ser'",
            r#"f"use"r"#,
            r"fu\ser",
            "fu''ser",
            "fu\\\nser",
            r"fu$'\x73'er",
        ] {
            for flag in [
                "-k",
                "'-k'",
                r"-\k",
                r#"-"k""#,
                "-s'k'",
                "'--kill'",
                r"$'\055k'",
            ] {
                for launcher in [
                    "",
                    "/usr/bin/",
                    "env -- ",
                    "sudo -n ",
                    "timeout 3 ",
                    "command -- ",
                ] {
                    let cmd = format!("{launcher}{name} {flag} 4000/tcp");
                    assert_eq!(check(&cmd), Some(Rule::Port), "{cmd}");
                    assert_eq!(check(&format!("echo {cmd}")), None, "{cmd}");
                    let safe = format!("{launcher}{name} -v 4000/tcp");
                    assert_eq!(check(&safe), None, "{safe}");
                }
            }
        }
    }

    #[test]
    fn ordinary_literal_data_does_not_create_commands() {
        for example in [
            "pkill example",
            "fuser -k 4000/tcp",
            "kill 0",
            "$(killall worker)",
        ] {
            let script = format!("cat <<'END'\n{example}\nEND\n");
            assert_eq!(check(&script), None);
            assert_eq!(check(&format!("{script}kill 0")), Some(Rule::Group));
        }
    }

    #[test]
    fn limits_also_cover_commands_that_launch_commands() {
        for text in [
            "eval ".repeat(50) + "echo done",
            "find . -exec ".repeat(40) + "echo done",
            "$(".repeat(300) + "true" + &")".repeat(300),
        ] {
            assert_eq!(check(&text), Some(Rule::Limit));
        }
    }

    #[test]
    fn unicode_input_does_not_hide_a_following_command() {
        for first in [
            "printf '%s' '🧪'",
            "echo おはよう",
            "echo \"é\"",
            "echo \\字",
            "echo λ > out",
        ] {
            assert_eq!(
                check(&format!("{first}\nfuser -k 4000/tcp")),
                Some(Rule::Port)
            );
        }
    }
}
