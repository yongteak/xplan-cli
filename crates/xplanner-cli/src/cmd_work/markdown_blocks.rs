//! Pure-Rust Markdown to `BlockNote` JSON block array and plain-text converter (`BL-CLI-032`).
//!
//! Emits blocks matching `src/features/docs/doc-schema.tsx`:
//! `heading` (level 1..=3), `paragraph`, `bulletListItem`, `numberedListItem`,
//! `checkListItem` (`props.checked`), `quote`, `codeBlock` (`props.language`), and `divider`.

use serde_json::{json, Value};

/// Result of converting Markdown into `BlockNote` blocks and clean plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConvertedMarkdown {
    pub(crate) blocks: Vec<Value>,
    pub(crate) plain_text: String,
}

#[derive(Default)]
struct BlockBuilder {
    blocks: Vec<Value>,
    plain_lines: Vec<String>,
}

impl BlockBuilder {
    fn push_inline(&mut self, block_type: &str, props: Option<Value>, raw_text: &str) {
        let (content, plain) = parse_inline_content(raw_text);
        let block = match props {
            Some(p) => json!({ "type": block_type, "props": p, "content": content }),
            None => json!({ "type": block_type, "content": content }),
        };
        self.blocks.push(block);
        if !plain.is_empty() {
            self.plain_lines.push(plain);
        }
    }

    fn consume_fenced_code(
        &mut self,
        lines: &[&str],
        mut i: usize,
        fence: (char, usize, &str),
    ) -> usize {
        let mut code_lines = Vec::new();
        while i < lines.len() {
            if is_fence_close(lines[i].trim(), fence.0, fence.1) {
                i += 1;
                break;
            }
            code_lines.push(lines[i]);
            i += 1;
        }
        let code_body = code_lines.join("\n");
        let language = if fence.2.is_empty() { "text" } else { fence.2 };
        self.blocks.push(json!({
            "type": "codeBlock",
            "props": { "language": language },
            "content": [{ "type": "text", "text": code_body, "styles": {} }],
        }));
        if !code_body.trim().is_empty() {
            self.plain_lines.push(code_body);
        }
        i
    }

    fn consume_quote(&mut self, lines: &[&str], mut i: usize, first_quote: &str) -> usize {
        let mut parts = Vec::new();
        if !first_quote.is_empty() {
            parts.push(first_quote);
        }
        while i < lines.len() {
            let Some(q_line) = parse_quote_line(lines[i].trim()) else {
                break;
            };
            i += 1;
            if q_line.is_empty() {
                break;
            }
            parts.push(q_line);
        }
        self.push_inline("quote", None, &parts.join(" "));
        i
    }

    fn consume_paragraph(&mut self, lines: &[&str], mut i: usize) -> usize {
        let mut para_parts = vec![lines[i].trim()];
        i += 1;
        while i < lines.len() {
            let next_trimmed = lines[i].trim();
            if next_trimmed.is_empty() || starts_special_block(next_trimmed) {
                break;
            }
            para_parts.push(next_trimmed);
            i += 1;
        }
        self.push_inline("paragraph", None, &para_parts.join(" "));
        i
    }
}

/// Converts a Markdown document into a valid `BlockNote` block array and plain text.
#[must_use]
pub(crate) fn markdown_to_blocknote(markdown: &str) -> ConvertedMarkdown {
    let lines: Vec<&str> = markdown.lines().collect();
    let mut out = BlockBuilder::default();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if let Some(fence) = parse_fence_open(trimmed) {
            i = out.consume_fenced_code(&lines, i + 1, fence);
        } else if is_thematic_break(trimmed) {
            out.blocks.push(json!({ "type": "divider" }));
            i += 1;
        } else if let Some((level, text)) = parse_heading(trimmed) {
            out.push_inline("heading", Some(json!({ "level": level })), text);
            i += 1;
        } else if let Some((checked, text)) = parse_checklist_item(trimmed) {
            out.push_inline("checkListItem", Some(json!({ "checked": checked })), text);
            i += 1;
        } else if let Some(text) = parse_bullet_item(trimmed) {
            out.push_inline("bulletListItem", None, text);
            i += 1;
        } else if let Some(text) = parse_numbered_item(trimmed) {
            out.push_inline("numberedListItem", None, text);
            i += 1;
        } else if let Some(first_quote) = parse_quote_line(trimmed) {
            i = out.consume_quote(&lines, i + 1, first_quote);
        } else {
            i = out.consume_paragraph(&lines, i);
        }
    }

    ConvertedMarkdown {
        blocks: out.blocks,
        plain_text: out.plain_lines.join("\n"),
    }
}

/// Wraps plain text into `BlockNote` `paragraph` blocks (split on blank lines) so CLI-created
/// plain-text documents never render as an empty editor (`C3`).
#[must_use]
pub(crate) fn plain_text_to_blocks(text: &str) -> Vec<Value> {
    let mut blocks = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_plain_paragraph(&mut current, &mut blocks);
        } else {
            current.push(trimmed);
        }
    }
    flush_plain_paragraph(&mut current, &mut blocks);
    blocks
}

fn flush_plain_paragraph(current: &mut Vec<&str>, blocks: &mut Vec<Value>) {
    if !current.is_empty() {
        let joined = current.join("\n");
        blocks.push(json!({
            "type": "paragraph",
            "content": [{ "type": "text", "text": joined, "styles": {} }],
        }));
        current.clear();
    }
}

fn starts_special_block(trimmed: &str) -> bool {
    parse_fence_open(trimmed).is_some()
        || is_thematic_break(trimmed)
        || parse_heading(trimmed).is_some()
        || parse_checklist_item(trimmed).is_some()
        || parse_bullet_item(trimmed).is_some()
        || parse_numbered_item(trimmed).is_some()
        || parse_quote_line(trimmed).is_some()
}

fn parse_fence_open(trimmed: &str) -> Option<(char, usize, &str)> {
    let first = trimmed.chars().next().filter(|&c| c == '`' || c == '~')?;
    let count = trimmed.chars().take_while(|&c| c == first).count();
    let rest = (count >= 3).then(|| trimmed[count * first.len_utf8()..].trim())?;
    (!(first == '`' && rest.contains('`')))
        .then(|| (first, count, rest.split_whitespace().next().unwrap_or("")))
}

fn is_fence_close(trimmed: &str, fence_char: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count * fence_char.len_utf8()..].trim().is_empty()
}

fn is_thematic_break(trimmed: &str) -> bool {
    let chars: Vec<char> = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    chars.len() >= 3 && matches!(chars[0], '-' | '*' | '_') && chars.iter().all(|&c| c == chars[0])
}

fn parse_heading(trimmed: &str) -> Option<(u8, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    let rest = (1..=6).contains(&hashes).then(|| &trimmed[hashes..])?;
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let text = rest.trim().trim_end_matches('#').trim();
    Some((u8::try_from(hashes.min(3)).unwrap_or(3), text))
}

fn strip_list_marker(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
}

fn parse_checklist_item(trimmed: &str) -> Option<(bool, &str)> {
    let rest = strip_list_marker(trimmed)?.trim_start();
    let (checked, tail) = rest.strip_prefix("[ ]").map(|t| (false, t)).or_else(|| {
        rest.strip_prefix("[x]")
            .or_else(|| rest.strip_prefix("[X]"))
            .map(|t| (true, t))
    })?;
    (tail.is_empty() || tail.starts_with(' ') || tail.starts_with('\t'))
        .then_some((checked, tail.trim()))
}

fn parse_bullet_item(trimmed: &str) -> Option<&str> {
    strip_list_marker(trimmed).map(str::trim)
}

fn parse_numbered_item(trimmed: &str) -> Option<&str> {
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    let after = (1..=9).contains(&digits).then(|| &trimmed[digits..])?;
    after
        .strip_prefix(". ")
        .or_else(|| after.strip_prefix(") "))
        .map(str::trim)
}

fn parse_quote_line(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix('>')
        .map(|r| r.trim_start_matches(' ').trim_end())
}

fn is_safe_href(href: &str) -> bool {
    let lower = href.trim().to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || lower.starts_with('/')
        || lower.starts_with('#')
}

fn try_styled_span(rest: &str) -> Option<(&'static str, &str, usize)> {
    for (delim, style_key) in [("`", "code"), ("**", "bold"), ("~~", "strike")] {
        if let Some(after) = rest.strip_prefix(delim) {
            if let Some(end) = after.find(delim) {
                if end > 0 {
                    return Some((style_key, &after[..end], delim.len() * 2 + end));
                }
            }
        }
    }
    if rest.starts_with('*') && !rest.starts_with("**") && !rest.starts_with("* ") {
        if let Some(end) = rest[1..].find('*') {
            if end > 0 {
                return Some(("italic", &rest[1..=end], end + 2));
            }
        }
    }
    None
}

fn try_inline_link(rest: &str) -> Option<(&str, &str, usize)> {
    let after_open = rest.strip_prefix('[')?;
    let close_bracket = after_open.find("](")?;
    let label = &after_open[..close_bracket];
    let href_part = &after_open[close_bracket + 2..];
    let close_paren = href_part.find(')')?;
    let href = href_part[..close_paren].trim();
    (!label.is_empty() && !href.is_empty()).then_some((
        label,
        href,
        close_bracket + close_paren + 4,
    ))
}

fn parse_inline_content(input: &str) -> (Vec<Value>, String) {
    let mut nodes = Vec::new();
    let mut plain = String::with_capacity(input.len());
    let mut buf = String::new();
    let mut i = 0usize;

    let flush_plain = |buf: &mut String, nodes: &mut Vec<Value>, plain: &mut String| {
        if !buf.is_empty() {
            plain.push_str(buf);
            nodes.push(json!({ "type": "text", "text": buf.as_str(), "styles": {} }));
            buf.clear();
        }
    };

    while i < input.len() {
        let rest = &input[i..];
        if let Some((style_key, inner, consumed)) = try_styled_span(rest) {
            flush_plain(&mut buf, &mut nodes, &mut plain);
            plain.push_str(inner);
            nodes.push(json!({ "type": "text", "text": inner, "styles": { style_key: true } }));
            i += consumed;
        } else if let Some((label, href, consumed)) = try_inline_link(rest) {
            flush_plain(&mut buf, &mut nodes, &mut plain);
            plain.push_str(label);
            let node = if is_safe_href(href) {
                json!({ "type": "link", "href": href, "content": [{ "type": "text", "text": label, "styles": {} }] })
            } else {
                json!({ "type": "text", "text": label, "styles": {} })
            };
            nodes.push(node);
            i += consumed;
        } else if let Some(ch) = rest.chars().next() {
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    flush_plain(&mut buf, &mut nodes, &mut plain);
    (nodes, plain)
}
