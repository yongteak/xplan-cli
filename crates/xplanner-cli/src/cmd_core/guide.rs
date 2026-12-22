//! Bundled `guide` markdown output commands (`xplan guide [topic]`, `wbs guide`, `task guide`).

use clap::Args;
use serde_json::{json, Value};

pub(crate) const GUIDE_OVERVIEW: &str = include_str!("../../guides/overview.md");
pub(crate) const GUIDE_WBS: &str = include_str!("../../guides/wbs.md");
pub(crate) const GUIDE_TASK: &str = include_str!("../../guides/task.md");

const AVAILABLE_CORE_TOPICS: &[&str] = &["overview", "wbs", "task"];
const DOMAIN_GUIDE_COMMANDS: &[&str] = &[
    "xplan guide overview",
    "xplan wbs guide",
    "xplan task guide",
    "xplan record guide",
    "xplan doc guide",
    "xplan weekly guide",
];

/// Arguments for `xplan guide [topic]`.
#[derive(Debug, Clone, Args)]
pub(crate) struct GuideArgs {
    /// Guide topic to display (`overview` | `wbs` | `task`; defaults to `overview`)
    pub(crate) topic: Option<String>,
}

/// Build the `(JSON, human_text)` response for a bundled markdown guide.
pub(crate) fn render_bundled_guide(topic: &str, content: &str) -> (Value, String) {
    let payload = json!({
        "topic": topic,
        "found": true,
        "format": "markdown",
        "content": content,
    });
    (payload, content.to_string())
}

/// Execute `xplan guide [topic]` offline.
pub(crate) fn execute_guide(args: &GuideArgs) -> (Value, String) {
    let raw = args.topic.as_deref().map_or("overview", str::trim);
    let normalized = if raw.is_empty() {
        "overview".to_string()
    } else {
        raw.to_ascii_lowercase()
    };

    match normalized.as_str() {
        "overview" => render_bundled_guide("overview", GUIDE_OVERVIEW),
        "wbs" => render_bundled_guide("wbs", GUIDE_WBS),
        "task" => render_bundled_guide("task", GUIDE_TASK),
        "record" | "doc" | "weekly" => {
            let suggested = format!("xplan {normalized} guide");
            let hint = format!("View the '{normalized}' domain guide with `{suggested}`");
            let payload = json!({
                "topic": normalized,
                "found": false,
                "suggestedCommand": suggested,
                "availableTopics": AVAILABLE_CORE_TOPICS,
                "domainGuides": DOMAIN_GUIDE_COMMANDS,
                "hint": hint,
            });
            let human = format!(
                "{hint}\nAvailable core guides: {}",
                AVAILABLE_CORE_TOPICS.join(", ")
            );
            (payload, human)
        }
        other => {
            let hint = format!(
                "Topic '{other}' is not a bundled core guide. Use `overview`, `wbs`, `task`, or a domain `<domain> guide` command"
            );
            let payload = json!({
                "topic": other,
                "found": false,
                "availableTopics": AVAILABLE_CORE_TOPICS,
                "domainGuides": DOMAIN_GUIDE_COMMANDS,
                "hint": hint,
            });
            let human = format!(
                "{hint}\nCore topics: {}\nDomain guides:\n  {}",
                AVAILABLE_CORE_TOPICS.join(", "),
                DOMAIN_GUIDE_COMMANDS.join("\n  ")
            );
            (payload, human)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_hangul(text: &str) -> bool {
        text.chars().any(|ch| {
            ('\u{AC00}'..='\u{D7A3}').contains(&ch)
                || ('\u{1100}'..='\u{11FF}').contains(&ch)
                || ('\u{3130}'..='\u{318F}').contains(&ch)
        })
    }

    #[test]
    fn bundled_guides_are_english_only_without_hangul() {
        let bundled = [
            ("overview.md", GUIDE_OVERVIEW),
            ("wbs.md", GUIDE_WBS),
            ("task.md", GUIDE_TASK),
            ("record.md", include_str!("../../guides/record.md")),
            ("doc.md", include_str!("../../guides/doc.md")),
            ("weekly.md", include_str!("../../guides/weekly.md")),
        ];

        for (name, content) in bundled {
            assert!(!content.trim().is_empty(), "{name} must not be empty");
            assert!(
                !contains_hangul(content),
                "{name} must not contain Hangul characters (INV-CLI-EN)"
            );
        }
    }
}
