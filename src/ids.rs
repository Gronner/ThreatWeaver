//! Identifiers: their syntax, derivation and indexing.

use std::collections::HashMap;

/// The ID of the threat a rule produces on an element:
/// `<rule-id>@<full-element-id>`
/// ([ADR-0007](../docs/adr/0007-canonical-human-readable-threat-ids.md)).
pub fn threat_id(rule_id: &str, element_id: &str) -> String {
    format!("{rule_id}@{element_id}")
}

/// A local element or component ID: `[a-z0-9][a-z0-9-]*`.
pub fn is_local_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(
        chars.next(),
        Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit()
    ) && chars.all(|character| {
        character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
    })
}

/// A full element or component ID: local IDs joined by `/`.
pub fn is_full_id(id: &str) -> bool {
    id.split('/').all(is_local_id)
}

/// A rule ID: `[A-Za-z0-9][A-Za-z0-9._-]*`.
pub fn is_rule_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphanumeric())
        && chars.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
}

/// Map IDs to positions. The first item with an ID wins, later ones are
/// reported as duplicates.
pub(crate) fn index_by<'a, T>(
    kind: &str,
    items: &'a [T],
    id: impl Fn(&'a T) -> &'a str,
    problems: &mut Vec<String>,
) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        if map.contains_key(id(item)) {
            problems.push(format!("duplicate {kind} ID '{}'", id(item)));
        } else {
            map.insert(id(item).to_owned(), index);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_rule_and_element() {
        assert_eq!(
            threat_id("STRIDE.T.flow-tampering", "ota-eu/f-sign"),
            "STRIDE.T.flow-tampering@ota-eu/f-sign"
        );
    }

    #[test]
    fn element_ids() {
        assert!(is_local_id("a"));
        assert!(is_local_id("0-a-b"));
        assert!(!is_local_id(""));
        assert!(!is_local_id("-a"));
        assert!(!is_local_id("A"));
        assert!(!is_local_id("a_b"));
        assert!(!is_local_id("a/b"));
        assert!(is_full_id("ota-eu/api"));
        assert!(!is_full_id("ota-eu//api"));
        assert!(!is_full_id("/api"));
        assert!(!is_full_id("api/"));
    }

    #[test]
    fn rule_ids() {
        assert!(is_rule_id("STRIDE.T.flow-tampering"));
        assert!(is_rule_id("a_b"));
        assert!(!is_rule_id("-a"));
        assert!(!is_rule_id(".a"));
        assert!(!is_rule_id("a@b"));
        assert!(!is_rule_id(""));
    }
}
