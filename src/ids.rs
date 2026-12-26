//! Identifiers: their syntax, derivation and indexing.

use std::collections::HashMap;

/// The ID of the threat a rule produces on an element:
/// `<rule-id>@<full-element-id>`
/// ([ADR-0007](https://github.com/Gronner/ThreatWeaver/blob/main/docs/adr/0007-canonical-human-readable-threat-ids.md)).
pub fn threat_id(rule_id: &str, element_id: &str) -> String {
    format!("{rule_id}@{element_id}")
}

/// Split a threat ID into its rule ID and its full element ID, if it has the
/// syntax `<rule-id>@<full-element-id>`. Whether a rule or an element with
/// these IDs exists is not checked.
pub fn parse_threat_id(id: &str) -> Option<(&str, &str)> {
    let (rule_id, element_id) = id.split_once('@')?;
    (is_threat_name(rule_id) && is_full_id(element_id)).then_some((rule_id, element_id))
}

/// The ID of a rule or of a manual threat: a manual threat inside a component
/// has the component path in front, `ota-eu/supply-chain`.
pub fn is_threat_name(id: &str) -> bool {
    match id.rsplit_once('/') {
        Some((path, name)) => is_full_id(path) && is_rule_id(name),
        None => is_rule_id(id),
    }
}

/// What the messages say about the syntax that `is_local_id` checks.
pub const LOCAL_ID_SYNTAX: &str =
    "IDs consist of lowercase letters, digits and '-', and start with a letter or a digit";

/// What the messages say about the syntax that `is_full_id` checks.
pub const FULL_ID_SYNTAX: &str = "IDs consist of lowercase letters, digits and '-', joined by '/', \
     and each part starts with a letter or a digit";

/// What the messages say about the syntax that `is_rule_id` checks.
pub const RULE_ID_SYNTAX: &str =
    "IDs consist of letters, digits, '.', '_' and '-', and start with a letter or a digit";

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

/// IDs in order, each once, so a result doesn't depend on the order of the IR.
pub(crate) fn sorted_ids<T: Ord>(ids: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut ids: Vec<T> = ids.into_iter().collect();
    ids.sort();
    ids.dedup();
    ids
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
    fn threat_ids_are_parsed_into_rule_and_element() {
        assert_eq!(
            parse_threat_id("STRIDE.T.flow-tampering@f-order"),
            Some(("STRIDE.T.flow-tampering", "f-order"))
        );
        // Component paths are part of the element ID.
        assert_eq!(
            parse_threat_id("STRIDE.T.flow-tampering@ota-eu/f-sign"),
            Some(("STRIDE.T.flow-tampering", "ota-eu/f-sign"))
        );
        assert_eq!(parse_threat_id("STRIDE.T.flow-tampering"), None);
        assert_eq!(parse_threat_id(""), None);
        assert_eq!(parse_threat_id("@f-order"), None);
        assert_eq!(parse_threat_id("rule@"), None);
        // Invalid rule part, invalid element part, a second '@'.
        assert_eq!(parse_threat_id("-rule@f-order"), None);
        assert_eq!(parse_threat_id("rule@F-order"), None);
        assert_eq!(parse_threat_id("rule@a//b"), None);
        assert_eq!(parse_threat_id("rule@a@b"), None);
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
