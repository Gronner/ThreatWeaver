//! Identifiers derived by the core.

/// The ID of the threat a rule produces on an element:
/// `<rule-id>@<full-element-id>`
/// ([ADR-0007](../docs/adr/0007-canonical-human-readable-threat-ids.md)).
pub fn threat_id(rule_id: &str, element_id: &str) -> String {
    format!("{rule_id}@{element_id}")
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
}
