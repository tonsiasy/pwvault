/// Mask a secret value for display unless `show` is set.
// Unused until Task 14 wires up the `get` command.
#[allow(dead_code)]
pub fn mask(value: &str, show: bool) -> String {
    if show {
        value.to_string()
    } else {
        "••••••••".to_string()
    }
}
