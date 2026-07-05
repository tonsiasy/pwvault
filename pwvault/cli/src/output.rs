/// Mask a secret value for display unless `show` is set.
pub fn mask(value: &str, show: bool) -> String {
    if show {
        value.to_string()
    } else {
        "••••••••".to_string()
    }
}
