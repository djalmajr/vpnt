/// Pure refusal rule for `native/component-version`: exactly one line of
/// three dot-separated numbers without leading zeros. A single final
/// newline is allowed; a second line, an empty line, a wrong part count,
/// a non-numeric part, a leading zero or a suffix is refused.
///
/// `build.rs` applies it, and `src/identifiers.rs` tests it.
pub fn parse(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("the file is empty".into());
    }
    let line = raw.strip_suffix('\n').unwrap_or(raw);
    if line.is_empty() {
        return Err("the file has an empty line".into());
    }
    if line.contains('\n') || line.contains('\r') {
        return Err("the file must have exactly one line".into());
    }
    let parts: Vec<&str> = line.split('.').collect();
    if parts.len() != 3 {
        return Err("the version must have exactly three dot-separated numbers".into());
    }
    for part in &parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{part:?} is not a number"));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(format!("{part:?} has a leading zero"));
        }
    }
    Ok(line.to_owned())
}
