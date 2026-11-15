//! The family's `text` names for outside text as it may be shown, which VibePort keeps in
//! `procs` (`procs::clean_max` is the template's, the same rules): About's install check
//! (`check`, `trust`) calls them by these names, as in every VibeWare app.

/// Outside text as it may be shown, at most `max` characters (`procs::clean_max`).
pub fn clean_max(s: &str, max: usize) -> String {
    crate::procs::clean_max(s, max)
}

/// UTF-16 from Windows as shown text: a lone surrogate becomes U+FFFD, then cleaned.
pub fn clean_wide(w: &[u16], max: usize) -> String {
    clean_max(&String::from_utf16_lossy(w), max)
}
