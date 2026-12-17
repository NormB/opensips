//! Keep a module's README.md in step with what the module exports.

use std::collections::BTreeSet;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Exports {
    pub params: BTreeSet<String>,
    pub functions: BTreeSet<String>,
    pub mi: BTreeSet<String>,
    pub stats: BTreeSet<String>,
}

/// # Safety
/// `e` must be a module's `exports`, its tables NULL-terminated.
pub unsafe fn exports_of(e: &opensips_rs::sys::module_exports) -> Exports {
    use std::ffi::{c_char, CStr};
    unsafe fn names<T>(mut p: *const T, name: impl Fn(&T) -> *const c_char, out: &mut BTreeSet<String>) {
        while !p.is_null() {
            let n = name(unsafe { &*p });
            if n.is_null() {
                break;
            }
            out.insert(unsafe { CStr::from_ptr(n) }.to_string_lossy().into_owned());
            p = unsafe { p.add(1) };
        }
    }
    let mut x = Exports::default();
    unsafe {
        names(e.cmds, |c| c.name, &mut x.functions);
        names(e.acmds, |c| c.name, &mut x.functions);
        names(e.params, |c| c.name, &mut x.params);
        names(e.mi_cmds, |c| c.name as *const c_char, &mut x.mi);
        names(e.stats, |c| c.name as *const c_char, &mut x.stats);
    }
    x
}

/// What README.md documents: the `#### name...` headings under its
/// `### Exported ...` sections (fenced code skipped).  A heading is
/// cut at the first `(` or space; MI names lose their `module:` prefix.
pub fn documented(readme: &str) -> Exports {
    let mut x = Exports::default();
    let mut section: Option<&str> = None;
    let mut fence: Option<&str> = None;
    for line in readme.lines() {
        let line = line.trim_end_matches('\r');
        let t = line.trim_start();
        if let Some(f) = fence {
            if t.starts_with(f) {
                fence = None;
            }
            continue;
        }
        if t.starts_with("```") || t.starts_with("~~~") {
            fence = Some(&t[..3]);
            continue;
        }
        if let Some(h) = line.strip_prefix("### ") {
            section = Some(h.trim());
            continue;
        }
        if line.starts_with("## ") || line.starts_with("# ") {
            section = None;
            continue;
        }
        let Some(h) = line.strip_prefix("#### ") else { continue };
        let name = h.trim().split(['(', ' ']).next().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let (set, name) = match section {
            Some("Exported Parameters") => (&mut x.params, name),
            Some("Exported Functions" | "Exported Asynchronous Functions") => (&mut x.functions, name),
            Some("Exported MI Functions") => (&mut x.mi, name.rsplit(':').next().unwrap_or(name)),
            Some("Exported Statistics") => (&mut x.stats, name),
            _ => continue,
        };
        set.insert(name.to_string());
    }
    x
}

/// One line per name exported but not documented, or documented but not
/// exported.
pub fn drift(actual: &Exports, doc: &Exports) -> Vec<String> {
    let mut out = Vec::new();
    for (kind, a, d) in [
        ("parameter", &actual.params, &doc.params),
        ("function", &actual.functions, &doc.functions),
        ("MI command", &actual.mi, &doc.mi),
        ("statistic", &actual.stats, &doc.stats),
    ] {
        for n in a.difference(d) {
            out.push(format!("{kind} '{n}' is exported but not documented"));
        }
        for n in d.difference(a) {
            out.push(format!("{kind} '{n}' is documented but not exported"));
        }
    }
    out
}

/// The drift between a module's `exports` and its README.md (the one
/// next to its Cargo.toml).
///
/// # Safety
/// As [`exports_of`].
pub unsafe fn readme_drift(e: &opensips_rs::sys::module_exports, manifest_dir: &str) -> Vec<String> {
    let path = format!("{manifest_dir}/README.md");
    match std::fs::read_to_string(&path) {
        Ok(r) => drift(&unsafe { exports_of(e) }, &documented(&r)),
        Err(err) => vec![format!("{path}: {err}")],
    }
}

#[cfg(test)]
mod tests;
