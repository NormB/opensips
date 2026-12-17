//! opensips-build — Shared build-time helpers for `OpenSIPS` Rust modules.
//!
//! Extracts -D flags, SCM version info, and full version strings from
//! the `OpenSIPS` source tree. Used as a `[build-dependencies]` by all
//! module and service build.rs files to eliminate duplicated logic.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Locate the `OpenSIPS` source tree to build against.
///
/// `env` is the value of `OPENSIPS_SRC_DIR`; when set and non-empty it
/// wins. Otherwise the tree enclosing `manifest_dir` is used: the first
/// ancestor holding both `sr_module.h` and `Makefile.defs`. The Rust
/// modules live in `modules-contrib/` of that tree, so a plain
/// `cargo build` binds against the headers the module will be loaded by.
///
/// # Errors
/// When no variable is set and no enclosing tree is found.
pub fn opensips_src_dir(env: Option<&str>, manifest_dir: &Path) -> Result<PathBuf, String> {
    if let Some(dir) = env.filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    manifest_dir
        .ancestors()
        .find(|d| d.join("sr_module.h").is_file() && d.join("Makefile.defs").is_file())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "no OpenSIPS source tree encloses {}; set OPENSIPS_SRC_DIR",
                manifest_dir.display()
            )
        })
}

/// [`opensips_src_dir`] for a build script: reads `OPENSIPS_SRC_DIR` and
/// `CARGO_MANIFEST_DIR`, asks cargo to rerun when the variable changes,
/// and panics with the error message when no tree is found.
#[must_use]
pub fn src_dir_from_env() -> PathBuf {
    println!("cargo:rerun-if-env-changed=OPENSIPS_SRC_DIR");
    let env = std::env::var("OPENSIPS_SRC_DIR").ok();
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    match opensips_src_dir(env.as_deref(), Path::new(&manifest)) {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    }
}

/// A parsed -D flag: name and optional value.
pub type DFlag = (String, Option<String>);

/// Extract all -D flags from `OpenSIPS`'s `make -n -B` dry-run output.
///
/// This is the canonical way to discover what defines `OpenSIPS` was
/// built with, ensuring Rust modules match the exact configuration.
#[must_use]
pub fn extract_dflags(src: &Path) -> Vec<DFlag> {
    let output = Command::new("make")
        .arg("-n")
        .arg("-B")
        .current_dir(src)
        .output();

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => {
            eprintln!("cargo:warning=Failed to run make -n -B: {e}");
            return Vec::new();
        }
    };

    let cc_line = stdout
        .lines()
        .find(|l| l.starts_with("cc ") || l.starts_with("gcc "));

    cc_line.map_or_else(|| {
        eprintln!("cargo:warning=No cc line found in make -n -B output");
        Vec::new()
    }, parse_dflags)
}

/// Parse -D flags from a compiler command line.
///
/// Handles: `-DFOO`, `-DFOO=BAR`, `-DFOO='"string"'`, `-DFOO='"/path/"'`
#[must_use]
pub fn parse_dflags(line: &str) -> Vec<DFlag> {
    let mut flags = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] == 'D' {
            i += 2;
            let start = i;
            let mut in_sq = false;
            let mut in_double_q = false;
            while i < chars.len() {
                match chars[i] {
                    '\'' if !in_double_q => in_sq = !in_sq,
                    '"' if !in_sq => in_double_q = !in_double_q,
                    ' ' | '\t' if !in_sq && !in_double_q => break,
                    _ => {}
                }
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            if let Some(eq) = token.find('=') {
                let name = token[..eq].to_string();
                let mut val = token[eq + 1..].to_string();
                if val.starts_with('\'') && val.ends_with('\'') {
                    val = val[1..val.len() - 1].to_string();
                }
                flags.push((name, Some(val)));
            } else {
                flags.push((token, None));
            }
        } else {
            i += 1;
        }
    }
    flags
}

/// SCM version info extracted from `OpenSIPS` -D flags.
pub struct ScmInfo {
    pub scm_type: String,
    pub scm_rev: String,
}

/// Extract VERSIONTYPE and THISREVISION from parsed -D flags.
///
/// These correspond to `OPENSIPS_SCM_TYPE` and `OPENSIPS_SCM_REV`
/// in the module's `scm_version` struct, which `OpenSIPS` 4.0
/// validates at module load time.
#[must_use]
pub fn extract_scm_info(dflags: &[DFlag]) -> ScmInfo {
    let mut scm_type = "unknown".to_string();
    let mut scm_rev = "unknown".to_string();

    for (name, val) in dflags {
        if name == "VERSIONTYPE" {
            if let Some(v) = val {
                scm_type = v.trim_matches('"').to_string();
            }
        } else if name == "THISREVISION" {
            if let Some(v) = val {
                scm_rev = v.trim_matches('"').to_string();
            }
        }
    }

    ScmInfo { scm_type, scm_rev }
}

/// Emit cargo:rustc-env directives for SCM info.
///
/// Call this from build.rs after extracting dflags:
/// ```no_run
/// let src_path = std::path::Path::new("/usr/local/src/opensips");
/// let dflags = opensips_build::extract_dflags(src_path);
/// opensips_build::emit_scm_env(&dflags);
/// ```
pub fn emit_scm_env(dflags: &[DFlag]) {
    let scm = extract_scm_info(dflags);
    println!("cargo:rustc-env=OPENSIPS_SCM_TYPE={}", scm.scm_type);
    println!("cargo:rustc-env=OPENSIPS_SCM_REV={}", scm.scm_rev);
}

#[cfg(test)]
mod src_dir_tests {
    use super::opensips_src_dir;
    use std::fs;
    use std::path::{Path, PathBuf};

    /// A fresh scratch directory per test, removed on drop.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "opensips-build-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Lay out a fake OpenSIPS tree with a crate under modules-contrib.
    fn fake_tree(root: &Path) -> PathBuf {
        fs::write(root.join("sr_module.h"), "").unwrap();
        fs::write(root.join("Makefile.defs"), "").unwrap();
        let krate = root.join("modules-contrib/rust_x");
        fs::create_dir_all(&krate).unwrap();
        krate
    }

    #[test]
    fn env_override_wins() {
        let s = Scratch::new("env");
        let krate = fake_tree(&s.0);
        let got = opensips_src_dir(Some("/opt/elsewhere"), &krate).unwrap();
        assert_eq!(got, PathBuf::from("/opt/elsewhere"));
    }

    #[test]
    fn empty_env_falls_back_to_enclosing_tree() {
        let s = Scratch::new("empty");
        let krate = fake_tree(&s.0);
        assert_eq!(opensips_src_dir(Some(""), &krate).unwrap(), s.0);
    }

    #[test]
    fn unset_env_finds_enclosing_tree() {
        let s = Scratch::new("walk");
        let krate = fake_tree(&s.0);
        let nested = krate.join("examples/user-script");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(opensips_src_dir(None, &krate).unwrap(), s.0);
        assert_eq!(opensips_src_dir(None, &nested).unwrap(), s.0);
    }

    #[test]
    fn no_tree_is_an_error_naming_the_variable() {
        let s = Scratch::new("none");
        let err = opensips_src_dir(None, &s.0).unwrap_err();
        assert!(err.contains("OPENSIPS_SRC_DIR"), "{err}");
    }

    #[test]
    fn header_alone_is_not_a_tree() {
        // a stray sr_module.h without Makefile.defs must not be taken
        let s = Scratch::new("decoy");
        let inner = s.0.join("a/b");
        fs::create_dir_all(&inner).unwrap();
        fs::write(s.0.join("a/sr_module.h"), "").unwrap();
        assert!(opensips_src_dir(None, &inner).is_err());
    }

    #[test]
    fn path_with_spaces_and_backslash() {
        let s = Scratch::new("odd");
        let root = s.0.join("dir with space\\and backslash");
        fs::create_dir_all(&root).unwrap();
        let krate = fake_tree(&root);
        assert_eq!(opensips_src_dir(None, &krate).unwrap(), root);
    }
}
