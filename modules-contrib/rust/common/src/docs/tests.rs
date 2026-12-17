use super::*;

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

const README: &str = r#"# demo

Intro mentioning #### not_a_heading and webhook(x) in prose.

### Exported Parameters

#### url (string)

text

#### max_queue (integer)

```opensips
#### fenced_param (string)
modparam("demo", "url", "http://x")
```

### Exported Functions

#### webhook(payload)

#### webhook_stats()

### Exported Asynchronous Functions

#### fetch_async(id, [timeout])

### Exported MI Functions

#### demo:demo_status

#### demo_clear

### Exported Statistics

#### sent

#### queue_depth (gauge)

### Notes

#### not_exported
"#;

#[test]
fn reads_the_exported_sections() {
    let d = documented(README);
    assert_eq!(d.params, set(&["url", "max_queue"]));
    assert_eq!(d.functions, set(&["webhook", "webhook_stats", "fetch_async"]));
    assert_eq!(d.mi, set(&["demo_status", "demo_clear"]), "module: prefix dropped");
    assert_eq!(d.stats, set(&["sent", "queue_depth"]));
}

#[test]
fn ignores_headings_in_fences_and_other_sections() {
    let d = documented(README);
    for x in ["fenced_param", "not_exported", "not_a_heading"] {
        assert!(!d.params.contains(x) && !d.functions.contains(x)
            && !d.mi.contains(x) && !d.stats.contains(x), "{x}");
    }
}

#[test]
fn tilde_fences_and_crlf() {
    let r = "### Exported Parameters\r\n\r\n#### a (int)\r\n~~~\r\n#### b (int)\r\n~~~\r\n#### c (int)\r\n";
    assert_eq!(documented(r).params, set(&["a", "c"]));
}

#[test]
fn empty_and_odd_input() {
    assert_eq!(documented(""), Exports::default());
    assert_eq!(documented("#### x\n### Exported Parameters\n####\n#### \n"), Exports::default());
    // a heading without "(" is still a name
    assert_eq!(documented("### Exported Parameters\n#### bare\n").params, set(&["bare"]));
    // odd bytes in a heading are kept verbatim, so they cannot match an export
    let d = documented("### Exported Parameters\n#### we\\ird\0 (string)\n");
    assert_eq!(d.params, set(&["we\\ird\0"]));
}

#[test]
fn drift_reports_both_directions() {
    let actual = Exports {
        params: set(&["url", "max_queue"]),
        functions: set(&["webhook"]),
        mi: set(&["demo_status"]),
        stats: set(&["sent"]),
    };
    let doc = Exports {
        params: set(&["url", "old_param"]),
        functions: set(&["webhook"]),
        mi: set(&["demo_status"]),
        stats: set(&["sent"]),
    };
    let p = drift(&actual, &doc);
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p.iter().any(|l| l.contains("max_queue") && l.contains("not documented")), "{p:?}");
    assert!(p.iter().any(|l| l.contains("old_param") && l.contains("not exported")), "{p:?}");
    assert!(drift(&actual, &actual).is_empty());
}

// a real exports table, built the way modules build theirs
mod table {
    use opensips_rs::sys;
    use std::ptr;

    #[repr(transparent)]
    pub struct S<T, const N: usize>(pub [T; N]);
    unsafe impl<T, const N: usize> Sync for S<T, N> {}

    const NP: [sys::cmd_param; 9] = [sys::cmd_param { flags: 0, fixup: None, free_fixup: None }; 9];
    unsafe extern "C" fn f(_: *mut sys::sip_msg, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void,
        _: *mut std::ffi::c_void, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void,
        _: *mut std::ffi::c_void, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void) -> i32 { 1 }

    pub static CMDS: S<sys::cmd_export_, 3> = S([
        sys::cmd_export_ { name: c"one".as_ptr(), function: Some(f), params: NP, flags: 0 },
        sys::cmd_export_ { name: c"two".as_ptr(), function: Some(f), params: NP, flags: 0 },
        sys::cmd_export_ { name: ptr::null(), function: None, params: NP, flags: 0 },
    ]);
    pub static ACMDS: S<sys::acmd_export_, 1> = S([
        sys::acmd_export_ { name: ptr::null(), function: None, params: NP },
    ]);
    pub static PARAMS: S<sys::param_export_, 2> = S([
        sys::param_export_ { name: c"p".as_ptr(), type_: 1, param_pointer: ptr::null_mut() },
        sys::param_export_ { name: ptr::null(), type_: 0, param_pointer: ptr::null_mut() },
    ]);
    pub static STATS: S<sys::stat_export_, 2> = S([
        sys::stat_export_ { name: c"hits".as_ptr() as *mut _, flags: 0, stat_pointer: ptr::null_mut() },
        sys::stat_export_ { name: ptr::null_mut(), flags: 0, stat_pointer: ptr::null_mut() },
    ]);
    const NR: sys::mi_recipe_ = sys::mi_recipe_ { cmd: None, params: [ptr::null_mut(); 20] };
    pub static MI: S<sys::mi_export_, 2> = S([
        sys::mi_export_ { name: c"show".as_ptr() as *mut _, help: ptr::null_mut(), flags: 0,
            init_f: None, recipes: [NR; 48], aliases: [ptr::null(); 4] },
        sys::mi_export_ { name: ptr::null_mut(), help: ptr::null_mut(), flags: 0,
            init_f: None, recipes: [NR; 48], aliases: [ptr::null(); 4] },
    ]);
}

#[test]
fn walks_an_exports_table() {
    let mut e: opensips_rs::sys::module_exports = unsafe { std::mem::zeroed() };
    e.cmds = table::CMDS.0.as_ptr();
    e.acmds = table::ACMDS.0.as_ptr();
    e.params = table::PARAMS.0.as_ptr();
    e.stats = table::STATS.0.as_ptr() as *const _;
    e.mi_cmds = table::MI.0.as_ptr();
    let x = unsafe { exports_of(&e) };
    assert_eq!(x.functions, set(&["one", "two"]));
    assert_eq!(x.params, set(&["p"]));
    assert_eq!(x.stats, set(&["hits"]));
    assert_eq!(x.mi, set(&["show"]));
    // every table absent
    let z: opensips_rs::sys::module_exports = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { exports_of(&z) }, Exports::default());
}
