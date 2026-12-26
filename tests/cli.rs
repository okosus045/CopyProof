use copyproof::{compare, compare_folders, inventory, load_manifest};
use std::{fs, path::PathBuf, process::Command, sync::atomic::AtomicBool};
fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "cp-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::create_dir_all(&p);
    if cfg!(windows) {
        p
    } else {
        p.canonicalize().unwrap()
    }
}
fn dirs() -> (PathBuf, PathBuf, PathBuf) {
    let p = temp();
    let a = p.join("source");
    let b = p.join("dest");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    (p, a, b)
}
fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_copyproof"))
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn cli_manifest_verify() {
    let (p, a, b) = dirs();
    for d in [&a, &b] {
        fs::write(d.join("fixture"), b"abc").unwrap();
        fs::create_dir(d.join("empty")).unwrap();
    }
    let m = p.join("manifest.json");
    let r = run(&["manifest", a.to_str().unwrap(), m.to_str().unwrap()]);
    assert!(r.status.success(), "{:?}", r.stderr);
    let raw = fs::read_to_string(&m).unwrap();
    assert!(!raw.contains(p.to_str().unwrap()));
    let r = run(&["verify", m.to_str().unwrap(), b.to_str().unwrap(), "--json"]);
    assert!(r.status.success(), "{:?}", r.stderr);
    let j: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(j["matched_files"], 1);
    assert_eq!(j["matched_directories"], 1);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn comparisons() {
    let (p, a, b) = dirs();
    for (name, x, y) in [
        ("short", "abc", "a"),
        ("long", "a", "abc"),
        ("hash", "abc", "xyz"),
    ] {
        fs::write(a.join(name), x).unwrap();
        fs::write(b.join(name), y).unwrap();
    }
    fs::write(a.join("missing"), "x").unwrap();
    fs::write(b.join("extra"), "x").unwrap();
    fs::create_dir(a.join("type")).unwrap();
    fs::write(b.join("type"), "x").unwrap();
    let r = compare_folders(&a, &b, &AtomicBool::new(false), |_, _, _| {}).unwrap();
    let kinds = r
        .differences
        .iter()
        .map(|d| d.kind.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for k in [
        "truncated",
        "size-mismatch",
        "hash-mismatch",
        "missing",
        "extra",
        "type-mismatch",
    ] {
        assert!(kinds.contains(k), "{k}");
    }
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn overlap() {
    let (p, a, _) = dirs();
    let b = a.join("nested");
    fs::create_dir(&b).unwrap();
    assert!(compare_folders(&a, &b, &AtomicBool::new(false), |_, _, _| {}).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn partial_not_missing() {
    let (p, a, b) = dirs();
    fs::write(a.join("a"), b"a").unwrap();
    let cancel = AtomicBool::new(false);
    let x = inventory(&a, &cancel, |_, _| {}).unwrap();
    let mut y = inventory(&b, &cancel, |_, _| {}).unwrap();
    y.complete = false;
    let r = compare(x, y).unwrap();
    assert_eq!(r.differences[0].kind, "unknown-destination");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn manifest_unsafe() {
    let (p, a, _) = dirs();
    let f = p.join("bad.json");
    let m = inventory(&a, &AtomicBool::new(false), |_, _| {}).unwrap();
    let mut v = serde_json::to_value(m).unwrap();
    v["entries"] = serde_json::json!([{"path":"../escape","kind":"directory","status":"ok"}]);
    fs::write(&f, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(load_manifest(&f).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn no_overwrite() {
    let (p, a, _) = dirs();
    let f = p.join("out");
    fs::write(&f, b"original").unwrap();
    let r = run(&["manifest", a.to_str().unwrap(), f.to_str().unwrap()]);
    assert_eq!(r.status.code(), Some(1));
    assert_eq!(fs::read(&f).unwrap(), b"original");
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn link_refused() {
    let (p, a, b) = dirs();
    fs::write(b.join("fixture"), b"x").unwrap();
    std::os::unix::fs::symlink(b.join("fixture"), a.join("link")).unwrap();
    let m = inventory(&a, &AtomicBool::new(false), |_, _| {}).unwrap();
    assert!(!m.complete);
    assert_eq!(m.entries[0].kind, "link");
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn portable_collision() {
    let (p, a, _) = dirs();
    fs::write(a.join("A"), b"x").unwrap();
    fs::write(a.join("a"), b"x").unwrap();
    if fs::read_dir(&a).unwrap().count() < 2 {
        fs::remove_dir_all(p).unwrap();
        return;
    }
    let m = inventory(&a, &AtomicBool::new(false), |_, _| {}).unwrap();
    assert!(!m.complete);
    assert!(m.issues.iter().any(|i| i.code == "portable-collision"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cancellation() {
    let (p, a, _) = dirs();
    assert!(inventory(&a, &AtomicBool::new(true), |_, _| {}).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn imported_issue_redacted() {
    let (p, a, _) = dirs();
    let mut m = inventory(&a, &AtomicBool::new(false), |_, _| {}).unwrap();
    m.issues.push(copyproof::Issue {
        code: "FIXTURE_SECRET_CODE".into(),
        path: "relative".into(),
        message: "FIXTURE_SECRET_MESSAGE".into(),
    });
    let f = p.join("list.json");
    fs::write(&f, serde_json::to_vec(&m).unwrap()).unwrap();
    let clean = load_manifest(&f).unwrap();
    assert!(!clean.complete);
    assert!(!serde_json::to_string(&clean)
        .unwrap()
        .contains("FIXTURE_SECRET"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn manifest_missing_parent() {
    let (p, a, _) = dirs();
    let mut m = inventory(&a, &AtomicBool::new(false), |_, _| {}).unwrap();
    m.entries.push(copyproof::Entry {
        path: "missing/child".into(),
        kind: "directory".into(),
        status: "ok".into(),
        size: None,
        sha256: None,
    });
    assert!(copyproof::validate(m).is_err());
    fs::remove_dir_all(p).unwrap();
}
