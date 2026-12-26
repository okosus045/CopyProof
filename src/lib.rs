pub mod fileguard;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use unicode_casefold::UnicodeCaseFold;
use unicode_normalization::UnicodeNormalization;
const MAX_ENTRIES: usize = 100000;
const MAX_DEPTH: usize = 64;
const MAX_JSON: u64 = 128 * 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub kind: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issue {
    pub code: String,
    pub path: String,
    pub message: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u8,
    pub algorithm: String,
    pub created_utc: String,
    pub complete: bool,
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub issues: Vec<Issue>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Difference {
    pub path: String,
    pub kind: String,
    pub source: Option<Entry>,
    pub destination: Option<Entry>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub schema: u8,
    pub algorithm: String,
    pub source_created_utc: String,
    pub destination_created_utc: String,
    pub complete: bool,
    pub matched_files: usize,
    pub matched_directories: usize,
    pub verified_bytes: u128,
    pub differences: Vec<Difference>,
    pub source_issues: Vec<Issue>,
    pub destination_issues: Vec<Issue>,
    pub result: String,
    pub warning: String,
}
fn check(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        Err("Verification cancelled".into())
    } else {
        Ok(())
    }
}
fn visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c,'\u{00ad}'|'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')
}
fn tidy(s: &str) -> String {
    s.chars()
        .take(4096)
        .map(|c| if visible(c) { c } else { '�' })
        .collect()
}
fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 4096
        && !s.contains('\\')
        && !s.starts_with('/')
        && !(s.as_bytes().get(1) == Some(&b':') && s.as_bytes()[0].is_ascii_alphabetic())
        && s.chars().all(visible)
        && s.split('/').all(|p| !matches!(p, "" | "." | ".."))
}
fn portable_name(s: &str) -> bool {
    s.split('/').all(|p| {
        let base = p
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let reserved = matches!(
            base.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|a| {
            base.strip_prefix(*a).is_some_and(|x| {
                matches!(
                    x,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        });
        !p.ends_with(['.', ' ']) && !reserved && !p.contains(['<', '>', ':', '"', '|', '?', '*'])
    })
}
fn key(s: &str) -> String {
    s.split('/')
        .map(|x| {
            let n = x.nfc().collect::<String>().case_fold().collect::<String>();
            n.trim_end_matches(['.', ' ']).to_owned()
        })
        .collect::<Vec<_>>()
        .join("/")
}
fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn relative(root: &Path, p: &Path) -> Option<String> {
    Some(
        p.strip_prefix(root)
            .ok()?
            .components()
            .map(|c| c.as_os_str().to_str())
            .collect::<Option<Vec<_>>>()?
            .join("/"),
    )
}
fn entry(
    path: String,
    kind: &str,
    status: &str,
    size: Option<u64>,
    sha256: Option<String>,
) -> Entry {
    Entry {
        path,
        kind: kind.into(),
        status: status.into(),
        size,
        sha256,
    }
}
fn issue(issues: &mut Vec<Issue>, code: &str, path: &str, msg: &str) {
    let mut shown = tidy(path);
    if shown.starts_with(['/', '\\']) || shown.as_bytes().get(1) == Some(&b':') {
        shown = format!("./{shown}")
    }
    issues.push(Issue {
        code: code.into(),
        path: shown,
        message: msg.into(),
    })
}
pub fn inventory(
    root: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, u64),
) -> Result<Manifest, String> {
    fileguard::ordinary_tree(root)?;
    let root = std::path::absolute(root).map_err(|_| "Invalid folder")?;
    let mut entries = vec![];
    let mut issues = vec![];
    let mut complete = true;
    let mut visited = 0;
    let mut bytes = 0u64;
    let mut stack = vec![(root.clone(), 0usize)];
    let mut keys = BTreeMap::new();
    let mut buf = vec![0u8; 1024 * 1024];
    'folders: while let Some((folder, depth)) = stack.pop() {
        check(cancel)?;
        let folder_name = relative(&root, &folder).unwrap_or_default();
        if depth > MAX_DEPTH {
            issue(
                &mut issues,
                "depth-limit",
                &folder_name,
                "Maximum directory depth reached",
            );
            complete = false;
            continue;
        }
        let meta = match fs::symlink_metadata(&folder) {
            Ok(m) => m,
            Err(_) => {
                issue(
                    &mut issues,
                    "unreadable",
                    &folder_name,
                    "Directory unavailable",
                );
                complete = false;
                continue;
            }
        };
        if fileguard::linked(&meta) || !meta.is_dir() {
            issue(
                &mut issues,
                "link",
                &folder_name,
                "Directory became unavailable or a link",
            );
            complete = false;
            continue;
        }
        let listing = match fs::read_dir(&folder) {
            Ok(l) => l,
            Err(_) => {
                issue(
                    &mut issues,
                    "unreadable",
                    &folder_name,
                    "Directory enumeration unavailable",
                );
                complete = false;
                continue;
            }
        };
        for item in listing {
            check(cancel)?;
            if visited >= MAX_ENTRIES {
                issue(
                    &mut issues,
                    "entry-limit",
                    "",
                    "Inventory entry limit reached",
                );
                complete = false;
                break 'folders;
            }
            visited += 1;
            progress(visited, bytes);
            let p = match item {
                Ok(e) => e.path(),
                Err(_) => {
                    issue(&mut issues, "unreadable", &folder_name, "Entry unavailable");
                    complete = false;
                    continue;
                }
            };
            let name = match relative(&root, &p) {
                Some(n) if safe_name(&n) => n,
                _ => {
                    issue(
                        &mut issues,
                        "unsafe-path",
                        &folder_name,
                        "Name cannot be represented safely",
                    );
                    complete = false;
                    continue;
                }
            };
            if !portable_name(&name) {
                issue(
                    &mut issues,
                    "nonportable-name",
                    &name,
                    "Name may not transfer to Windows-compatible filesystems",
                );
                complete = false
            }
            if keys
                .insert(key(&name), name.clone())
                .is_some_and(|old| old != name)
            {
                issue(
                    &mut issues,
                    "portable-collision",
                    &name,
                    "Case/Unicode/Windows path collision",
                );
                complete = false
            }
            let m = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    entries.push(entry(name.clone(), "unknown", "unreadable", None, None));
                    issue(&mut issues, "unreadable", &name, "Metadata unavailable");
                    complete = false;
                    continue;
                }
            };
            if fileguard::linked(&m) {
                entries.push(entry(name.clone(), "link", "skipped", None, None));
                issue(&mut issues, "link", &name, "Link or reparse point skipped");
                complete = false;
                continue;
            }
            if m.is_dir() {
                entries.push(entry(name, "directory", "ok", None, None));
                stack.push((p, depth + 1));
                continue;
            }
            if !m.is_file() {
                entries.push(entry(name.clone(), "special", "skipped", None, None));
                issue(&mut issues, "special", &name, "Nonregular entry skipped");
                complete = false;
                continue;
            }
            let hash = (|| -> Result<String, String> {
                let (mut f, opened) = fileguard::open_regular(&p, i64::MAX as u64, false)?;
                if !fileguard::same(&m, &opened) {
                    return Err("File changed before scan".into());
                }
                let mut total = 0;
                let mut h = Sha256::new();
                loop {
                    check(cancel)?;
                    let n = f.read(&mut buf).map_err(|_| "Unable to read file")?;
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                    bytes = bytes.saturating_add(n as u64);
                    progress(visited, bytes);
                    if total > opened.len() {
                        return Err("File grew during scan".into());
                    }
                    h.update(&buf[..n]);
                }
                if !fileguard::unchanged(&p, &f, &opened, total) {
                    return Err("File changed during scan".into());
                }
                Ok(format!("{:x}", h.finalize()))
            })();
            check(cancel)?;
            match hash {
                Ok(h) => entries.push(entry(name, "file", "ok", Some(m.len()), Some(h))),
                Err(_) => {
                    entries.push(entry(
                        name.clone(),
                        "file",
                        "unreadable",
                        Some(m.len()),
                        None,
                    ));
                    issue(
                        &mut issues,
                        "unreadable",
                        &name,
                        "File unreadable or changed during hashing",
                    );
                    complete = false
                }
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    validate(Manifest {
        schema: 1,
        algorithm: "sha256".into(),
        created_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        complete,
        entries,
        issues,
    })
}
pub fn validate(mut m: Manifest) -> Result<Manifest, String> {
    if m.schema != 1
        || m.algorithm != "sha256"
        || m.created_utc.len() > 40
        || DateTime::parse_from_rfc3339(&m.created_utc).is_err()
        || m.entries.len() > MAX_ENTRIES
        || m.issues.len() > MAX_ENTRIES * 2
    {
        return Err("Invalid manifest schema, timestamp or limits".into());
    }
    let mut paths = BTreeMap::new();
    let mut keys = BTreeSet::new();
    for e in &mut m.entries {
        if !safe_name(&e.path)
            || !matches!(
                e.kind.as_str(),
                "directory" | "file" | "link" | "special" | "unknown"
            )
            || !matches!(e.status.as_str(), "ok" | "unreadable" | "skipped")
            || paths.contains_key(&e.path)
        {
            return Err("Invalid or duplicate manifest entry".into());
        }
        if e.status == "ok" && !matches!(e.kind.as_str(), "directory" | "file") {
            return Err("Invalid verified entry".into());
        }
        if e.kind == "file" {
            if e.size.is_some_and(|n| n > i64::MAX as u64)
                || e.status == "ok"
                    && (e.size.is_none() || !e.sha256.as_deref().is_some_and(digest_ok))
            {
                return Err("Invalid file digest or size".into());
            }
            if e.status != "ok" {
                e.sha256 = None
            }
        } else {
            e.size = None;
            e.sha256 = None
        }
        if e.status != "ok" || !portable_name(&e.path) || !keys.insert(key(&e.path)) {
            m.complete = false
        }
        paths.insert(e.path.clone(), e.kind.clone());
    }
    for name in paths.keys() {
        let components = name.split('/').collect::<Vec<_>>();
        for i in 1..components.len() {
            if paths.get(&components[..i].join("/")).map(String::as_str) != Some("directory") {
                return Err("Missing or non-directory parent".into());
            }
        }
    }
    for i in &mut m.issues {
        if i.path.chars().count() > 4096
            || i.path.starts_with(['/', '\\'])
            || i.path.as_bytes().get(1) == Some(&b':')
        {
            return Err("Unexpected absolute issue path".into());
        }
        i.path = tidy(&i.path);
        // Import issue text is not trusted report metadata. Reconstruct known messages.
        i.message = match i.code.as_str() {
            "depth-limit" => "Maximum directory depth reached",
            "entry-limit" => "Inventory entry limit reached",
            "unreadable" => "Entry unavailable or changed",
            "unsafe-path" => "Name cannot be represented safely",
            "nonportable-name" => "Name may not transfer to Windows-compatible filesystems",
            "portable-collision" => "Case/Unicode/Windows path collision",
            "link" => "Link or reparse point skipped",
            "special" => "Nonregular entry skipped",
            _ => {
                i.code = "manifest-issue".into();
                "Imported manifest marked an issue"
            }
        }
        .into();
    }
    if !m.issues.is_empty() {
        m.complete = false
    }
    m.entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(m)
}
pub fn load_manifest(path: &Path) -> Result<Manifest, String> {
    let (mut f, m) = fileguard::open_regular(path, MAX_JSON, false)?;
    let mut raw = Vec::with_capacity(m.len() as usize);
    (&mut f)
        .take(MAX_JSON + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "Unable to read manifest")?;
    if raw.len() as u64 > MAX_JSON || !fileguard::unchanged(path, &f, &m, raw.len() as u64) {
        return Err("Manifest too large or changed".into());
    }
    validate(serde_json::from_slice(&raw).map_err(|_| "Malformed or duplicate manifest fields")?)
}
pub fn compare(source: Manifest, dest: Manifest) -> Result<Report, String> {
    let source = validate(source)?;
    let dest = validate(dest)?;
    let left: BTreeMap<_, _> = source
        .entries
        .into_iter()
        .map(|e| (e.path.clone(), e))
        .collect();
    let right: BTreeMap<_, _> = dest
        .entries
        .into_iter()
        .map(|e| (e.path.clone(), e))
        .collect();
    let all = left.keys().chain(right.keys()).collect::<BTreeSet<_>>();
    let mut differences = vec![];
    let mut files = 0;
    let mut dirs = 0;
    let mut bytes = 0u128;
    for name in all {
        let a = left.get(name);
        let b = right.get(name);
        let kind = match (a, b) {
            (None, _) => {
                if source.complete {
                    "extra"
                } else {
                    "unknown-source"
                }
            }
            (_, None) => {
                if dest.complete {
                    "missing"
                } else {
                    "unknown-destination"
                }
            }
            (Some(a), Some(b)) if a.status != "ok" || b.status != "ok" => "unverified",
            (Some(a), Some(b)) if a.kind != b.kind => "type-mismatch",
            (Some(a), Some(_)) if a.kind == "directory" => {
                dirs += 1;
                continue;
            }
            (Some(a), Some(b)) if b.size < a.size => "truncated",
            (Some(a), Some(b)) if b.size > a.size => "size-mismatch",
            (Some(a), Some(b)) if a.sha256 != b.sha256 => "hash-mismatch",
            (Some(a), Some(_)) => {
                files += 1;
                bytes += a.size.unwrap_or(0) as u128;
                continue;
            }
        };
        differences.push(Difference {
            path: name.clone(),
            kind: kind.into(),
            source: a.cloned(),
            destination: b.cloned(),
        });
    }
    let complete = source.complete && dest.complete;
    let result = if complete && differences.is_empty() {
        "match"
    } else {
        "not-verified"
    };
    Ok(Report{schema:1,algorithm:"sha256".into(),source_created_utc:source.created_utc,destination_created_utc:dest.created_utc,complete,matched_files:files,matched_directories:dirs,verified_bytes:bytes,differences,source_issues:source.issues,destination_issues:dest.issues,result:result.into(),warning:"Hashes verify observed content, not manifest authenticity, filesystem metadata or future changes.".into()})
}
pub fn compare_folders(
    a: &Path,
    b: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(&str, usize, u64),
) -> Result<Report, String> {
    fileguard::ordinary_tree(a)?;
    fileguard::ordinary_tree(b)?;
    let x = fs::canonicalize(a).map_err(|_| "Source unavailable")?;
    let y = fs::canonicalize(b).map_err(|_| "Destination unavailable")?;
    let overlap = x.starts_with(&y)
        || y.starts_with(&x)
        || if cfg!(windows) {
            let xx = x.to_string_lossy().to_lowercase();
            let yy = y.to_string_lossy().to_lowercase();
            xx == yy || xx.starts_with(&(yy.clone() + "\\")) || yy.starts_with(&(xx + "\\"))
        } else {
            false
        };
    if overlap {
        return Err("Source and destination must be distinct, non-overlapping folders".into());
    }
    compare(
        inventory(a, cancel, |n, bytes| progress("Source", n, bytes))?,
        inventory(b, cancel, |n, bytes| progress("Destination", n, bytes))?,
    )
}
fn identity(path: &Path, file: &File) -> bool {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if fileguard::ordinary_tree(parent).is_err() {
            return false;
        }
    }
    let a = match fs::symlink_metadata(path) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let b = match file.metadata() {
        Ok(x) => x,
        Err(_) => return false,
    };
    if !a.is_file() || fileguard::linked(&a) || !b.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        return a.ino() != 0 && a.ino() == b.ino() && a.dev() == b.dev();
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(h: *mut std::ffi::c_void, i: *mut u32) -> i32;
        }
        fn info(f: &File) -> Option<(u32, u32, u32)> {
            let mut a = [0u32; 13];
            if unsafe { GetFileInformationByHandle(f.as_raw_handle(), a.as_mut_ptr()) } == 0
                || a[0] & 0x400 != 0
            {
                None
            } else {
                Some((a[7], a[11], a[12]))
            }
        }
        let current = match OpenOptions::new()
            .read(true)
            .custom_flags(0x00200000)
            .open(path)
        {
            Ok(f) => f,
            Err(_) => return false,
        };
        let x = info(file);
        return x.is_some_and(|id| id.1 != 0 || id.2 != 0) && x == info(&current);
    }
    #[allow(unreachable_code)]
    false
}
pub fn save<T: Serialize>(data: &T, path: &Path) -> Result<(), String> {
    let raw = serde_json::to_vec_pretty(data).map_err(|_| "Export encoding failed")?;
    if raw.len() as u64 > MAX_JSON {
        return Err("Export exceeds size limit".into());
    }
    if fileguard::remote(path) {
        return Err("Remote paths unsupported".into());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fileguard::ordinary_tree(parent)?
    }
    let mut opt = OpenOptions::new();
    opt.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.mode(0o600);
    }
    let mut f = opt
        .open(path)
        .map_err(|_| "Unable to create new output (existing paths refused)")?;
    if f.write_all(&raw).and_then(|_| f.flush()).is_err() {
        if identity(path, &f) {
            let _ = fs::remove_file(path);
        }
        return Err(
            "Export failed; uncertain file retained if cleanup could not be verified".into(),
        );
    }
    if !identity(path, &f) {
        return Err("Output identity changed or unavailable".into());
    }
    Ok(())
}
