# CopyProof 0.2.0
Native Rust migration: read-only local folder comparison and portable SHA-256 manifests. No Python runtime. Native egui window optional.

[Русский README](README.ru.md)

    cargo build --release --features gui
    cargo run --features gui -- gui
    cargo run -- compare ./original ./copied --output results.report.json
    cargo run -- manifest ./original ./original.manifest.json
    cargo run -- verify ./original.manifest.json ./copied --json
    cargo test --all-features --locked

Run copyproof.exe gui after a Windows release build. In the GUI choose compare, create manifest, or verify manifest, enter explicit local paths, start worker scan, cancel if necessary, review differences and save a new JSON path. Keep outputs outside scanned folders. Reports/manifests never overwrite existing files.

Direct comparison requires distinct non-overlapping real folders. Manifest mode records relative path, type, status, size and SHA-256; verify compares it against a fresh destination inventory. Missing, extra, shorter/longer, same-size hash mismatch, file/directory mismatch, links, unreadable/changed files and path collisions produce findings. Incomplete inventories cannot prove absence or full matching. Empty folders count. Manifest schema 1 remains compatible with original Python-generated manifests; malformed or duplicate entries, unsafe paths and missing parents are rejected. Untrusted issue messages are replaced with fixed descriptions.

Limits: 100,000 entries, depth 64, manifest/report JSON 128 MiB. Streaming 1 MiB hashes, no arbitrary manifest path opened. Links/reparse points and Windows UNC paths refused; ordinary ancestors checked, identity and metadata compared before/after. This is not a hardened concurrent filesystem sandbox; keep folders stable. Relative names can be sensitive; report excludes absolute root and file contents. No network, execution, copying, repair, deletion or input mutation. Hash comparison does not authenticate manifests, prove device health, or verify ACLs, timestamps, ADS, sparse allocation, extended attributes or future changes. New export failures use best-effort cleanup only for verified owned file identity; uncertain files remain.

CLI: 0 complete/match, 2 differences/incomplete, 1 input/error. No performance or Windows GUI execution claim without measurement.

MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](CopyProof-0.2.0-native-source.zip)
