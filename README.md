# CopyProof

**Preview 0.1.0** — [Download the complete source tree (ZIP)](CopyProof-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


**Did every file arrive intact?** A free, local verification tool for important folder transfers, USB copies, external disks and backups. Compare two folders directly or create a portable SHA-256 manifest on the original machine and verify a later copy elsewhere.

[Русский README](README.ru.md)

## Start

Python 3.10+ and its standard library; optional Tk for the native desktop interface.

```bash
python -m copyproof.gui
```

On Windows use `py -m copyproof.gui` or double-click `CopyProof.pyw` if Python owns the .pyw association. The native window has three modes, folder/manifest pickers, progress and cancellation, differences table and local JSON export. No standalone EXE is included.

### Direct comparison

```bash
python -m copyproof compare ./original ./copied
python -m copyproof compare ./original ./copied --output results.report.json
```

### Portable verification (separate machines)

Before transfer:

```bash
python -m copyproof manifest ./original ./original.manifest.json
```

Keep the manifest outside the scanned folders and copy it separately. On the destination computer:

```bash
python -m copyproof verify ./original.manifest.json ./copied
```

Only relative paths, types, sizes, hashes, timestamps and inventory statuses are stored. No absolute root path or file contents are exported. Review relative filenames before sharing a manifest. A manifest is a trusted-input record, not a cryptographic signature: keep it in a trusted location or verify its authenticity separately.

Exit codes: 0 = full match / complete manifest; 2 = differences or incomplete verification; 1 = invalid input or failure. Reports and manifests create new files only; existing files are never overwritten.

## Findings

- Missing or extra files and directories (including empty folders).
- Truncated/shorter destination files, longer files, same-size SHA-256 mismatches.
- File/directory type mismatch, unreadable/changed-during-scan files.
- Skipped symbolic links, Windows reparse points, special files, and case/Unicode/Windows portable-name conflicts.
- Unknown state when an inventory is incomplete instead of claiming files definitively missing.

Verification reads in 1 MiB chunks. It does not copy, repair, delete, rename, extract or open files in applications; there is no network, telemetry or background service. Source and destination folders must be separate, non-overlapping real paths. No symlink/reparse traversal is intended. Choose a stable, trusted folder; this tool is read-only, not an adversarial filesystem sandbox and cannot prevent all concurrent modifications. A completed matching report describes observed file bytes and directory structure, not ACLs, timestamps, alternate data streams, sparse allocation, extended attributes, device health or future changes. Keep the source unchanged until verification is complete. A shorter file is a size observation, not proof of how truncation occurred.

Inventory limits: 100,000 entries, maximum depth 64, safe relative names and exported JSON up to 128 MiB. Long/unsupported names and unavailable data are reported; skipped data cannot produce a full match. Full hashing can take a while for large copies.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests use synthetic directories and verify the actual CLI and manifest import/export. Current initial version was tested in Linux; visual GUI/Windows filesystem tests require separate verification.

MIT license.

Use a trusted, stable destination directory. Failed exports attempt cleanup only when the newly created file identity still matches; uncertain files may remain and are not removed. Cleanup is not atomic against concurrent filesystem mutations.
