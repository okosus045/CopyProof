use clap::{Parser, Subcommand};
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[derive(Parser)]
#[command(
    version,
    about = "Local folder verification and portable SHA-256 manifests"
)]
struct Args {
    #[command(subcommand)]
    cmd: Command,
}
#[derive(Subcommand)]
enum Command {
    Manifest {
        source: PathBuf,
        output: PathBuf,
    },
    Verify {
        manifest: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Compare {
        source: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Gui,
}
fn render(r: &copyproof::Report) {
    println!("CopyProof | {}\nMatched files: {} | Matched dirs: {} | Verified bytes: {}\nFindings: {} | Inventory {}",r.result.to_uppercase(),r.matched_files,r.matched_directories,r.verified_bytes,r.differences.len(),if r.complete{"complete"}else{"PARTIAL"});
    for d in &r.differences {
        println!("{} | {}", d.kind.to_uppercase(), d.path)
    }
    for i in &r.source_issues {
        println!("SOURCE {}: {} | {}", i.code, i.path, i.message)
    }
    for i in &r.destination_issues {
        println!("DESTINATION {}: {} | {}", i.code, i.path, i.message)
    }
    println!("{}", r.warning);
}
fn main() -> std::process::ExitCode {
    let cancel = AtomicBool::new(false);
    let result = (|| -> Result<u8, String> {
        let (r, json, out) = match Args::parse().cmd {
            Command::Manifest { source, output } => {
                let m = copyproof::inventory(&source, &cancel, |_, _| {})?;
                copyproof::save(&m, &output)?;
                println!(
                    "Manifest saved: {} entries; {}",
                    m.entries.len(),
                    if m.complete { "complete" } else { "partial" }
                );
                return Ok(if m.complete { 0 } else { 2 });
            }
            Command::Verify {
                manifest,
                destination,
                json,
                output,
            } => (
                copyproof::compare(
                    copyproof::load_manifest(&manifest)?,
                    copyproof::inventory(&destination, &cancel, |_, _| {})?,
                )?,
                json,
                output,
            ),
            Command::Compare {
                source,
                destination,
                json,
                output,
            } => (
                copyproof::compare_folders(&source, &destination, &cancel, |_, _, _| {})?,
                json,
                output,
            ),
            Command::Gui => {
                #[cfg(feature = "gui")]
                {
                    return gui::run().map(|_| 0).map_err(|e| e.to_string());
                }
                #[cfg(not(feature = "gui"))]
                {
                    return Err("Rebuild with --features gui".into());
                }
            }
        };
        if let Some(p) = out {
            copyproof::save(&r, &p)?
        }
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&r).map_err(|_| "Report encoding failed")?
            )
        } else {
            render(&r)
        }
        Ok(if r.result == "match" { 0 } else { 2 })
    })();
    match result {
        Ok(n) => n.into(),
        Err(e) => {
            eprintln!("CopyProof: {e}");
            1.into()
        }
    }
}
#[cfg(feature = "gui")]
mod gui;
