//! ag-license: vendor tool to make the signing key, issue customer licences and sign release binaries.
//! Keep the vendor .key file offline. Never ship this tool or the key to customers.
use attackguard_pro::license::{self, Payload, ALL_PRO};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ag-license", about = "AttackGuard Pro licence and release signing (vendor only)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vendor key pair: <out>.key (secret) and <out>.pub
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Issue a licence file for a customer
    Issue {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        customer: String,
        #[arg(long, default_value = "pro")]
        tier: String,
        #[arg(long, default_value_t = 10)]
        machines: u32,
        /// YYYY-MM-DD
        #[arg(long)]
        expires: String,
        /// Features (default: all Pro features)
        #[arg(long = "feature")]
        features: Vec<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write attackguard-pro.manifest.json next to a release binary
    SignRelease {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        binary: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    let read_key = |p: &PathBuf| {
        license::signing_key_from_hex(&std::fs::read_to_string(p).unwrap_or_else(|e| die(format!("{}: {e}", p.display()))))
            .unwrap_or_else(|e| die(e))
    };
    match cli.cmd {
        Cmd::Keygen { out } => {
            let (sk, pk) = license::keygen();
            let k = out.with_extension("key");
            if k.exists() {
                die(format!("{} exists; not overwriting a signing key", k.display()));
            }
            attackguard_pro::crypto::write_private(&k, sk.as_bytes()).unwrap_or_else(|e| die(e));
            std::fs::write(out.with_extension("pub"), &pk).unwrap();
            println!("Secret key: {} (keep offline)\nPublic key: {pk}\nSet AG_LICENSE_PUBKEY={pk} for release builds.", k.display());
        }
        Cmd::Issue { key, customer, tier, machines, expires, features, id, out } => {
            chrono::NaiveDate::parse_from_str(&expires, "%Y-%m-%d").unwrap_or_else(|_| die("--expires must be YYYY-MM-DD"));
            let features = if features.is_empty() { ALL_PRO.iter().map(|s| s.to_string()).collect() } else { features };
            for f in &features {
                if !ALL_PRO.contains(&f.as_str()) {
                    die(format!("unknown feature {f}; known: {}", ALL_PRO.join(", ")));
                }
            }
            let p = Payload {
                licence_id: id.unwrap_or_else(|| format!("AGP-{}", &hex::encode(rand::random::<[u8; 6]>()).to_uppercase())),
                customer, tier, features, max_machines: machines,
                issued: chrono::Utc::now().format("%Y-%m-%d").to_string(), expires,
            };
            std::fs::write(&out, license::issue(&read_key(&key), &p)).unwrap_or_else(|e| die(e));
            println!("Wrote {} for {} ({}, {} machines, expires {})", out.display(), p.customer, p.licence_id, p.max_machines, p.expires);
        }
        Cmd::SignRelease { key, binary } => {
            let m = attackguard_pro::tamper::sign_release(&read_key(&key), &binary).unwrap_or_else(|e| die(e));
            let out = attackguard_pro::tamper::manifest_path(&binary);
            std::fs::write(&out, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
            println!("Wrote {} (sha256 {})", out.display(), m.sha256);
        }
    }
}

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("error: {m}");
    std::process::exit(1)
}
