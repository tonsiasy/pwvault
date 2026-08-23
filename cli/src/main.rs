mod client;
mod input;
mod output;

use pwvault_backup as backup;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "pw", about = "pwvault — headless financial password manager")]
struct Cli {
    /// Read the master password from stdin instead of prompting.
    #[arg(long, global = true)]
    password_stdin: bool,

    /// User (vault) to operate on.
    #[arg(long, global = true)]
    user: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum CategoryArg {
    Bank,
    CreditCard,
    Brokerage,
    Login,
    Crypto,
    Other,
}

impl From<CategoryArg> for pwvault_core::model::Category {
    fn from(c: CategoryArg) -> Self {
        use pwvault_core::model::Category as K;
        match c {
            CategoryArg::Bank => K::Bank,
            CategoryArg::CreditCard => K::CreditCard,
            CategoryArg::Brokerage => K::Brokerage,
            CategoryArg::Login => K::Login,
            CategoryArg::Crypto => K::Crypto,
            CategoryArg::Other => K::Other,
        }
    }
}

impl CategoryArg {
    fn wire(self) -> String {
        match self {
            CategoryArg::Bank => "bank",
            CategoryArg::CreditCard => "credit_card",
            CategoryArg::Brokerage => "brokerage",
            CategoryArg::Login => "login",
            CategoryArg::Crypto => "crypto",
            CategoryArg::Other => "other",
        }
        .to_string()
    }
}

#[derive(Subcommand)]
enum Command {
    /// List local users.
    Users,
    /// Generate a password.
    Gen(GenArgs),
    /// Create a new vault for a user.
    Init {
        #[arg(long)]
        recovery: bool,
    },
    /// Migrate an old .pwdb file into a new vault.
    Migrate {
        #[arg(long)]
        from: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        recovery: bool,
    },
    /// Unlock a vault in the daemon (persists until idle-timeout or `lock`).
    Unlock,
    /// Lock one vault (or all).
    Lock {
        #[arg(long)]
        all: bool,
    },
    /// Show unlocked vaults held by the daemon.
    Status,
    /// List entry names in a vault.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add an entry.
    Add {
        name: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        totp_secret: Option<String>,
        #[arg(long, value_enum)]
        category: Option<CategoryArg>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
    },
    /// Show an entry (or one field / its TOTP code).
    Get {
        name: String,
        #[arg(long)]
        field: Option<String>,
        #[arg(long)]
        totp: bool,
        #[arg(long)]
        show: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove an entry.
    Rm { name: String },
    /// Back up a user's vault to Cloudflare R2 (keeps the newest --keep backups).
    Backup {
        #[arg(long, default_value_t = 30)]
        keep: usize,
    },
    /// Restore a user's vault from Cloudflare R2.
    Restore {
        #[arg(long)]
        list: bool,
        #[arg(long)]
        timestamp: Option<String>,
        #[arg(long)]
        force: bool,
    },
}

#[derive(clap::Args)]
struct GenArgs {
    #[arg(long, default_value_t = 20)]
    length: usize,
    #[arg(long)]
    no_upper: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    symbols: bool,
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn store() -> anyhow::Result<pwvault_core::vault::VaultStore> {
    Ok(pwvault_core::vault::VaultStore::open_default()?)
}

fn require_user(user: &Option<String>) -> anyhow::Result<String> {
    let u = user
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--user is required for this command"))?;
    // Guard against path traversal: the name becomes a directory + object-key segment.
    let valid = !u.is_empty()
        && u != "."
        && u != ".."
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        anyhow::bail!("invalid --user '{u}' (use letters, digits, '.', '_', '-')");
    }
    Ok(u)
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Gen(args) => {
            let opts = pwvault_core::password::GenOptions {
                length: args.length,
                upper: !args.no_upper,
                digits: !args.no_digits,
                symbols: args.symbols,
            };
            println!("{}", pwvault_core::password::generate(&opts));
            Ok(())
        }
        Command::Users => {
            for u in store()?.list_users()? {
                println!("{u}");
            }
            Ok(())
        }
        Command::Init { recovery } => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "New master password: ")?;
            let recovery_secret = store()?.init(&user, &pass, recovery)?;
            println!("created vault for '{user}'");
            if let Some(secret) = recovery_secret {
                use age::secrecy::ExposeSecret;
                println!("\nRECOVERY KEY (store this offline — shown once):");
                println!("{}", secret.expose_secret());
            }
            Ok(())
        }
        Command::Migrate {
            from,
            force,
            recovery,
        } => {
            let user = require_user(&cli.user)?;
            let store = store()?;
            if store.exists(&user) {
                if !force {
                    anyhow::bail!("vault already exists for '{user}' (use --force)");
                }
                // --force: replace the existing vault with a fresh migration.
                store.remove_user(&user)?;
                // Best-effort: drop any live daemon session for this user so a stale
                // in-memory vault can't later overwrite the freshly migrated file.
                // Only talks to an already-running daemon (never spawns one).
                let _ = client::try_call_daemon(&pwvault_protocol::Request::Lock {
                    user: Some(user.clone()),
                });
            }
            let old_pass = input::master_password(cli.password_stdin, "OLD master password: ")?;
            let bytes = std::fs::read(&from)?;
            use age::secrecy::ExposeSecret;
            let migrated =
                pwvault_core::migrate::migrate_legacy(&bytes, &user, old_pass.expose_secret())?;

            // Prompt for the NEW master password and create the vault, then load the migrated entries.
            let new_pass = if cli.password_stdin {
                old_pass // in scripted mode, reuse the same stdin value
            } else {
                input::master_password(false, "NEW master password: ")?
            };
            let recovery_secret = store.init(&user, &new_pass, recovery)?;
            let mut unlocked = store.unlock(&user, &new_pass)?;
            for entry in migrated.entries {
                unlocked.vault.add(entry)?;
            }
            store.save(&user, &unlocked)?;

            println!(
                "migrated {} entries into vault '{user}'",
                unlocked.vault.entries.len()
            );
            if let Some(secret) = recovery_secret {
                println!("\nRECOVERY KEY (store this offline — shown once):");
                println!("{}", secret.expose_secret());
            }
            Ok(())
        }
        Command::Unlock => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "Master password: ")?;
            use age::secrecy::ExposeSecret;
            let resp = client::call_daemon(&pwvault_protocol::Request::Unlock {
                user: user.clone(),
                password: pass.expose_secret().to_string(),
            })?;
            report(resp, || println!("unlocked '{user}'"))
        }
        Command::Lock { all } => {
            let user = if all {
                None
            } else {
                Some(require_user(&cli.user)?)
            };
            let resp = client::call_daemon(&pwvault_protocol::Request::Lock { user })?;
            report(resp, || println!("locked"))
        }
        Command::Status => {
            let resp = client::call_daemon(&pwvault_protocol::Request::Status)?;
            if let Some(pwvault_protocol::ResponseData::Status { sessions }) = &resp.data {
                if sessions.is_empty() {
                    println!("(no unlocked vaults)");
                }
                for s in sessions {
                    println!("{}  idle {}s  age {}s", s.user, s.idle_secs, s.age_secs);
                }
                Ok(())
            } else {
                report(resp, || {})
            }
        }
        Command::List { json } => {
            let user = require_user(&cli.user)?;
            let resp = client::call_daemon(&pwvault_protocol::Request::List { user })?;
            match resp.data {
                Some(pwvault_protocol::ResponseData::Names { names }) => {
                    if json {
                        println!("{}", serde_json::to_string(&names)?);
                    } else {
                        for n in names {
                            println!("{n}");
                        }
                    }
                    Ok(())
                }
                _ => report(resp, || {}),
            }
        }
        Command::Add {
            name,
            username,
            password,
            totp_secret,
            category,
            url,
            notes,
        } => {
            let user = require_user(&cli.user)?;
            let entry = pwvault_protocol::NewEntry {
                name: name.clone(),
                category: category
                    .map(|c| c.wire())
                    .unwrap_or_else(|| "login".to_string()),
                username,
                password,
                totp_secret,
                url,
                notes,
            };
            let resp = client::call_daemon(&pwvault_protocol::Request::Add { user, entry })?;
            report(resp, || println!("added '{name}'"))
        }
        Command::Get {
            name,
            field,
            totp,
            show,
            json,
        } => {
            let user = require_user(&cli.user)?;
            let resp = client::call_daemon(&pwvault_protocol::Request::Get {
                user,
                name: name.clone(),
                field: field.clone(),
                totp,
            })?;
            match resp.data {
                Some(pwvault_protocol::ResponseData::Value { value }) => {
                    // A single field or the TOTP code. Mask only the password field unless --show.
                    if field.as_deref() == Some("password") {
                        println!("{}", output::mask(&value, show));
                    } else {
                        println!("{value}");
                    }
                    Ok(())
                }
                Some(pwvault_protocol::ResponseData::Entry { entry }) => {
                    if json {
                        println!("{}", serde_json::to_string(&entry)?);
                    } else {
                        println!(
                            "name:     {}",
                            entry.get("name").and_then(|v| v.as_str()).unwrap_or("")
                        );
                        if let Some(u) = entry.get("username").and_then(|v| v.as_str()) {
                            println!("username: {u}");
                        }
                        if let Some(p) = entry.get("password").and_then(|v| v.as_str()) {
                            println!("password: {}", output::mask(p, show));
                        }
                    }
                    Ok(())
                }
                _ => report(resp, || {}),
            }
        }
        Command::Rm { name } => {
            let user = require_user(&cli.user)?;
            let resp = client::call_daemon(&pwvault_protocol::Request::Remove {
                user,
                name: name.clone(),
            })?;
            report(resp, || println!("removed '{name}'"))
        }
        Command::Backup { keep } => {
            let user = require_user(&cli.user)?;
            let store = store()?;
            let backend = backup::R2Backend::from_config()?;
            let ts = chrono::Utc::now().format("%Y-%m-%dT%H-%M-%SZ").to_string();
            let summary = pwvault_core::backup::backup_user(&store, &user, &backend, &ts, keep)?;
            println!("backed up '{user}' at {}", summary.timestamp);
            if summary.pruned > 0 {
                println!("pruned {} old backup(s), keeping {keep}", summary.pruned);
            }
            Ok(())
        }
        Command::Restore {
            list,
            timestamp,
            force,
        } => {
            let user = require_user(&cli.user)?;
            let store = store()?;
            let backend = backup::R2Backend::from_config()?;
            if list {
                let timestamps = pwvault_core::backup::list_backups(&backend, &user)?;
                if timestamps.is_empty() {
                    println!("(no backups for '{user}')");
                }
                for t in timestamps {
                    println!("{t}");
                }
                return Ok(());
            }
            let ts = pwvault_core::backup::restore_user(
                &store,
                &user,
                &backend,
                timestamp.as_deref(),
                force,
            )?;
            println!("restored '{user}' from {ts}");
            println!("unlock it with `pw --user {user} unlock` (or via the web UI) to verify");
            Ok(())
        }
    }
}

fn report(resp: pwvault_protocol::Response, on_ok: impl FnOnce()) -> anyhow::Result<()> {
    if resp.ok {
        on_ok();
        Ok(())
    } else {
        let e = resp
            .error
            .unwrap_or_else(|| pwvault_protocol::ProtoError::new("unknown", "unknown error"));
        if e.key == "locked" {
            anyhow::bail!("vault locked; run `pw unlock --user <name>`");
        }
        anyhow::bail!("{}", e.message)
    }
}
