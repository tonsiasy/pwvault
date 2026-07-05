mod input;
mod output;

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
    /// List entry names in a vault.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add an entry.
    Add { name: String },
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
    user.clone()
        .ok_or_else(|| anyhow::anyhow!("--user is required for this command"))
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
        // Remaining arms are implemented in later tasks.
        _ => anyhow::bail!("not implemented yet"),
    }
}
