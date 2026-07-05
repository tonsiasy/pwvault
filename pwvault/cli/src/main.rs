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
        // Remaining arms are implemented in later tasks.
        _ => anyhow::bail!("not implemented yet"),
    }
}
