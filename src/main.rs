use clap::Parser;
use vanity_ssh_rs::cli::Args;

fn main() {
    let args = Args::parse();
    if let Err(err) = vanity_ssh_rs::run(args) {
        eprintln!("{err}");
        std::process::exit(err.exit_code());
    }
}
