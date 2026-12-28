use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod cli;
mod config;
mod jobs;
mod telemetry;
mod wiring;

// `crypto` and `pgcore` are `fips-strict` together, or neither is.
const _: () = assert!(
    crypto::adapters::FIPS_STRICT == pgcore::connect::FIPS_STRICT,
    "fips-strict is set in crypto or in pgcore alone: set it in saffui, which sets both"
);

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the data plane and the operations plane until a signal asks to stop.
    Serve(cli::serve::ServeOptions),
    /// Apply the pending migrations.
    Migrate(cli::migrate::MigrateOptions),
    /// Create a tenant and its first realm.
    Bootstrap(cli::bootstrap::BootstrapOptions),
    /// Read a realm through the administration API of a running node.
    Realm(cli::realm::RealmCommand),
    /// Change a realm through the database, as its operator: give a client
    /// capabilities, or the realm a key.
    Operator(cli::operator::OperatorCommand),
    /// Copy the audit chain of a realm to a file, or verify such a copy.
    Chronicle(cli::chronicle::ChronicleCommand),
}

/// Parses the command line and returns the exit code of the process.
pub fn run_command_line(arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    match Cli::try_parse_from(arguments) {
        Ok(parsed) => {
            // Before any setting is read, and so before the library starts.
            if let Err(refusal) =
                config::files::check_library_variables(|name| std::env::var_os(name))
            {
                let _ = writeln!(io::stderr(), "error: {refusal}");
                return ExitCode::from(2);
            }
            // Before any other use of the library, whatever the command.
            if let Err(refusal) = crypto::adapters::open_library() {
                let _ = writeln!(io::stderr(), "error: {refusal}");
                return ExitCode::FAILURE;
            }
            run_parsed_command(parsed.command)
        }
        Err(error) => {
            // Help and version arrive as errors: clap prints on stdout with code 0.
            let _ = error.print();
            u8::try_from(error.exit_code()).map_or(ExitCode::FAILURE, ExitCode::from)
        }
    }
}

fn run_parsed_command(command: Command) -> ExitCode {
    match command {
        Command::Serve(options) => cli::serve::run_command(&options),
        Command::Migrate(options) => cli::migrate::run_command(&options),
        Command::Bootstrap(options) => cli::bootstrap::run_command(&options),
        Command::Realm(command) => cli::realm::run_command(&command),
        Command::Operator(command) => cli::operator::run_command(&command),
        Command::Chronicle(command) => cli::chronicle::run_command(&command),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::process::ExitCode;

    use super::run_command_line;

    #[test]
    fn usage_error_returns_code_2_without_ending_the_process() {
        let arguments = ["saffui", "--nope"].map(OsString::from);
        assert_eq!(run_command_line(arguments), ExitCode::from(2));
    }
}
