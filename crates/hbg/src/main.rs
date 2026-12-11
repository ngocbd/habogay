#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hbg::check::check_module;
use hbg::eval::{resume_checkpoint, run_module, EvalOutcome};
use hbg::hash::hash_module;
use hbg::parser::parse_module;

#[derive(Parser, Debug)]
#[command(
    name = "hbg",
    version,
    about = "Habogay (hbg): Content-addressed, OCap + Taint + Durable Algebraic Effects toolchain"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Statically verify types, effect rows, OCap scopes/attenuation, and taint integrity
    Check {
        /// Path to .hbg source file
        file: PathBuf,
    },
    /// Normalize to De Bruijn CA-IR and compute deterministic BLAKE3 content hashes
    Hash {
        /// Path to .hbg source file
        file: PathBuf,
    },
    /// Verify and execute a .hbg program (suspends to checkpoint on HumanApproval)
    Run {
        /// Path to .hbg source file
        file: PathBuf,
        /// Path where durable checkpoint JSON is written upon suspension
        #[arg(long, default_value = "checkpoint.json")]
        checkpoint: PathBuf,
    },
    /// Resume a suspended durable checkpoint with an approval payload
    Resume {
        /// Path to checkpoint.json
        checkpoint: PathBuf,
        /// Payload to inject into the suspended HumanApproval continuation
        #[arg(long)]
        input: String,
    },
}

fn load_source(path: &PathBuf) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Check { file } => {
            let src = match load_source(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let module = match parse_module(&src) {
                Ok(m) => m,
                Err(e) => {
                    let err_json = serde_json::json!({
                        "ok": false,
                        "diagnostics": [{
                            "code": "E_PARSE_ERROR",
                            "function": "<module>",
                            "message": e.to_string()
                        }]
                    });
                    println!("{}", serde_json::to_string_pretty(&err_json).unwrap());
                    return ExitCode::FAILURE;
                }
            };
            let report = check_module(&module);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Commands::Hash { file } => {
            let src = match load_source(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let module = match parse_module(&src) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let report = hash_module(&module);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            ExitCode::SUCCESS
        }
        Commands::Run { file, checkpoint } => {
            let src = match load_source(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let module = match parse_module(&src) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            match run_module(&module, Some(&checkpoint)) {
                Ok(outcome) => {
                    match &outcome {
                        EvalOutcome::Completed {
                            program_hash,
                            value,
                            trace,
                        } => {
                            let out = serde_json::json!({
                                "status": "completed",
                                "program_hash": program_hash,
                                "value": value,
                                "trace": trace,
                            });
                            println!("{}", serde_json::to_string_pretty(&out).unwrap());
                        }
                        EvalOutcome::Suspended {
                            checkpoint_path,
                            checkpoint,
                        } => {
                            let out = serde_json::json!({
                                "status": "suspended",
                                "program_hash": checkpoint.payload.program_hash,
                                "checkpoint_hash": checkpoint.checkpoint_hash,
                                "checkpoint_path": checkpoint_path,
                                "suspended_effect": checkpoint.payload.suspended_effect,
                                "trace": checkpoint.payload.trace,
                            });
                            println!("{}", serde_json::to_string_pretty(&out).unwrap());
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    let out = serde_json::json!({
                        "status": "error",
                        "code": e.code,
                        "message": e.message,
                    });
                    println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Resume { checkpoint, input } => match resume_checkpoint(&checkpoint, &input) {
            Ok(outcome) => {
                match outcome {
                    EvalOutcome::Completed {
                        program_hash,
                        value,
                        trace,
                    } => {
                        let out = serde_json::json!({
                            "status": "completed",
                            "program_hash": program_hash,
                            "value": value,
                            "trace": trace,
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    }
                    EvalOutcome::Suspended {
                        checkpoint_path,
                        checkpoint,
                    } => {
                        let out = serde_json::json!({
                            "status": "suspended",
                            "program_hash": checkpoint.payload.program_hash,
                            "checkpoint_hash": checkpoint.checkpoint_hash,
                            "checkpoint_path": checkpoint_path,
                            "suspended_effect": checkpoint.payload.suspended_effect,
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                let out = serde_json::json!({
                    "status": "error",
                    "code": e.code,
                    "message": e.message,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
                ExitCode::FAILURE
            }
        },
    }
}
