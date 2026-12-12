#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use hbg::bridge::{HostBridge, LocalMockBridge, StdioHostBridge};
use hbg::bundle::{build_standalone_binary, try_load_embedded_module};
use hbg::check::check_module;
use hbg::eval::{
    eval_pure_expr, resume_checkpoint_with_bridge, run_module_with_config, EvalOutcome,
    RuntimeConfig, ValueKind,
};
use hbg::hash::hash_module;
use hbg::loader::load_module_from_file;
use hbg::parser::parse_expr_str;

#[derive(Parser, Debug)]
#[command(
    name = "hbg",
    version,
    about = "Habogay (hbg): Full programming language unifying Algebraic Effects, OCap, Static Taint Tracking, CA-IR, and Linux CLI/Backend runtime"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(ValueEnum, Clone, Debug)]
enum InitTemplate {
    Cli,
    Backend,
    Tui,
    Gui,
    Agent,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Statically verify types, effect rows, OCap scopes/attenuation, and taint integrity
    Check {
        /// Path to .hbg source file (resolves imports automatically)
        file: PathBuf,
    },
    /// Normalize to De Bruijn CA-IR and compute deterministic BLAKE3 content hashes
    Hash {
        /// Path to .hbg source file
        file: PathBuf,
    },
    /// Verify and execute a .hbg program (supports Linux CLI args after `--`)
    Run {
        /// Path to .hbg source file
        file: PathBuf,
        /// Path where durable checkpoint JSON is written upon suspension
        #[arg(long, default_value = "checkpoint.json")]
        checkpoint: PathBuf,
        /// Enable NDJSON stdio Host Effect Bridge (for BunJS / external MCP & LLM handlers)
        #[arg(long, default_value_t = false)]
        host_bridge: bool,
        /// Enable live OS networking (real HTTP via ureq) and real wall-clock timestamps
        #[arg(long, default_value_t = false)]
        live: bool,
        /// Force headless offscreen rendering for TUI and GPU GUI
        #[arg(long, default_value_t = false)]
        headless: bool,
        /// Suppress trailing JSON outcome summary (useful for clean Linux CLI stdout)
        #[arg(long, default_value_t = false)]
        quiet_outcome: bool,
        /// Arguments forwarded to the Habogay program via CliCap (pass after `--`)
        #[arg(last = true)]
        app_args: Vec<String>,
    },
    /// Start a verified Habogay HTTP backend server on Linux (live mode)
    Serve {
        /// Path to .hbg server module
        file: PathBuf,
        /// Override HttpServerCap :bind address (e.g., 127.0.0.1:8080)
        #[arg(long)]
        bind: Option<String>,
        /// Stop cleanly after handling N requests (useful for testing/batch jobs)
        #[arg(long)]
        max_requests: Option<usize>,
        /// Enable NDJSON stdio Host Effect Bridge
        #[arg(long, default_value_t = false)]
        host_bridge: bool,
    },
    /// Verify and compile a .hbg program (with all imports) into a standalone Linux ELF executable
    Build {
        /// Path to entry .hbg source file
        file: PathBuf,
        /// Output path for the standalone Linux executable
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Resume a suspended durable checkpoint with an approval payload
    Resume {
        /// Path to checkpoint.json
        checkpoint: PathBuf,
        /// Payload to inject into the suspended HumanApproval continuation
        #[arg(long)]
        input: String,
        /// Enable NDJSON stdio Host Effect Bridge (for BunJS / external MCP & LLM handlers)
        #[arg(long, default_value_t = false)]
        host_bridge: bool,
    },
    /// Launch an interactive Habogay expression REPL
    Repl,
    /// Scaffold a new Habogay project (cli, backend, tui, gui, or agent)
    Init {
        /// Target directory to initialize
        dir: PathBuf,
        /// Project template to generate
        #[arg(long, value_enum, default_value = "cli")]
        template: InitTemplate,
    },
}

fn outcome_to_json(outcome: &EvalOutcome) -> serde_json::Value {
    match outcome {
        EvalOutcome::Completed {
            program_hash,
            value,
            trace,
        } => serde_json::json!({
            "status": "completed",
            "program_hash": program_hash,
            "value": value,
            "trace": trace,
        }),
        EvalOutcome::Suspended {
            checkpoint_path,
            checkpoint,
        } => serde_json::json!({
            "status": "suspended",
            "program_hash": checkpoint.payload.program_hash,
            "checkpoint_hash": checkpoint.checkpoint_hash,
            "checkpoint_path": checkpoint_path,
            "suspended_effect": checkpoint.payload.suspended_effect,
            "trace": checkpoint.payload.trace,
        }),
    }
}

fn emit_json(val: &serde_json::Value, ndjson: bool) {
    if ndjson {
        let wrapped = serde_json::json!({
            "type": "result",
            "outcome": val,
        });
        println!("{}", serde_json::to_string(&wrapped).unwrap());
    } else {
        println!("{}", serde_json::to_string_pretty(val).unwrap());
    }
}

fn run_repl() -> ExitCode {
    println!("Habogay (hbg) v{} Interactive REPL", env!("CARGO_PKG_VERSION"));
    println!("Type any Habogay expression, e.g. (binop + 40 2) or (std json-obj \"ok\" true). Type :quit to exit.");
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else {
            break;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            print!("hbg> ");
            let _ = stdout.flush();
            continue;
        }
        if trimmed == ":quit" || trimmed == ":q" || trimmed == "exit" {
            break;
        }
        if trimmed == ":help" {
            println!("Commands: :help, :quit");
            println!("Examples:");
            println!("  (binop + 20 22)");
            println!("  (std str-upper \"habogay\")");
            println!("  (std json-obj \"lang\" \"habogay\" \"safe\" true)");
            println!("  (sanitize :policy \"alnum-ident\" \"task_01\")");
            print!("hbg> ");
            let _ = stdout.flush();
            continue;
        }
        match parse_expr_str(trimmed) {
            Ok(expr) => match eval_pure_expr(&expr) {
                Ok(val) => println!("=> {:?} @{:?}", val.kind, val.taint),
                Err(e) => eprintln!("Runtime error: {e}"),
            },
            Err(e) => eprintln!("Parse error: {e}"),
        }
        print!("hbg> ");
        let _ = stdout.flush();
    }
    ExitCode::SUCCESS
}

fn run_init(dir: &PathBuf, template: &InitTemplate) -> ExitCode {
    if let Err(e) = fs::create_dir_all(dir) {
        eprintln!("Failed to create '{}': {e}", dir.display());
        return ExitCode::FAILURE;
    }

    let (main_file, content) = match template {
        InitTemplate::Cli => (
            "main.hbg",
            r#"(module my_cli
  (fn main
    (params)
    (caps
      (cli (CliCap :allow-env ("USER") :allow-args true :allow-stdio true))
      (proc (ProcCap :bins ("uname"))))
    (eff Cli Proc)
    (ret Str@Trusted)
    (let ((raw_target (perform Cli cli-arg cli 0 "world"))
          (target (sanitize :policy "alnum-ident" raw_target))
          (raw_os (perform Proc proc-exec proc "uname" (list Str "-s")))
          (os_name (sanitize :policy "strict-text" (std str-trim raw_os)))
          (msg (binop concat (binop concat "Hello, " target) (binop concat " on " os_name))))
      (seq
        (perform Cli cli-print cli msg)
        msg))))
"#,
        ),
        InitTemplate::Backend => (
            "server.hbg",
            r#"(module my_backend
  (import "std/http.hbg")

  (fn handle_req
    (params (req HttpRequest@Untrusted))
    (caps
      (db (SqlCap :db "/tmp/my_backend.db" :tables ("notes") :mode "rw")))
    (eff Sql)
    (ret HttpResponse@Trusted)
    (let ((raw_path (get req path))
          (path (sanitize :policy "http-route" raw_path)))
      (if (binop == path "/health")
        (call http_ok (std json-obj "status" "ok" "engine" "habogay"))
        (let ((raw_rows (perform Sql sql-query db "SELECT id, body FROM notes ORDER BY id DESC" (list Str)))
              (safe_rows (sanitize :policy "safe-json" raw_rows)))
          (call http_ok safe_rows)))))

  (fn main
    (params)
    (caps
      (http (HttpServerCap :bind "127.0.0.1:8080" :routes ("/health" "/notes")))
      (db (SqlCap :db "/tmp/my_backend.db" :tables ("notes") :mode "rw")))
    (eff Http Sql)
    (ret Unit@Trusted)
    (seq
      (perform Sql sql-exec db "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)" (list Str))
      (perform Http http-serve http handle_req db))))
"#,
        ),
        InitTemplate::Tui => (
            "tui_app.hbg",
            r#"(module my_tui
  (import "std/tui.hbg")

  (fn main
    (params)
    (caps
      (tui (TuiCap :max-fps 60 :allow-input true :title "Habogay TUI")))
    (eff Tui)
    (ret Str@Trusted)
    (let ((w1 (call tui_gauge "CPU Load" 42 "42% nominal" "green"))
          (w2 (call tui_list "Services" "api-gateway,atlas-mcp,sqlite-wal" 0))
          (arr (std json-array-push (std json-array-push "[]" w1) w2))
          (scene (call tui_screen "Habogay System Monitor" 80 20 arr "q: quit")))
      (perform Tui tui-render tui scene))))
"#,
        ),
        InitTemplate::Gui => (
            "gui_app.hbg",
            r##"(module my_gpu_gui
  (import "std/gui.hbg")

  (fn render_ui
    (params (ev GuiEvent@Untrusted))
    (caps)
    (eff)
    (ret Str@Trusted)
    (let ((kind (sanitize :policy "alnum-ident" (get ev kind)))
          (p1 (call gui_panel "card" 40 40 560 320 "#1e293b" "#38bdf8" "HABOGAY GPU STUDIO"))
          (lbl (call gui_label "status" 64 110 (binop concat "EVENT: " kind) "#e2e8f0" 2))
          (bar (call gui_progress "load" 64 170 480 24 78 "#22c55e" "#334155"))
          (btn (call gui_button "btn_go" 64 230 220 48 "RUN WORKFLOW" "#2563eb" "#ffffff"))
          (nodes (std json-array-push
                   (std json-array-push
                     (std json-array-push
                       (std json-array-push "[]" p1) lbl) bar) btn)))
      (call gui_scene "#0f172a" nodes)))

  (fn main
    (params)
    (caps
      (gui (GuiCap :title "Habogay GPU App" :width 640 :height 400 :max-fps 144 :allow-input true)))
    (eff Gui)
    (ret Str@Trusted)
    (perform Gui gui-run gui render_ui)))
"##,
        ),
        InitTemplate::Agent => (
            "agent.hbg",
            r#"(module my_agent
  (fn main
    (params)
    (caps
      (net (NetCap :host "api.internal" :methods ("GET")))
      (llm (LlmCap :max-tokens 1024))
      (fs  (FsCap :dir "/tmp/hbg_agent" :mode "w")))
    (eff Net Infer Fs)
    (ret Str@Trusted)
    (let ((raw (perform Net net-get net "https://api.internal/feed"))
          (summary (perform Infer infer llm Str "Summarize safely:" raw))
          (clean (sanitize :policy "strict-text" summary)))
      (seq
        (perform Fs fs-write fs "/tmp/hbg_agent/summary.txt" clean)
        clean))))
"#,
        ),
    };

    let target = dir.join(main_file);
    if let Err(e) = fs::write(&target, content) {
        eprintln!("Failed to write '{}': {e}", target.display());
        return ExitCode::FAILURE;
    }

    println!("Initialized Habogay {:?} project at {}", template, target.display());
    println!("Next steps:");
    println!("  hbg check {}", target.display());
    match template {
        InitTemplate::Backend => {
            println!("  hbg serve {}", target.display());
            println!("  hbg build {} -o {}/server-bin", target.display(), dir.display());
        }
        _ => {
            println!("  hbg run --live {}", target.display());
            println!("  hbg build {} -o {}/app-bin", target.display(), dir.display());
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    // If this binary was built via `hbg build`, immediately verify BLAKE3 and execute the embedded module!
    match try_load_embedded_module() {
        Ok(Some(embedded_module)) => {
            let cli_args: Vec<String> = std::env::args().skip(1).collect();
            let config = RuntimeConfig {
                live: true,
                cli_args,
                http_bind_override: std::env::var("HBG_BIND").ok(),
                http_max_requests: std::env::var("HBG_HTTP_MAX_REQUESTS")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok()),
                quiet_cli: false,
                headless: std::env::var("HBG_HEADLESS").is_ok(),
                tui_keys: Vec::new(),
            };
            let mut bridge = LocalMockBridge;
            match run_module_with_config(&embedded_module, None, &mut bridge, config) {
                Ok(EvalOutcome::Completed { value, .. }) => {
                    if let ValueKind::Str(s) = &value.kind {
                        if !s.is_empty() && std::env::var("HBG_PRINT_RETURN").is_ok() {
                            println!("{s}");
                        }
                    }
                    return ExitCode::SUCCESS;
                }
                Ok(EvalOutcome::Suspended { checkpoint, .. }) => {
                    eprintln!(
                        "Suspended on {} ({}): {}",
                        checkpoint.payload.suspended_effect.effect,
                        checkpoint.payload.suspended_effect.op,
                        checkpoint.payload.suspended_effect.prompt
                    );
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("Fatal executable integrity error: {e}");
            return ExitCode::from(3);
        }
    }

    let cli = Cli::parse();

    match cli.command {
        Commands::Check { file } => {
            let module = match load_module_from_file(&file) {
                Ok(m) => m,
                Err(e) => {
                    let err_json = serde_json::json!({
                        "ok": false,
                        "diagnostics": [{
                            "code": e.code,
                            "function": "<module>",
                            "message": e.message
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
            let module = match load_module_from_file(&file) {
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
        Commands::Run {
            file,
            checkpoint,
            host_bridge,
            live,
            headless,
            quiet_outcome,
            app_args,
        } => {
            let module = match load_module_from_file(&file) {
                Ok(m) => m,
                Err(e) => {
                    let out = serde_json::json!({
                        "status": "error",
                        "code": e.code,
                        "message": e.message,
                    });
                    emit_json(&out, host_bridge);
                    return ExitCode::FAILURE;
                }
            };
            let mut local = LocalMockBridge;
            let mut stdio = StdioHostBridge::new();
            let bridge: &mut dyn HostBridge = if host_bridge { &mut stdio } else { &mut local };
            let config = RuntimeConfig {
                live,
                cli_args: app_args,
                http_bind_override: None,
                http_max_requests: None,
                quiet_cli: false,
                headless,
                tui_keys: Vec::new(),
            };

            match run_module_with_config(&module, Some(&checkpoint), bridge, config) {
                Ok(outcome) => {
                    if !quiet_outcome {
                        let out = outcome_to_json(&outcome);
                        emit_json(&out, host_bridge);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    let out = serde_json::json!({
                        "status": "error",
                        "code": e.code,
                        "message": e.message,
                    });
                    emit_json(&out, host_bridge);
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Serve {
            file,
            bind,
            max_requests,
            host_bridge,
        } => {
            let module = match load_module_from_file(&file) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut local = LocalMockBridge;
            let mut stdio = StdioHostBridge::new();
            let bridge: &mut dyn HostBridge = if host_bridge { &mut stdio } else { &mut local };
            let config = RuntimeConfig {
                live: true,
                cli_args: Vec::new(),
                http_bind_override: bind,
                http_max_requests: max_requests,
                quiet_cli: false,
                headless: true,
                tui_keys: Vec::new(),
            };
            match run_module_with_config(&module, None, bridge, config) {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Server error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Build { file, output } => {
            let module = match load_module_from_file(&file) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            match build_standalone_binary(&module, &output) {
                Ok(report) => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Resume {
            checkpoint,
            input,
            host_bridge,
        } => {
            let mut local = LocalMockBridge;
            let mut stdio = StdioHostBridge::new();
            let bridge: &mut dyn HostBridge = if host_bridge { &mut stdio } else { &mut local };

            match resume_checkpoint_with_bridge(&checkpoint, &input, bridge) {
                Ok(outcome) => {
                    let out = outcome_to_json(&outcome);
                    emit_json(&out, host_bridge);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    let out = serde_json::json!({
                        "status": "error",
                        "code": e.code,
                        "message": e.message,
                    });
                    emit_json(&out, host_bridge);
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Repl => run_repl(),
        Commands::Init { dir, template } => run_init(&dir, &template),
    }
}
