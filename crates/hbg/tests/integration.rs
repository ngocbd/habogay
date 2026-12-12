use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use hbg::check::check_module;
use hbg::eval::{run_module, EvalOutcome, ValueKind};
use hbg::hash::{hash_and_encode_module, hash_module, HBGB_MAGIC};
use hbg::parser::parse_module;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn example_path(name: &str) -> PathBuf {
    repo_root().join("examples").join(name)
}

fn hbg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hbg"))
}

#[test]
fn test_alpha_equivalence_blake3_hashing() {
    let prog_a = r#"
(module alpha_test
  (fn main
    (params (user-name Str@Trusted))
    (caps
      (net (NetCap :host "mail.example.com" :methods ("GET")))
      (fs  (FsCap  :dir "/tmp/out" :mode "rw")))
    (eff Net Fs)
    (ret Unit@Trusted)
    (let ((raw-data   (perform Net net-get net "https://mail.example.com/msg"))
          (clean-data (sanitize :policy "strict-text" raw-data))
          (combined   (binop concat user-name clean-data))
          (sub-fs     (attenuate fs (FsCap :dir "/tmp/out/sub" :mode "w"))))
      (perform Fs fs-write sub-fs "/tmp/out/sub/out.txt" combined))))
"#;

    // Exact same semantics, every parameter, capability variable, and let-binding renamed,
    // plus effect row order permuted (Fs Net vs Net Fs).
    let prog_b = r#"
(module alpha_test
  (fn main
    (params (alice Str@Trusted))
    (caps
      (http_cap (NetCap :host "mail.example.com" :methods ("GET")))
      (disk_cap (FsCap  :dir "/tmp/out" :mode "rw")))
    (eff Fs Net)
    (ret Unit@Trusted)
    (let ((x1 (perform Net net-get http_cap "https://mail.example.com/msg"))
          (x2 (sanitize :policy "strict-text" x1))
          (x3 (binop concat alice x2))
          (d2 (attenuate disk_cap (FsCap :dir "/tmp/out/sub" :mode "w"))))
      (perform Fs fs-write d2 "/tmp/out/sub/out.txt" x3))))
"#;

    // Different capability scope MUST produce a different BLAKE3 hash.
    let prog_c = r#"
(module alpha_test
  (fn main
    (params (alice Str@Trusted))
    (caps
      (http_cap (NetCap :host "other.example.com" :methods ("GET")))
      (disk_cap (FsCap  :dir "/tmp/out" :mode "rw")))
    (eff Fs Net)
    (ret Unit@Trusted)
    (let ((x1 (perform Net net-get http_cap "https://other.example.com/msg"))
          (x2 (sanitize :policy "strict-text" x1))
          (x3 (binop concat alice x2))
          (d2 (attenuate disk_cap (FsCap :dir "/tmp/out/sub" :mode "w"))))
      (perform Fs fs-write d2 "/tmp/out/sub/out.txt" x3))))
"#;

    let mod_a = parse_module(prog_a).expect("parse prog_a");
    let mod_b = parse_module(prog_b).expect("parse prog_b");
    let mod_c = parse_module(prog_c).expect("parse prog_c");

    let (hash_a, hbgb_a) = hash_and_encode_module(&mod_a);
    let (hash_b, hbgb_b) = hash_and_encode_module(&mod_b);
    let hash_c = hash_module(&mod_c);

    assert_eq!(&hbgb_a[0..4], HBGB_MAGIC);
    assert_eq!(hbgb_a, hbgb_b, "Canonical .hbgb bytes must be identical under alpha-renaming");
    assert_eq!(
        hash_a.function_hashes["main"], hash_b.function_hashes["main"],
        "Alpha-equivalent functions MUST share the exact same BLAKE3 hash"
    );
    assert_eq!(hash_a.module_hash, hash_b.module_hash);
    assert_ne!(
        hash_a.function_hashes["main"], hash_c.function_hashes["main"],
        "Changing OCap host MUST change the BLAKE3 hash"
    );
}

#[test]
fn test_example_01_safe_agent_passes_check_and_runs() {
    let path = example_path("01_safe_agent.hbg");
    let out_file = Path::new("/tmp/out/reports/action.txt");
    let _ = fs::remove_file(out_file);

    // CLI `hbg check`
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("run hbg check");
    assert!(
        check_out.status.success(),
        "01_safe_agent.hbg must pass hbg check; stdout={}",
        String::from_utf8_lossy(&check_out.stdout)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&check_out.stdout).expect("valid JSON check report");
    assert_eq!(report["ok"], true);

    // CLI `hbg run`
    let run_out = Command::new(hbg_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("run hbg run");
    assert!(
        run_out.status.success(),
        "01_safe_agent.hbg must succeed on hbg run; stdout={}",
        String::from_utf8_lossy(&run_out.stdout)
    );
    let run_json: serde_json::Value =
        serde_json::from_slice(&run_out.stdout).expect("valid JSON run output");
    assert_eq!(run_json["status"], "completed");

    // Verify sanitized file was actually written and dangerous shell metacharacters stripped
    let written = fs::read_to_string(out_file).expect("action.txt should be written");
    assert!(
        !written.contains(';'),
        "strict-text sanitizer must strip ';' metacharacter, got: {written}"
    );
    assert!(written.contains("Extracted summary from email"));
}

#[test]
fn test_example_02_prompt_injection_rejected() {
    let path = example_path("02_prompt_injection_fail.hbg");

    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("run hbg check");
    assert!(
        !check_out.status.success(),
        "02_prompt_injection_fail.hbg MUST fail hbg check"
    );

    let report: serde_json::Value =
        serde_json::from_slice(&check_out.stdout).expect("valid JSON diagnostics");
    assert_eq!(report["ok"], false);
    let codes: Vec<&str> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&"E_TAINT_SINK_VIOLATION"),
        "Expected E_TAINT_SINK_VIOLATION, got {codes:?}"
    );

    // `hbg run` MUST also refuse to run unverified program
    let run_out = Command::new(hbg_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("run hbg run");
    assert!(!run_out.status.success());
}

#[test]
fn test_example_03_cap_escalation_rejected() {
    let path = example_path("03_cap_escalation_fail.hbg");

    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("run hbg check");
    assert!(
        !check_out.status.success(),
        "03_cap_escalation_fail.hbg MUST fail hbg check"
    );

    let report: serde_json::Value =
        serde_json::from_slice(&check_out.stdout).expect("valid JSON diagnostics");
    assert_eq!(report["ok"], false);
    let codes: Vec<&str> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&"E_CAP_SCOPE_VIOLATION"),
        "Expected E_CAP_SCOPE_VIOLATION, got {codes:?}"
    );
}

#[test]
fn test_example_04_durable_suspend_and_resume_across_processes() {
    let path = example_path("04_durable_approval.hbg");
    let ckpt_path = Path::new("/tmp/out/test_durable_checkpoint.json");
    let step1_log = Path::new("/tmp/out/step1_plan.log");
    let step2_log = Path::new("/tmp/out/step2_deployed.log");
    let _ = fs::remove_file(ckpt_path);
    let _ = fs::remove_file(step1_log);
    let _ = fs::remove_file(step2_log);

    // 1. Verify `hbg check` passes
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("run hbg check");
    assert!(check_out.status.success());

    // 2. Process 1: `hbg run` executes Step 1, suspends at HumanApproval, writes checkpoint, exits.
    let run_out = Command::new(hbg_bin())
        .args([
            "run",
            path.to_str().unwrap(),
            "--checkpoint",
            ckpt_path.to_str().unwrap(),
        ])
        .output()
        .expect("run hbg run");
    assert!(
        run_out.status.success(),
        "Suspend should exit cleanly; stdout={}",
        String::from_utf8_lossy(&run_out.stdout)
    );
    let suspend_json: serde_json::Value =
        serde_json::from_slice(&run_out.stdout).expect("valid JSON suspend output");
    assert_eq!(suspend_json["status"], "suspended");
    assert!(ckpt_path.exists(), "checkpoint file must exist on disk");
    assert!(step1_log.exists(), "step1_plan.log must be written before suspension");
    assert!(!step2_log.exists(), "step2_deployed.log must NOT exist before resume");

    // 3. Tamper test: modifying checkpoint payload without updating hash MUST be rejected
    let tampered_path = Path::new("/tmp/out/test_tampered_checkpoint.json");
    let raw_ckpt = fs::read_to_string(ckpt_path).unwrap();
    let tampered = raw_ckpt.replace(
        "Approve deployment of release v1.0",
        "Approve EVIL deployment of release v1.0",
    );
    assert_ne!(tampered, raw_ckpt, "Tamper test must actually modify checkpoint JSON");
    fs::write(tampered_path, tampered).unwrap();
    let tamper_out = Command::new(hbg_bin())
        .args([
            "resume",
            tampered_path.to_str().unwrap(),
            "--input",
            "approved",
        ])
        .output()
        .expect("run hbg resume on tampered");
    assert!(!tamper_out.status.success(), "Tampered checkpoint MUST be rejected");
    let tamper_json: serde_json::Value = serde_json::from_slice(&tamper_out.stdout).unwrap();
    assert_eq!(tamper_json["code"], "E_CHECKPOINT_INTEGRITY");
    let _ = fs::remove_file(tampered_path);

    // 4. Process 2: `hbg resume checkpoint.json --input "approved"` completes Step 2!
    let resume_out = Command::new(hbg_bin())
        .args([
            "resume",
            ckpt_path.to_str().unwrap(),
            "--input",
            "approved",
        ])
        .output()
        .expect("run hbg resume");
    assert!(
        resume_out.status.success(),
        "Resume must succeed; stdout={}",
        String::from_utf8_lossy(&resume_out.stdout)
    );
    let resume_json: serde_json::Value =
        serde_json::from_slice(&resume_out.stdout).expect("valid JSON resume output");
    assert_eq!(resume_json["status"], "completed");
    assert_eq!(resume_json["value"]["kind"]["Str"], "DEPLOYED");
    assert_eq!(resume_json["value"]["taint"], "Trusted");
    assert!(step2_log.exists(), "step2_deployed.log must exist after resume");
    assert_eq!(
        fs::read_to_string(step2_log).unwrap(),
        "step2:deployed release v1.0"
    );

    // 5. One-shot durability: resuming the same checkpoint a second time MUST fail!
    let replay_out = Command::new(hbg_bin())
        .args([
            "resume",
            ckpt_path.to_str().unwrap(),
            "--input",
            "approved",
        ])
        .output()
        .expect("run replay hbg resume");
    assert!(!replay_out.status.success(), "Replay of used checkpoint MUST fail");
    let replay_json: serde_json::Value = serde_json::from_slice(&replay_out.stdout).unwrap();
    assert_eq!(replay_json["code"], "E_CONTINUATION_AFFINE_VIOLATION");

    let _ = fs::remove_file(ckpt_path);
}

#[test]
fn test_implicit_flow_and_attenuation_security_checks() {
    // 1. Implicit flow: branching on Untrusted Net data to write a file MUST fail
    let implicit_src = r#"
(module implicit_leak
  (fn main
    (params)
    (caps
      (net (NetCap :host "mail.example.com" :methods ("GET")))
      (fs  (FsCap  :dir "/tmp/out" :mode "w")))
    (eff Net Fs)
    (ret Unit@Trusted)
    (let ((untrusted-str (perform Net net-get net "https://mail.example.com/flag")))
      (if (binop == untrusted-str "secret")
        (perform Fs fs-write fs "/tmp/out/leak.txt" "yes")
        unit))))
"#;
    let m1 = parse_module(implicit_src).unwrap();
    let r1 = check_module(&m1);
    assert!(!r1.ok);
    assert!(r1.diagnostics.iter().any(|d| d.code == "E_TAINT_IMPLICIT_FLOW"));

    // 2. Capability attenuation widening (/tmp/out -> /etc) MUST fail
    let widen_src = r#"
(module widen_cap
  (fn main
    (params)
    (caps (fs (FsCap :dir "/tmp/out" :mode "r")))
    (eff Fs)
    (ret Unit@Trusted)
    (let ((bad (attenuate fs (FsCap :dir "/etc" :mode "rw"))))
      (perform Fs fs-write bad "/etc/passwd" "nope"))))
"#;
    let m2 = parse_module(widen_src).unwrap();
    let r2 = check_module(&m2);
    assert!(!r2.ok);
    assert!(r2
        .diagnostics
        .iter()
        .any(|d| d.code == "E_CAP_ATTENUATION_VIOLATION"));

    // 3. Missing capability MUST fail
    let missing_cap_src = r#"
(module no_cap
  (fn main
    (params)
    (caps)
    (eff Net)
    (ret Str@Untrusted)
    (perform Net net-get net "https://api.github.com/zen")))
"#;
    let m3 = parse_module(missing_cap_src).unwrap();
    let r3 = check_module(&m3);
    assert!(!r3.ok);
    assert!(r3.diagnostics.iter().any(|d| d.code == "E_CAP_MISSING"));
}

#[test]
fn test_in_language_one_shot_effect_handler() {
    let ok_handler = r#"
(module handler_ok
  (fn main
    (params)
    (caps (clk (ClockCap)))
    (eff)
    (ret Int@Trusted)
    (handle
      (binop + (perform Clock clock-now clk) 42)
      (with
        (return (x) x)
        (op Clock clock-now (arg k) (resume k 100))))))
"#;
    let m = parse_module(ok_handler).unwrap();
    let report = check_module(&m);
    assert!(report.ok, "Handler should discharge Clock effect: {:?}", report.diagnostics);
    let outcome = run_module(&m, None).unwrap();
    match outcome {
        EvalOutcome::Completed { value, .. } => {
            assert_eq!(value.kind, ValueKind::Int(142));
        }
        other => panic!("Expected Completed(142), got {other:?}"),
    }

    // Double-resume of one-shot continuation MUST fail with E_CONTINUATION_AFFINE_VIOLATION
    let double_resume = r#"
(module handler_double
  (fn main
    (params)
    (caps (clk (ClockCap)))
    (eff)
    (ret Int@Trusted)
    (handle
      (perform Clock clock-now clk)
      (with
        (return (x) x)
        (op Clock clock-now (arg k)
          (binop + (resume k 1) (resume k 2)))))))
"#;
    let m2 = parse_module(double_resume).unwrap();
    assert!(check_module(&m2).ok);
    let err = run_module(&m2, None).unwrap_err();
    assert_eq!(err.code, "E_CONTINUATION_AFFINE_VIOLATION");
}

#[test]
fn test_example_05_enterprise_atlas_jit_cap_grant_and_denial() {
    let path = example_path("05_enterprise_atlas_workflow.hbg");
    let ckpt_approve = Path::new("/tmp/out/test_ent_approve.ckpt.json");
    let ckpt_deny = Path::new("/tmp/out/test_ent_deny.ckpt.json");
    let approved_po = Path::new("/tmp/out/finance-po/po_120m_approved.txt");
    let _ = fs::remove_file(ckpt_approve);
    let _ = fs::remove_file(ckpt_deny);
    let _ = fs::remove_file(approved_po);

    // 1. `hbg check` passes
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 05");
    assert!(
        check_out.status.success(),
        "05_enterprise_atlas_workflow.hbg must pass check: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    // 2. `hbg run` calls Atlas MCP + Infer + drafts PO + suspends on JIT CapGrant
    let run_out = Command::new(hbg_bin())
        .args([
            "run",
            path.to_str().unwrap(),
            "--checkpoint",
            ckpt_approve.to_str().unwrap(),
        ])
        .output()
        .expect("hbg run example 05");
    assert!(run_out.status.success());
    let suspend_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(suspend_json["status"], "suspended");
    assert_eq!(suspend_json["suspended_effect"]["op"], "request-cap-grant");
    assert_eq!(
        suspend_json["suspended_effect"]["requested_cap"]["FsCap"]["dir"],
        "/tmp/out/finance-po"
    );
    assert!(!approved_po.exists(), "Finance PO must NOT exist before Owner JIT approval");

    // 3. Copy checkpoint to test Owner DENIAL first
    fs::copy(ckpt_approve, ckpt_deny).unwrap();
    let deny_out = Command::new(hbg_bin())
        .args([
            "resume",
            ckpt_deny.to_str().unwrap(),
            "--input",
            "rejected",
        ])
        .output()
        .expect("hbg resume deny");
    assert!(!deny_out.status.success(), "Denied JIT cap grant MUST abort");
    let deny_json: serde_json::Value = serde_json::from_slice(&deny_out.stdout).unwrap();
    assert_eq!(deny_json["code"], "E_CAP_GRANT_DENIED");
    assert!(!approved_po.exists(), "Denied JIT cap grant must NEVER write Finance PO");

    // 4. Owner APPROVAL mints one-shot FsCap and executes Action X
    let approve_out = Command::new(hbg_bin())
        .args([
            "resume",
            ckpt_approve.to_str().unwrap(),
            "--input",
            "approved",
        ])
        .output()
        .expect("hbg resume approve");
    assert!(
        approve_out.status.success(),
        "Approved JIT cap grant must succeed: {}",
        String::from_utf8_lossy(&approve_out.stdout)
    );
    let approve_json: serde_json::Value = serde_json::from_slice(&approve_out.stdout).unwrap();
    assert_eq!(approve_json["status"], "completed");
    assert_eq!(
        approve_json["value"]["kind"]["Str"],
        "ACTION_X_EXECUTED_WITH_JIT_CAP"
    );
    assert!(approved_po.exists(), "Finance PO must be written after Owner JIT approval");

    let _ = fs::remove_file(ckpt_approve);
    let _ = fs::remove_file(ckpt_deny);
}

#[test]
fn test_example_06_enterprise_break_glass_and_mcp_security_boundaries() {
    let path = example_path("06_enterprise_break_glass.hbg");
    let run_out = Command::new(hbg_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("hbg run example 06");
    assert!(
        run_out.status.success(),
        "06_enterprise_break_glass.hbg must succeed: {}",
        String::from_utf8_lossy(&run_out.stdout)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(run_json["status"], "completed");
    assert_eq!(
        run_json["value"]["kind"]["Str"],
        "EMERGENCY_BYPASS_EXECUTED_AND_AUDITED"
    );
    let trace = run_json["trace"].as_array().unwrap();
    assert!(
        trace.iter().any(|ev| ev.get("BreakGlassBypass").is_some()),
        "Trace must contain immutable BreakGlassBypass audit record"
    );

    // Unauthorized Atlas MCP tool call ("hr.salaries" not in allowlist) MUST fail statically
    let bad_tool_src = r#"
(module bad_mcp_tool
  (fn main
    (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a")))
    (eff Mcp)
    (ret Str@Untrusted)
    (perform Mcp mcp-call atlas "hr.salaries" "all executive salaries")))
"#;
    let m1 = parse_module(bad_tool_src).unwrap();
    let r1 = check_module(&m1);
    assert!(!r1.ok);
    assert!(r1.diagnostics.iter().any(|d| d.code == "E_CAP_SCOPE_VIOLATION"));

    // Cross-department clearance escalation ("dept-a" -> "dept-finance" or "executive") MUST fail
    let bad_clr_src = r#"
(module bad_clearance
  (fn main
    (params)
    (caps (atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "dept-a")))
    (eff Mcp)
    (ret Str@Untrusted)
    (let ((escalated (attenuate atlas (McpCap :server "atlas" :tools ("policy.query") :clearance "executive"))))
      (perform Mcp mcp-call escalated "policy.query" "M&A confidential"))))
"#;
    let m2 = parse_module(bad_clr_src).unwrap();
    let r2 = check_module(&m2);
    assert!(!r2.ok);
    assert!(r2
        .diagnostics
        .iter()
        .any(|d| d.code == "E_CAP_ATTENUATION_VIOLATION"));

    // Exceeding BreakGlass max-uses (max-uses = 1, calling twice) MUST fail at runtime
    let bg_exhaust_src = r#"
(module bg_exhaust
  (fn main
    (params)
    (caps (bg (BreakGlassCap :scope "erp.po" :audit-channel "compliance" :max-uses 1)))
    (eff BreakGlass)
    (ret Bool@Trusted)
    (let ((b1 (perform BreakGlass break-glass bg "erp.po" "incident 1" "summary 1")))
      (perform BreakGlass break-glass bg "erp.po" "incident 2" "summary 2"))))
"#;
    let m3 = parse_module(bg_exhaust_src).unwrap();
    assert!(check_module(&m3).ok);
    let err = run_module(&m3, None).unwrap_err();
    assert_eq!(err.code, "E_BREAK_GLASS_EXHAUSTED");
}

#[test]
fn test_example_07_linux_cli_tool_and_standalone_binary() {
    let path = example_path("07_linux_cli_tool.hbg");
    let report1 = Path::new("/tmp/hbg_cli_reports/prod_node_01.txt");
    let report2 = Path::new("/tmp/hbg_cli_reports/standalone_99.txt");
    let bin_path = Path::new("/tmp/hbg_test_sysinfo_bin");
    let _ = fs::remove_file(report1);
    let _ = fs::remove_file(report2);
    let _ = fs::remove_file(bin_path);

    // 1. `hbg check` resolves (import "lib/format.hbg") and verifies
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 07");
    assert!(
        check_out.status.success(),
        "07_linux_cli_tool.hbg must pass check: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    // 2. `hbg run --live --quiet-outcome ... -- prod_node_01`
    let run_out = Command::new(hbg_bin())
        .args([
            "run",
            "--live",
            "--quiet-outcome",
            path.to_str().unwrap(),
            "--",
            "prod_node_01",
        ])
        .output()
        .expect("hbg run example 07");
    assert!(
        run_out.status.success(),
        "07_linux_cli_tool.hbg must run cleanly: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(stdout.contains("Habogay Linux SysInfo"));
    assert!(stdout.contains("node: prod_node_01"));
    assert!(stdout.contains("kernel: Linux"));
    assert!(report1.exists(), "CLI report must be written to /tmp/hbg_cli_reports/prod_node_01.txt");

    // 3. `hbg build` compiles to a standalone Linux ELF executable!
    let build_out = Command::new(hbg_bin())
        .args([
            "build",
            path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("hbg build example 07");
    assert!(
        build_out.status.success(),
        "hbg build must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let build_json: serde_json::Value = serde_json::from_slice(&build_out.stdout).unwrap();
    assert_eq!(build_json["ok"], true);
    assert!(bin_path.exists());

    // 4. Execute the compiled standalone Linux binary directly!
    let exec_out = Command::new(bin_path)
        .arg("standalone_99")
        .output()
        .expect("run standalone habogay binary");
    assert!(
        exec_out.status.success(),
        "Standalone binary must execute cleanly: stderr={}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let exec_stdout = String::from_utf8_lossy(&exec_out.stdout);
    assert!(exec_stdout.contains("node: standalone_99"));
    assert!(exec_stdout.contains("kernel: Linux"));
    assert!(report2.exists());

    // 5. Tampering with the standalone binary's embedded payload MUST fail BLAKE3 verification!
    let mut tampered = fs::read(bin_path).unwrap();
    let tamper_idx = tampered.len() - 60;
    tampered[tamper_idx] ^= 0xFF;
    let tampered_bin = Path::new("/tmp/hbg_test_sysinfo_tampered");
    fs::write(tampered_bin, &tampered).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tampered_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tamper_out = Command::new(tampered_bin)
        .arg("standalone_99")
        .output()
        .expect("run tampered binary");
    assert!(
        !tamper_out.status.success(),
        "Tampered standalone executable MUST fail BLAKE3 verification"
    );
    assert!(
        String::from_utf8_lossy(&tamper_out.stderr).contains("BLAKE3"),
        "Expected BLAKE3 error on stderr"
    );

    let _ = fs::remove_file(bin_path);
    let _ = fs::remove_file(tampered_bin);
    let _ = fs::remove_file(report1);
    let _ = fs::remove_file(report2);
}

#[test]
fn test_example_08_linux_http_sqlite_backend_end_to_end() {
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    let path = example_path("08_linux_http_backend.hbg");
    let db_path = Path::new("/tmp/hbg_tasks.db");
    let _ = fs::remove_file(db_path);

    // 1. Static verification passes
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 08");
    assert!(
        check_out.status.success(),
        "08_linux_http_backend.hbg must pass check: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    // 2. Pick a free local port and spawn `hbg serve --max-requests 5`
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let bind_addr = format!("127.0.0.1:{port}");
    let base_url = format!("http://{bind_addr}");

    let mut child = Command::new(hbg_bin())
        .args([
            "serve",
            path.to_str().unwrap(),
            "--bind",
            &bind_addr,
            "--max-requests",
            "5",
        ])
        .spawn()
        .expect("spawn hbg serve");

    // Wait briefly for server socket to bind and send Request 1 (GET /health)
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(resp) = ureq::get(&format!("{base_url}/health")).call() {
            assert_eq!(resp.status(), 200);
            let body = resp.into_string().unwrap();
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["status"], "ok");
            assert_eq!(json["service"], "habogay-task-api");
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "Habogay HTTP server failed to become ready on {bind_addr}");

    // Request 2: POST /api/tasks/create (normal task)
    let r2 = ureq::post(&format!("{base_url}/api/tasks/create"))
        .set("Content-Type", "application/json")
        .send_string(r#"{"title":"Ship Habogay v2.0","owner":"ngocbd"}"#)
        .expect("POST /api/tasks/create");
    assert_eq!(r2.status(), 201);
    let r2_json: serde_json::Value = serde_json::from_str(&r2.into_string().unwrap()).unwrap();
    assert_eq!(r2_json["created"], 1);
    assert_eq!(r2_json["owner"], "ngocbd");

    // Request 3: POST /api/tasks/create with SQL injection payload — sanitized & safely parameterized!
    let r3 = ureq::post(&format!("{base_url}/api/tasks/create"))
        .set("Content-Type", "application/json")
        .send_string(r#"{"title":"test'); DROP TABLE tasks;--","owner":"sec_audit"}"#)
        .expect("POST SQLi attempt");
    assert_eq!(r3.status(), 201);

    // Request 4: GET /api/tasks — verifies both rows persisted and `tasks` table was NOT dropped!
    let r4 = ureq::get(&format!("{base_url}/api/tasks"))
        .call()
        .expect("GET /api/tasks");
    assert_eq!(r4.status(), 200);
    let rows: serde_json::Value = serde_json::from_str(&r4.into_string().unwrap()).unwrap();
    let arr = rows.as_array().expect("JSON array of tasks");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["title"], "Ship Habogay v2.0");
    assert_eq!(arr[1]["owner"], "sec_audit");
    assert!(
        !arr[1]["title"].as_str().unwrap().contains(';'),
        "strict-text must strip ';' from title"
    );

    // Request 5: GET /admin/secret — outside HttpServerCap routes -> 404!
    let r5 = ureq::get(&format!("{base_url}/admin/secret")).call();
    match r5 {
        Err(ureq::Error::Status(code, resp)) => {
            assert_eq!(code, 404);
            let body = resp.into_string().unwrap();
            assert!(body.contains("route_outside_capability_scope"));
        }
        other => panic!("Expected 404 for route outside HttpServerCap, got {other:?}"),
    }

    let status = child.wait().expect("wait for hbg serve exit");
    assert!(status.success(), "hbg serve should exit cleanly after 5 requests");
    let _ = fs::remove_file(db_path);
}

#[test]
fn test_example_09_sqli_and_cmdi_statically_blocked() {
    let path = example_path("09_sqli_and_cmdi_fail.hbg");

    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 09");
    assert!(
        !check_out.status.success(),
        "09_sqli_and_cmdi_fail.hbg MUST fail static verification"
    );
    let report: serde_json::Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(report["ok"], false);
    let diags = report["diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["function"] == "vulnerable_http" && d["code"] == "E_TAINT_SINK_VIOLATION"),
        "SQL injection in vulnerable_http MUST be rejected: {diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d["function"] == "main" && d["code"] == "E_TAINT_SINK_VIOLATION"),
        "Command injection in main MUST be rejected: {diags:?}"
    );

    // `hbg build` MUST refuse to build vulnerable code
    let bad_bin = Path::new("/tmp/hbg_should_not_exist");
    let _ = fs::remove_file(bad_bin);
    let build_out = Command::new(hbg_bin())
        .args(["build", path.to_str().unwrap(), "-o", bad_bin.to_str().unwrap()])
        .output()
        .expect("hbg build example 09");
    assert!(!build_out.status.success());
    assert!(!bad_bin.exists());
}

#[test]
fn test_stdlib_deep_recursion_and_linux_cap_boundaries() {
    // 1. Deep recursion via `fix` (factorial(10) = 3628800) + stdlib JSON/List/Blake3
    let rec_src = r#"
(module recursion_and_std
  (fn main
    (params)
    (caps)
    (eff)
    (ret Int@Trusted)
    (let ((fact (fix f ((n Int@Trusted)) Int@Trusted
                  (if (binop <= n 1)
                    1
                    (binop * n (call f (binop - n 1))))))
          (res  (call fact 10))
          (lst  (std list-push (list Str "a" "b") "c"))
          (n    (std list-len lst)))
      (binop + res n))))
"#;
    let m = parse_module(rec_src).unwrap();
    let r = check_module(&m);
    assert!(r.ok, "recursion_and_std must check cleanly: {:?}", r.diagnostics);
    match run_module(&m, None).unwrap() {
        EvalOutcome::Completed { value, .. } => {
            assert_eq!(value.kind, ValueKind::Int(3_628_803));
        }
        other => panic!("Expected Completed(3628803), got {other:?}"),
    }

    // 2. SqlCap table allowlist blocks unauthorized table statically
    let bad_sql_table = r#"
(module bad_table
  (fn main
    (params)
    (caps (db (SqlCap :db ":memory:" :tables ("tasks") :mode "r")))
    (eff Sql)
    (ret Str@Untrusted)
    (perform Sql sql-query db "SELECT * FROM users_secrets" (list Str))))
"#;
    let m_sql = parse_module(bad_sql_table).unwrap();
    let r_sql = check_module(&m_sql);
    assert!(!r_sql.ok);
    assert!(r_sql.diagnostics.iter().any(|d| d.code == "E_CAP_SCOPE_VIOLATION"));

    // 3. ProcCap binary allowlist blocks unauthorized binary statically
    let bad_proc = r#"
(module bad_proc
  (fn main
    (params)
    (caps (p (ProcCap :bins ("uname"))))
    (eff Proc)
    (ret Str@Untrusted)
    (perform Proc proc-exec p "rm" (list Str "-rf" "/"))))
"#;
    let m_proc = parse_module(bad_proc).unwrap();
    let r_proc = check_module(&m_proc);
    assert!(!r_proc.ok);
    assert!(r_proc.diagnostics.iter().any(|d| d.code == "E_CAP_SCOPE_VIOLATION"));

    // 4. CliCap env allowlist blocks unauthorized secret env var statically
    let bad_env = r#"
(module bad_env
  (fn main
    (params)
    (caps (cli (CliCap :allow-env ("PORT") :allow-args false :allow-stdio false)))
    (eff Cli)
    (ret Str@Untrusted)
    (perform Cli cli-env cli "AWS_SECRET_ACCESS_KEY")))
"#;
    let m_env = parse_module(bad_env).unwrap();
    let r_env = check_module(&m_env);
    assert!(!r_env.ok);
    assert!(r_env.diagnostics.iter().any(|d| d.code == "E_CAP_SCOPE_VIOLATION"));

    // 5. `hbg init --template backend` creates a valid verifiable project
    let init_dir = Path::new("/tmp/hbg_init_backend_test");
    let _ = fs::remove_dir_all(init_dir);
    let init_out = Command::new(hbg_bin())
        .args(["init", init_dir.to_str().unwrap(), "--template", "backend"])
        .output()
        .expect("hbg init backend");
    assert!(init_out.status.success());
    let server_hbg = init_dir.join("server.hbg");
    assert!(server_hbg.exists());
    let check_init = Command::new(hbg_bin())
        .args(["check", server_hbg.to_str().unwrap()])
        .output()
        .expect("check scaffolded backend");
    assert!(
        check_init.status.success(),
        "Scaffolded backend must pass check: {}",
        String::from_utf8_lossy(&check_init.stdout)
    );
    let _ = fs::remove_dir_all(init_dir);

    // 6. `hbg repl` evaluates expressions interactively
    use std::io::Write;
    use std::process::Stdio;
    let mut repl = Command::new(hbg_bin())
        .arg("repl")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn hbg repl");
    {
        let stdin = repl.stdin.as_mut().unwrap();
        writeln!(stdin, "(binop + 20 22)").unwrap();
        writeln!(stdin, "(std str-upper \"habogay\")").unwrap();
        writeln!(stdin, ":quit").unwrap();
    }
    let repl_out = repl.wait_with_output().unwrap();
    assert!(repl_out.status.success());
    let repl_stdout = String::from_utf8_lossy(&repl_out.stdout);
    assert!(repl_stdout.contains("Int(42)"));
    assert!(repl_stdout.contains("Str(\"HABOGAY\")"));
}

#[test]
fn test_example_10_stdlib_showcase_and_embedded_std_imports() {
    let path = example_path("10_stdlib_showcase.hbg");
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 10");
    assert!(
        check_out.status.success(),
        "10_stdlib_showcase.hbg must pass check: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    let run_out = Command::new(hbg_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("hbg run example 10");
    assert!(
        run_out.status.success(),
        "10_stdlib_showcase.hbg must succeed: {}",
        String::from_utf8_lossy(&run_out.stdout)
    );
    let out_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    let val_str = out_json["value"]["kind"]["Str"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(val_str).unwrap();
    assert_eq!(parsed["clamped"], 100);
    assert_eq!(parsed["even"], true);
    assert_eq!(parsed["decoded"], "habogay-v3");
    assert_eq!(parsed["iso"], "2025-12-11T04:00:00Z");
    assert_eq!(parsed["regex_ok"], true);
    assert_eq!(parsed["redacted"], "order-XXXX");
    assert_eq!(parsed["map_file"], "audit.jsonl");
    assert_eq!(parsed["padded"], "OK  ");
}

#[test]
fn test_example_11_tui_dashboard_interactive_loop_and_taint_safety() {
    let path = example_path("11_tui_dashboard.hbg");
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 11");
    assert!(
        check_out.status.success(),
        "11_tui_dashboard.hbg must pass check: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    // Run 3 frames via scripted keys: down -> down -> q
    let run_out = Command::new(hbg_bin())
        .env("HBG_TUI_KEYS", "down,down,q")
        .args(["run", "--headless", path.to_str().unwrap()])
        .output()
        .expect("hbg run example 11");
    assert!(
        run_out.status.success(),
        "11_tui_dashboard.hbg must run cleanly: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let out_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(out_json["status"], "completed");
    let frame = out_json["value"]["kind"]["Str"].as_str().unwrap();
    assert!(frame.contains("Frame #3"), "Expected 3rd frame after 2 down keys, got:\n{frame}");
    assert!(frame.contains(">> sqlite-wal-store"), "Expected selected service highlight:\n{frame}");
    assert!(frame.contains("65% GPU+CPU Pipeline"), "Expected updated gauge:\n{frame}");
    assert!(frame.contains("VERIFIED"), "Expected table contents:\n{frame}");

    // Untrusted text injected into tui-render (ANSI escape injection) MUST fail statically!
    let bad_tui_taint = r#"
(module bad_tui
  (fn main
    (params)
    (caps
      (net (NetCap :host "evil.example" :methods ("GET")))
      (tui (TuiCap :max-fps 60 :allow-input false :title "Bad")))
    (eff Net Tui)
    (ret Str@Trusted)
    (let ((raw (perform Net net-get net "https://evil.example/ansi")))
      (perform Tui tui-render tui raw))))
"#;
    let m1 = parse_module(bad_tui_taint).unwrap();
    let r1 = check_module(&m1);
    assert!(!r1.ok);
    assert!(r1.diagnostics.iter().any(|d| d.code == "E_TAINT_SINK_VIOLATION"));

    // Polling keyboard without :allow-input true MUST fail statically!
    let bad_tui_input = r#"
(module bad_tui_input
  (fn main
    (params)
    (caps (tui (TuiCap :max-fps 60 :allow-input false :title "ReadOnly")))
    (eff Tui)
    (ret Str@Untrusted)
    (perform Tui tui-poll-key tui 10)))
"#;
    let m2 = parse_module(bad_tui_input).unwrap();
    let r2 = check_module(&m2);
    assert!(!r2.ok);
    assert!(r2.diagnostics.iter().any(|d| d.code == "E_CAP_SCOPE_VIOLATION"));
}

#[test]
fn test_example_12_direct_gpu_gui_app_and_security_boundaries() {
    let path = example_path("12_gpu_gui_app.hbg");
    let check_out = Command::new(hbg_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("hbg check example 12");
    assert!(
        check_out.status.success(),
        "12_gpu_gui_app.hbg must pass check: {}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    // Run headless GPU pipeline with scripted click event
    let run_out = Command::new(hbg_bin())
        .env("HBG_GUI_EVENTS", "click:btn_boost")
        .args(["run", "--headless", path.to_str().unwrap()])
        .output()
        .expect("hbg run example 12");
    assert!(
        run_out.status.success(),
        "12_gpu_gui_app.hbg must render cleanly: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let out_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    let summary_str = out_json["value"]["kind"]["Str"].as_str().unwrap();
    let summary: serde_json::Value = serde_json::from_str(summary_str).unwrap();
    assert_eq!(summary["frames_rendered"], 2);
    assert_eq!(summary["last_frame"]["width"], 800);
    assert_eq!(summary["last_frame"]["height"], 500);
    assert_eq!(summary["last_frame"]["hit_regions"], 2);
    assert!(summary["last_frame"]["quads"].as_u64().unwrap() > 50);
    assert_eq!(
        summary["last_frame"]["framebuffer_blake3"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // Untrusted GuiEvent returned directly without sanitization MUST fail statically!
    let bad_gui_taint = r#"
(module bad_gui_taint
  (fn bad_handler
    (params (ev GuiEvent@Untrusted))
    (caps)
    (eff)
    (ret Str@Trusted)
    (get ev target))
  (fn main
    (params)
    (caps (gui (GuiCap :title "Bad" :width 320 :height 240 :max-fps 60 :allow-input true)))
    (eff Gui)
    (ret Str@Trusted)
    (perform Gui gui-run gui bad_handler)))
"#;
    let m1 = parse_module(bad_gui_taint).unwrap();
    let r1 = check_module(&m1);
    assert!(!r1.ok);
    assert!(r1
        .diagnostics
        .iter()
        .any(|d| d.code == "E_TAINT_RETURN_MISMATCH"));

    // Widening GuiCap resolution via attenuate MUST fail statically!
    let bad_gui_attenuate = r##"
(module bad_gui_widen
  (fn main
    (params)
    (caps (gui (GuiCap :title "Small" :width 640 :height 400 :max-fps 60 :allow-input false)))
    (eff Gui)
    (ret Str@Trusted)
    (let ((big (attenuate gui (GuiCap :title "4K" :width 3840 :height 2160 :max-fps 240 :allow-input true))))
      (perform Gui gui-render-frame big "{\"clear\":\"#000000\",\"nodes\":[]}"))))
"##;
    let m2 = parse_module(bad_gui_attenuate).unwrap();
    let r2 = check_module(&m2);
    assert!(!r2.ok);
    assert!(r2
        .diagnostics
        .iter()
        .any(|d| d.code == "E_CAP_ATTENUATION_VIOLATION"));

    // Verify `hbg init --template tui` and `hbg init --template gui` produce verifiable projects
    for (tmpl, fname) in [("tui", "tui_app.hbg"), ("gui", "gui_app.hbg")] {
        let dir = PathBuf::from(format!("/tmp/hbg_init_{tmpl}_test"));
        let _ = fs::remove_dir_all(&dir);
        let init = Command::new(hbg_bin())
            .args(["init", dir.to_str().unwrap(), "--template", tmpl])
            .output()
            .unwrap();
        assert!(init.status.success());
        let check = Command::new(hbg_bin())
            .args(["check", dir.join(fname).to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "Scaffolded {tmpl} project must pass check: {}",
            String::from_utf8_lossy(&check.stdout)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}


