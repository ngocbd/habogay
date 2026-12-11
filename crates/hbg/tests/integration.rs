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
