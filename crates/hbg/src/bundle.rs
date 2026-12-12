use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ast::Module;
use crate::check::check_module;
use crate::hash::{blake3_domain_hash, format_digest, hash_module};

const BUNDLE_MAGIC: &[u8; 8] = b"HBGEXE1\0";
const DOMAIN_EXE: &str = "habogay.v1.exe";
const TRAILER_LEN: usize = 8 + 32 + 8; // payload_len (u64) + blake3 (32) + magic (8)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildReport {
    pub ok: bool,
    pub module_name: String,
    pub module_hash: String,
    pub bundle_hash: String,
    pub output_path: String,
    pub binary_bytes: usize,
}

/// Checks if the currently executing `hbg` binary has an embedded verified Habogay bundle.
pub fn try_load_embedded_module() -> Result<Option<Module>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed to locate current_exe: {e}"))?;
    let mut file = File::open(&exe).map_err(|e| format!("Failed to open '{}': {e}", exe.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("Failed to stat '{}': {e}", exe.display()))?
        .len();

    if (file_len as usize) < TRAILER_LEN {
        return Ok(None);
    }

    file.seek(SeekFrom::End(-(TRAILER_LEN as i64)))
        .map_err(|e| format!("Seek failed: {e}"))?;
    let mut trailer = [0u8; TRAILER_LEN];
    file.read_exact(&mut trailer)
        .map_err(|e| format!("Failed to read trailer: {e}"))?;

    if &trailer[40..48] != BUNDLE_MAGIC {
        return Ok(None);
    }

    let payload_len = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
    let expected_hash: [u8; 32] = trailer[8..40].try_into().unwrap();

    if payload_len + (TRAILER_LEN as u64) > file_len {
        return Err("Corrupted HBGEXE1 trailer: payload length exceeds binary size".into());
    }

    let payload_start = file_len - (TRAILER_LEN as u64) - payload_len;
    file.seek(SeekFrom::Start(payload_start))
        .map_err(|e| format!("Seek to payload failed: {e}"))?;
    let mut payload = vec![0u8; payload_len as usize];
    file.read_exact(&mut payload)
        .map_err(|e| format!("Failed to read embedded module payload: {e}"))?;

    let computed = blake3_domain_hash(DOMAIN_EXE, &payload);
    if computed.as_bytes() != &expected_hash {
        return Err("Embedded Habogay executable failed BLAKE3 integrity verification!".into());
    }

    let module: Module = serde_json::from_slice(&payload)
        .map_err(|e| format!("Failed to deserialize embedded Habogay module: {e}"))?;
    Ok(Some(module))
}

/// Verifies a Habogay module and packages it with the `hbg` runtime into a
/// standalone, BLAKE3-verified Linux ELF executable (`chmod 0755`).
pub fn build_standalone_binary(
    module: &Module,
    output_path: &Path,
) -> Result<BuildReport, String> {
    let check = check_module(module);
    if !check.ok {
        let msgs: Vec<String> = check
            .diagnostics
            .iter()
            .map(|d| format!("[{}] {}: {}", d.code, d.function, d.message))
            .collect();
        return Err(format!(
            "Refusing to build unverified module '{}':\n{}",
            module.name,
            msgs.join("\n")
        ));
    }

    let hash_report = hash_module(module);
    let payload = serde_json::to_vec(module)
        .map_err(|e| format!("Failed to serialize module for bundle: {e}"))?;
    let bundle_digest = blake3_domain_hash(DOMAIN_EXE, &payload);

    let exe_path =
        std::env::current_exe().map_err(|e| format!("Failed to locate hbg runtime binary: {e}"))?;
    let mut runtime_bytes = fs::read(&exe_path)
        .map_err(|e| format!("Failed to read runtime '{}': {e}", exe_path.display()))?;

    // If invoked from an already-bundled executable, strip its trailer before re-bundling.
    if runtime_bytes.len() >= TRAILER_LEN
        && &runtime_bytes[runtime_bytes.len() - 8..] == BUNDLE_MAGIC
    {
        let start = runtime_bytes.len() - TRAILER_LEN;
        let old_len = u64::from_le_bytes(runtime_bytes[start..start + 8].try_into().unwrap());
        let trim_to = runtime_bytes
            .len()
            .saturating_sub(TRAILER_LEN + old_len as usize);
        runtime_bytes.truncate(trim_to);
    }

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;
        }
    }

    let mut out = File::create(output_path)
        .map_err(|e| format!("Failed to create '{}': {e}", output_path.display()))?;
    out.write_all(&runtime_bytes)
        .map_err(|e| format!("Failed to write runtime: {e}"))?;
    out.write_all(&payload)
        .map_err(|e| format!("Failed to write payload: {e}"))?;
    out.write_all(&(payload.len() as u64).to_le_bytes())
        .map_err(|e| format!("Failed to write payload length: {e}"))?;
    out.write_all(bundle_digest.as_bytes())
        .map_err(|e| format!("Failed to write BLAKE3 digest: {e}"))?;
    out.write_all(BUNDLE_MAGIC)
        .map_err(|e| format!("Failed to write magic trailer: {e}"))?;
    out.flush()
        .map_err(|e| format!("Failed to flush output binary: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(output_path, perms)
            .map_err(|e| format!("Failed to chmod +x '{}': {e}", output_path.display()))?;
    }

    let total_bytes = runtime_bytes.len() + payload.len() + TRAILER_LEN;
    Ok(BuildReport {
        ok: true,
        module_name: module.name.clone(),
        module_hash: hash_report.module_hash,
        bundle_hash: format_digest(&bundle_digest),
        output_path: output_path.display().to_string(),
        binary_bytes: total_bytes,
    })
}
