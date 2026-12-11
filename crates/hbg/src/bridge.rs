use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::ast::FieldDecl;
use crate::eval::RuntimeError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferRequest {
    pub schema: String,
    pub fields: Vec<FieldDecl>,
    pub prompt: String,
    pub input: String,
    pub max_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCallRequest {
    pub server: String,
    pub tool: String,
    pub clearance: String,
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakGlassAuditEvent {
    pub scope: String,
    pub audit_channel: String,
    pub reason: String,
    pub summary: String,
    pub program_hash: String,
}

/// Host effect bridge allowing an embedding runtime (e.g., BunJS) to supply
/// real MCP servers (Atlas), real LLM inference, and real compliance webhooks
/// while the Rust `hbg` kernel retains full OCap, Taint, and CA-IR control.
pub trait HostBridge {
    /// Returns `Ok(Some(reply))` if handled by host, or `Ok(None)` to use deterministic offline mock.
    fn mcp_call(&mut self, req: &McpCallRequest) -> Result<Option<String>, RuntimeError>;

    /// Returns `Ok(Some((json_value, tokens_used)))` if handled by host, or `Ok(None)` for offline mock.
    fn infer(&mut self, req: &InferRequest) -> Result<Option<(JsonValue, u64)>, RuntimeError>;

    /// Notifies host compliance webhook when an audited break-glass bypass executes.
    fn on_break_glass(&mut self, event: &BreakGlassAuditEvent) -> Result<(), RuntimeError>;
}

/// Default offline bridge using deterministic built-in handlers.
#[derive(Debug, Default)]
pub struct LocalMockBridge;

impl HostBridge for LocalMockBridge {
    fn mcp_call(&mut self, _req: &McpCallRequest) -> Result<Option<String>, RuntimeError> {
        Ok(None)
    }

    fn infer(&mut self, _req: &InferRequest) -> Result<Option<(JsonValue, u64)>, RuntimeError> {
        Ok(None)
    }

    fn on_break_glass(&mut self, _event: &BreakGlassAuditEvent) -> Result<(), RuntimeError> {
        Ok(())
    }
}

/// Bidirectional NDJSON stdio bridge used by `@habogay/bun` (`hbg run --host-bridge`).
pub struct StdioHostBridge {
    next_id: u64,
}

impl Default for StdioHostBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl StdioHostBridge {
    pub fn new() -> Self {
        Self { next_id: 1 }
    }

    fn round_trip(&mut self, req_json: JsonValue) -> Result<JsonValue, RuntimeError> {
        let mut stdout = io::stdout().lock();
        let line = serde_json::to_string(&req_json).map_err(|e| RuntimeError {
            code: "E_BRIDGE_SERIALIZE".into(),
            message: format!("Failed to serialize host bridge request: {e}"),
        })?;
        writeln!(stdout, "{line}").map_err(|e| RuntimeError {
            code: "E_BRIDGE_IO".into(),
            message: format!("Failed to write host bridge request: {e}"),
        })?;
        stdout.flush().map_err(|e| RuntimeError {
            code: "E_BRIDGE_IO".into(),
            message: format!("Failed to flush host bridge stdout: {e}"),
        })?;
        drop(stdout);

        let mut resp_line = String::new();
        let mut stdin = io::stdin().lock();
        let n = stdin.read_line(&mut resp_line).map_err(|e| RuntimeError {
            code: "E_BRIDGE_IO".into(),
            message: format!("Failed to read host bridge response: {e}"),
        })?;
        if n == 0 {
            return Err(RuntimeError {
                code: "E_BRIDGE_EOF".into(),
                message: "Host bridge closed stdin before sending effect_response".into(),
            });
        }
        let resp: JsonValue = serde_json::from_str(resp_line.trim()).map_err(|e| RuntimeError {
            code: "E_BRIDGE_PROTOCOL".into(),
            message: format!("Invalid JSON from host bridge: {e}"),
        })?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let msg = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Host bridge handler returned error");
            return Err(RuntimeError {
                code: "E_BRIDGE_HANDLER_FAILED".into(),
                message: msg.to_string(),
            });
        }
        Ok(resp)
    }
}

impl HostBridge for StdioHostBridge {
    fn mcp_call(&mut self, req: &McpCallRequest) -> Result<Option<String>, RuntimeError> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = serde_json::json!({
            "type": "effect_request",
            "id": id,
            "kind": "mcp",
            "server": req.server,
            "tool": req.tool,
            "clearance": req.clearance,
            "payload": req.payload,
        });
        let resp = self.round_trip(payload)?;
        if resp.get("fallback").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(None);
        }
        let val = resp
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RuntimeError {
                code: "E_BRIDGE_PROTOCOL".into(),
                message: "Host MCP response missing string 'value'".into(),
            })?;
        Ok(Some(val.to_string()))
    }

    fn infer(&mut self, req: &InferRequest) -> Result<Option<(JsonValue, u64)>, RuntimeError> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = serde_json::json!({
            "type": "effect_request",
            "id": id,
            "kind": "infer",
            "schema": req.schema,
            "fields": req.fields,
            "prompt": req.prompt,
            "input": req.input,
            "max_tokens": req.max_tokens,
        });
        let resp = self.round_trip(payload)?;
        if resp.get("fallback").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(None);
        }
        let value = resp.get("value").cloned().ok_or_else(|| RuntimeError {
            code: "E_BRIDGE_PROTOCOL".into(),
            message: "Host Infer response missing 'value'".into(),
        })?;
        let tokens = resp
            .get("tokens_used")
            .and_then(|v| v.as_u64())
            .unwrap_or(64);
        Ok(Some((value, tokens)))
    }

    fn on_break_glass(&mut self, event: &BreakGlassAuditEvent) -> Result<(), RuntimeError> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = serde_json::json!({
            "type": "effect_request",
            "id": id,
            "kind": "break_glass",
            "scope": event.scope,
            "audit_channel": event.audit_channel,
            "reason": event.reason,
            "summary": event.summary,
            "program_hash": event.program_hash,
        });
        let _ = self.round_trip(payload)?;
        Ok(())
    }
}
