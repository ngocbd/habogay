use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ast::*;
use crate::bridge::{
    BreakGlassAuditEvent, HostBridge, InferRequest, LocalMockBridge, McpCallRequest,
};
use crate::check::check_module;
use crate::hash::{hash_checkpoint_payload, hash_module};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeError {
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for RuntimeError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueKind {
    Unit,
    Bool(bool),
    Int(i64),
    Str(String),
    Record {
        schema: String,
        fields: BTreeMap<String, Value>,
    },
    Closure {
        params: Vec<String>,
        body: Expr,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    FnRef(String),
    Cap(CapType),
    Cont(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Value {
    pub kind: ValueKind,
    pub taint: Taint,
}

impl Value {
    pub fn trusted(kind: ValueKind) -> Self {
        Self {
            kind,
            taint: Taint::Trusted,
        }
    }

    pub fn untrusted(kind: ValueKind) -> Self {
        Self {
            kind,
            taint: Taint::Untrusted,
        }
    }
}

pub type RuntimeEnv = BTreeMap<String, Value>;
pub type RuntimeCaps = BTreeMap<String, CapType>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceEvent {
    NetGet {
        host: String,
        url: String,
        taint: Taint,
    },
    NetPost {
        host: String,
        url: String,
        payload_taint: Taint,
    },
    FsRead {
        path: String,
        taint: Taint,
    },
    FsWrite {
        path: String,
        taint: Taint,
        bytes: usize,
    },
    ClockNow {
        timestamp: i64,
    },
    Infer {
        schema: String,
        tokens_used: u64,
        output_taint: Taint,
    },
    Sanitize {
        policy: String,
        input_taint: Taint,
        output_taint: Taint,
    },
    HumanApprovalRequested {
        channel: String,
        prompt: String,
    },
    HumanApprovalResumed {
        input_taint: Taint,
    },
    McpCall {
        server: String,
        tool: String,
        clearance: String,
        output_taint: Taint,
    },
    BreakGlassBypass {
        scope: String,
        audit_channel: String,
        reason: String,
        summary: String,
        program_hash: String,
    },
    CapGrantRequested {
        channel: String,
        requested_cap: CapType,
        reason: String,
    },
    CapGrantApproved {
        granted_cap: CapType,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Frame {
    LetRest {
        var_name: String,
        remaining: Vec<(String, Expr)>,
        body: Expr,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    IfBranch {
        then_branch: Expr,
        else_branch: Expr,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    BinOpRight {
        op: BinOp,
        rhs: Expr,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    BinOpApply {
        op: BinOp,
        lhs: Value,
    },
    GetField {
        field: String,
    },
    RecordFields {
        schema: String,
        current_field: String,
        done: BTreeMap<String, Value>,
        rest: Vec<(String, Expr)>,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    SanitizeApply {
        policy: String,
    },
    SeqRest {
        rest: Vec<Expr>,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    PerformArgs {
        eff: Eff,
        op: EffOp,
        evaluated: Vec<Value>,
        rest: Vec<Expr>,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    PerformInferPrompt {
        cap_var: String,
        schema: BaseType,
        input: Expr,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    PerformInferInput {
        cap_var: String,
        schema: BaseType,
        prompt: Value,
        caps: RuntimeCaps,
    },
    PerformCapGrantReason {
        approval_cap: String,
        requested_cap: CapType,
        caps: RuntimeCaps,
    },
    CallCallee {
        args: Vec<Expr>,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    CallArgs {
        callee: Value,
        evaluated: Vec<Value>,
        rest: Vec<Expr>,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    HandleBoundary {
        ret_var: String,
        ret_body: Expr,
        op_clauses: Vec<OpClause>,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    ResumeArg {
        cont_var: String,
        env: RuntimeEnv,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedContinuation {
    pub boundary: Frame,
    pub frames: Vec<Frame>,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspendedEffect {
    pub effect: String,
    pub op: String,
    pub channel: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_cap: Option<CapType>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DurableContinuation {
    pub used: bool,
    pub frames: Vec<Frame>,
    pub cont_store: BTreeMap<u64, SavedContinuation>,
    pub next_cont_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointPayload {
    pub format_version: u32,
    pub module_name: String,
    pub entry_fn: String,
    pub program_hash: String,
    pub suspended_effect: SuspendedEffect,
    pub continuation: DurableContinuation,
    pub capabilities: RuntimeCaps,
    pub llm_remaining: BTreeMap<String, u64>,
    #[serde(default)]
    pub bg_remaining: BTreeMap<String, u64>,
    pub schemas: BTreeMap<String, SchemaDecl>,
    pub functions: BTreeMap<String, FnDecl>,
    pub trace: Vec<TraceEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub checkpoint_hash: String,
    pub payload: CheckpointPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EvalOutcome {
    Completed {
        program_hash: String,
        value: Box<Value>,
        trace: Vec<TraceEvent>,
    },
    Suspended {
        checkpoint_path: Option<String>,
        checkpoint: Box<Checkpoint>,
    },
}

struct Machine {
    module_name: String,
    entry_fn: String,
    program_hash: String,
    schemas: BTreeMap<String, SchemaDecl>,
    functions: BTreeMap<String, FnDecl>,
    llm_remaining: BTreeMap<String, u64>,
    bg_remaining: BTreeMap<String, u64>,
    cont_store: BTreeMap<u64, SavedContinuation>,
    next_cont_id: u64,
    trace: Vec<TraceEvent>,
}

enum StepMode {
    Eval {
        expr: Expr,
        env: RuntimeEnv,
        caps: RuntimeCaps,
    },
    Apply(Value),
}

fn err(code: &str, msg: impl Into<String>) -> RuntimeError {
    RuntimeError {
        code: code.to_string(),
        message: msg.into(),
    }
}

/// Applies an audited deterministic sanitizer policy, upgrading taint to `Trusted`.
pub fn apply_sanitizer(policy: &str, val: Value) -> Result<Value, RuntimeError> {
    match policy {
        "strict-text" => sanitize_strict_text(val),
        "alnum-ident" => match val.kind {
            ValueKind::Str(s) => {
                if s.is_empty()
                    || s.len() > 128
                    || s.contains("..")
                    || !s
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                {
                    return Err(err(
                        "E_SANITIZE_REJECTED",
                        format!("Input failed 'alnum-ident' sanitizer policy: '{s}'"),
                    ));
                }
                Ok(Value::trusted(ValueKind::Str(s)))
            }
            _ => Err(err(
                "E_SANITIZE_REJECTED",
                "'alnum-ident' policy only applies to Str",
            )),
        },
        "approval-token" => match val.kind {
            ValueKind::Str(s) => {
                let trimmed = s.trim().to_ascii_lowercase();
                if trimmed == "approved" || trimmed == "rejected" {
                    Ok(Value::trusted(ValueKind::Str(trimmed)))
                } else {
                    Err(err(
                        "E_SANITIZE_REJECTED",
                        format!(
                            "Input '{s}' rejected by 'approval-token' policy (expected 'approved' or 'rejected')"
                        ),
                    ))
                }
            }
            _ => Err(err(
                "E_SANITIZE_REJECTED",
                "'approval-token' policy only applies to Str",
            )),
        },
        "path-segment" => match val.kind {
            ValueKind::Str(s) => {
                if s.is_empty()
                    || s.len() > 128
                    || s.contains('/')
                    || s.contains('\\')
                    || s.contains("..")
                    || s.contains('\0')
                {
                    return Err(err(
                        "E_SANITIZE_REJECTED",
                        format!("Input '{s}' rejected by 'path-segment' policy"),
                    ));
                }
                Ok(Value::trusted(ValueKind::Str(s)))
            }
            _ => Err(err(
                "E_SANITIZE_REJECTED",
                "'path-segment' policy only applies to Str",
            )),
        },
        other => Err(err(
            "E_UNKNOWN_SANITIZER_POLICY",
            format!("Unknown sanitizer policy '{other}'"),
        )),
    }
}

fn sanitize_strict_text_str(s: &str) -> Result<String, RuntimeError> {
    if s.len() > 4096 {
        return Err(err(
            "E_SANITIZE_REJECTED",
            "Input exceeds 4096-byte limit of 'strict-text' policy",
        ));
    }
    let mut clean = String::with_capacity(s.len());
    for ch in s.chars() {
        if (ch as u32) < 0x20 && ch != '\n' && ch != '\t' {
            continue;
        }
        if matches!(ch, ';' | '|' | '&' | '`' | '$') {
            continue;
        }
        clean.push(ch);
    }
    let clean = clean.replace("..", "");
    Ok(clean)
}

fn sanitize_strict_text(val: Value) -> Result<Value, RuntimeError> {
    match val.kind {
        ValueKind::Str(s) => Ok(Value::trusted(ValueKind::Str(sanitize_strict_text_str(&s)?))),
        ValueKind::Record { schema, fields } => {
            let mut clean_fields = BTreeMap::new();
            for (k, v) in fields {
                clean_fields.insert(k, sanitize_strict_text(v)?);
            }
            Ok(Value::trusted(ValueKind::Record {
                schema,
                fields: clean_fields,
            }))
        }
        other => Ok(Value::trusted(other)),
    }
}

impl Machine {
    fn run(
        &mut self,
        mut mode: StepMode,
        mut kont: Vec<Frame>,
        root_caps: &RuntimeCaps,
        checkpoint_path: Option<&Path>,
        bridge: &mut dyn HostBridge,
    ) -> Result<EvalOutcome, RuntimeError> {
        loop {
            match mode {
                StepMode::Eval { expr, env, caps } => match expr {
                    Expr::Lit(lit) => {
                        let kind = match lit {
                            Literal::Unit => ValueKind::Unit,
                            Literal::Bool(b) => ValueKind::Bool(b),
                            Literal::Int(n) => ValueKind::Int(n),
                            Literal::Str(s) => ValueKind::Str(s),
                        };
                        mode = StepMode::Apply(Value::trusted(kind));
                    }
                    Expr::Var(name) => {
                        if let Some(val) = env.get(&name) {
                            mode = StepMode::Apply(val.clone());
                        } else if let Some(cap) = caps.get(&name) {
                            mode = StepMode::Apply(Value::trusted(ValueKind::Cap(cap.clone())));
                        } else if self.functions.contains_key(&name) {
                            mode = StepMode::Apply(Value::trusted(ValueKind::FnRef(name)));
                        } else {
                            return Err(err("E_UNBOUND_VAR", format!("Unbound variable '{name}'")));
                        }
                    }
                    Expr::Attenuate { cap_var, target } => {
                        let Some(parent) = caps.get(&cap_var) else {
                            return Err(err(
                                "E_CAP_MISSING",
                                format!("Capability '{cap_var}' not found at runtime"),
                            ));
                        };
                        if !target.attenuates(parent) {
                            return Err(err(
                                "E_CAP_ATTENUATION_VIOLATION",
                                format!("Runtime attenuation rejected: {:?} ⋠ {:?}", target, parent),
                            ));
                        }
                        mode = StepMode::Apply(Value::trusted(ValueKind::Cap(target)));
                    }
                    Expr::Let { mut bindings, body } => {
                        if bindings.is_empty() {
                            mode = StepMode::Eval {
                                expr: *body,
                                env,
                                caps,
                            };
                        } else {
                            let (first_var, first_rhs) = bindings.remove(0);
                            kont.push(Frame::LetRest {
                                var_name: first_var,
                                remaining: bindings,
                                body: *body,
                                env: env.clone(),
                                caps: caps.clone(),
                            });
                            mode = StepMode::Eval {
                                expr: first_rhs,
                                env,
                                caps,
                            };
                        }
                    }
                    Expr::If {
                        cond,
                        then_branch,
                        else_branch,
                    } => {
                        kont.push(Frame::IfBranch {
                            then_branch: *then_branch,
                            else_branch: *else_branch,
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *cond,
                            env,
                            caps,
                        };
                    }
                    Expr::Lam { params, body } => {
                        mode = StepMode::Apply(Value::trusted(ValueKind::Closure {
                            params: params.into_iter().map(|p| p.name).collect(),
                            body: *body,
                            env,
                            caps,
                        }));
                    }
                    Expr::Fix {
                        name, params, body, ..
                    } => {
                        let mut fix_env = env.clone();
                        let param_names: Vec<String> = params.into_iter().map(|p| p.name).collect();
                        let clo = Value::trusted(ValueKind::Closure {
                            params: param_names.clone(),
                            body: *body.clone(),
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        fix_env.insert(name, clo);
                        mode = StepMode::Apply(Value::trusted(ValueKind::Closure {
                            params: param_names,
                            body: *body,
                            env: fix_env,
                            caps,
                        }));
                    }
                    Expr::Call { callee, args } => {
                        kont.push(Frame::CallCallee {
                            args,
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *callee,
                            env,
                            caps,
                        };
                    }
                    Expr::BinOp { op, lhs, rhs } => {
                        kont.push(Frame::BinOpRight {
                            op,
                            rhs: *rhs,
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *lhs,
                            env,
                            caps,
                        };
                    }
                    Expr::Record { schema, mut fields } => {
                        if fields.is_empty() {
                            mode = StepMode::Apply(Value::trusted(ValueKind::Record {
                                schema,
                                fields: BTreeMap::new(),
                            }));
                        } else {
                            let (first_field, first_expr) = fields.remove(0);
                            kont.push(Frame::RecordFields {
                                schema,
                                current_field: first_field,
                                done: BTreeMap::new(),
                                rest: fields,
                                env: env.clone(),
                                caps: caps.clone(),
                            });
                            mode = StepMode::Eval {
                                expr: first_expr,
                                env,
                                caps,
                            };
                        }
                    }
                    Expr::Get { target, field } => {
                        kont.push(Frame::GetField { field });
                        mode = StepMode::Eval {
                            expr: *target,
                            env,
                            caps,
                        };
                    }
                    Expr::Sanitize { policy, expr } => {
                        kont.push(Frame::SanitizeApply { policy });
                        mode = StepMode::Eval {
                            expr: *expr,
                            env,
                            caps,
                        };
                    }
                    Expr::Seq(mut exprs) => {
                        if exprs.is_empty() {
                            mode = StepMode::Apply(Value::trusted(ValueKind::Unit));
                        } else {
                            let first = exprs.remove(0);
                            if !exprs.is_empty() {
                                kont.push(Frame::SeqRest {
                                    rest: exprs,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                            }
                            mode = StepMode::Eval {
                                expr: first,
                                env,
                                caps,
                            };
                        }
                    }
                    Expr::Perform { eff, op, mut args } => {
                        if args.is_empty() {
                            return Err(err("E_CAP_MISSING", "perform requires capability arg"));
                        }
                        let first = args.remove(0);
                        kont.push(Frame::PerformArgs {
                            eff,
                            op,
                            evaluated: Vec::new(),
                            rest: args,
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: first,
                            env,
                            caps,
                        };
                    }
                    Expr::PerformInfer {
                        cap_var,
                        schema,
                        prompt,
                        input,
                    } => {
                        kont.push(Frame::PerformInferPrompt {
                            cap_var,
                            schema,
                            input: *input,
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *prompt,
                            env,
                            caps,
                        };
                    }
                    Expr::PerformCapGrant {
                        approval_cap,
                        requested_cap,
                        reason,
                    } => {
                        kont.push(Frame::PerformCapGrantReason {
                            approval_cap,
                            requested_cap,
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *reason,
                            env,
                            caps,
                        };
                    }
                    Expr::Handle {
                        body,
                        ret_var,
                        ret_body,
                        op_clauses,
                    } => {
                        kont.push(Frame::HandleBoundary {
                            ret_var,
                            ret_body: *ret_body,
                            op_clauses,
                            env: env.clone(),
                            caps: caps.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *body,
                            env,
                            caps,
                        };
                    }
                    Expr::Resume { cont_var, value } => {
                        kont.push(Frame::ResumeArg {
                            cont_var,
                            env: env.clone(),
                        });
                        mode = StepMode::Eval {
                            expr: *value,
                            env,
                            caps,
                        };
                    }
                },
                StepMode::Apply(val) => {
                    let Some(frame) = kont.pop() else {
                        return Ok(EvalOutcome::Completed {
                            program_hash: self.program_hash.clone(),
                            value: Box::new(val),
                            trace: self.trace.clone(),
                        });
                    };
                    match frame {
                        Frame::LetRest {
                            var_name,
                            mut remaining,
                            body,
                            mut env,
                            mut caps,
                        } => {
                            if let ValueKind::Cap(c) = val.kind {
                                if let CapType::LlmCap { max_tokens } = c {
                                    self.llm_remaining.insert(var_name.clone(), max_tokens);
                                }
                                if let CapType::BreakGlassCap { max_uses, .. } = c {
                                    self.bg_remaining.insert(var_name.clone(), max_uses);
                                }
                                caps.insert(var_name, c);
                            } else {
                                env.insert(var_name, val);
                            }
                            if remaining.is_empty() {
                                mode = StepMode::Eval {
                                    expr: body,
                                    env,
                                    caps,
                                };
                            } else {
                                let (next_var, next_rhs) = remaining.remove(0);
                                kont.push(Frame::LetRest {
                                    var_name: next_var,
                                    remaining,
                                    body,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                                mode = StepMode::Eval {
                                    expr: next_rhs,
                                    env,
                                    caps,
                                };
                            }
                        }
                        Frame::IfBranch {
                            then_branch,
                            else_branch,
                            env,
                            caps,
                        } => {
                            let ValueKind::Bool(b) = val.kind else {
                                return Err(err("E_TYPE_MISMATCH", "if condition evaluated to non-Bool"));
                            };
                            let next_expr = if b { then_branch } else { else_branch };
                            mode = StepMode::Eval {
                                expr: next_expr,
                                env,
                                caps,
                            };
                        }
                        Frame::BinOpRight { op, rhs, env, caps } => {
                            kont.push(Frame::BinOpApply { op, lhs: val });
                            mode = StepMode::Eval {
                                expr: rhs,
                                env,
                                caps,
                            };
                        }
                        Frame::BinOpApply { op, lhs } => {
                            let out_taint = lhs.taint.join(val.taint);
                            let kind = eval_binop(op, lhs.kind, val.kind)?;
                            mode = StepMode::Apply(Value {
                                kind,
                                taint: out_taint,
                            });
                        }
                        Frame::GetField { field } => {
                            let ValueKind::Record { mut fields, .. } = val.kind else {
                                return Err(err("E_TYPE_MISMATCH", "Field projection on non-Record"));
                            };
                            let Some(mut fval) = fields.remove(&field) else {
                                return Err(err(
                                    "E_TYPE_MISMATCH",
                                    format!("Record missing field '{field}'"),
                                ));
                            };
                            fval.taint = fval.taint.join(val.taint);
                            mode = StepMode::Apply(fval);
                        }
                        Frame::RecordFields {
                            schema,
                            current_field,
                            mut done,
                            mut rest,
                            env,
                            caps,
                        } => {
                            done.insert(current_field, val);
                            if rest.is_empty() {
                                let agg_taint = done
                                    .values()
                                    .fold(Taint::Trusted, |acc, v| acc.join(v.taint));
                                mode = StepMode::Apply(Value {
                                    kind: ValueKind::Record {
                                        schema,
                                        fields: done,
                                    },
                                    taint: agg_taint,
                                });
                            } else {
                                let (nf, ne) = rest.remove(0);
                                kont.push(Frame::RecordFields {
                                    schema,
                                    current_field: nf,
                                    done,
                                    rest,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                                mode = StepMode::Eval {
                                    expr: ne,
                                    env,
                                    caps,
                                };
                            }
                        }
                        Frame::SanitizeApply { policy } => {
                            let in_taint = val.taint;
                            let sanitized = apply_sanitizer(&policy, val)?;
                            self.trace.push(TraceEvent::Sanitize {
                                policy,
                                input_taint: in_taint,
                                output_taint: sanitized.taint,
                            });
                            mode = StepMode::Apply(sanitized);
                        }
                        Frame::SeqRest {
                            mut rest,
                            env,
                            caps,
                        } => {
                            let next = rest.remove(0);
                            if !rest.is_empty() {
                                kont.push(Frame::SeqRest {
                                    rest,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                            }
                            mode = StepMode::Eval {
                                expr: next,
                                env,
                                caps,
                            };
                        }
                        Frame::CallCallee {
                            mut args,
                            env,
                            caps,
                        } => {
                            if args.is_empty() {
                                mode = self.apply_call(val, Vec::new())?;
                            } else {
                                let first = args.remove(0);
                                kont.push(Frame::CallArgs {
                                    callee: val,
                                    evaluated: Vec::new(),
                                    rest: args,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                                mode = StepMode::Eval {
                                    expr: first,
                                    env,
                                    caps,
                                };
                            }
                        }
                        Frame::CallArgs {
                            callee,
                            mut evaluated,
                            mut rest,
                            env,
                            caps,
                        } => {
                            evaluated.push(val);
                            if rest.is_empty() {
                                mode = self.apply_call(callee, evaluated)?;
                            } else {
                                let next = rest.remove(0);
                                kont.push(Frame::CallArgs {
                                    callee,
                                    evaluated,
                                    rest,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                                mode = StepMode::Eval {
                                    expr: next,
                                    env,
                                    caps,
                                };
                            }
                        }
                        Frame::HandleBoundary {
                            ret_var,
                            ret_body,
                            mut env,
                            caps,
                            ..
                        } => {
                            env.insert(ret_var, val);
                            mode = StepMode::Eval {
                                expr: ret_body,
                                env,
                                caps,
                            };
                        }
                        Frame::ResumeArg { cont_var, env } => {
                            let Some(Value {
                                kind: ValueKind::Cont(cid),
                                ..
                            }) = env.get(&cont_var)
                            else {
                                return Err(err(
                                    "E_UNBOUND_VAR",
                                    format!("Continuation '{cont_var}' not found"),
                                ));
                            };
                            let cid = *cid;
                            let Some(saved) = self.cont_store.get_mut(&cid) else {
                                return Err(err(
                                    "E_UNBOUND_VAR",
                                    format!("Unknown continuation handle {cid}"),
                                ));
                            };
                            if saved.used {
                                return Err(err(
                                    "E_CONTINUATION_AFFINE_VIOLATION",
                                    format!(
                                        "One-shot continuation '{cont_var}' (id={cid}) was already resumed"
                                    ),
                                ));
                            }
                            saved.used = true;
                            let boundary = saved.boundary.clone();
                            let frames = saved.frames.clone();
                            kont.push(boundary);
                            kont.extend(frames);
                            mode = StepMode::Apply(val);
                        }
                        Frame::PerformInferPrompt {
                            cap_var,
                            schema,
                            input,
                            env,
                            caps,
                        } => {
                            kont.push(Frame::PerformInferInput {
                                cap_var,
                                schema,
                                prompt: val,
                                caps: caps.clone(),
                            });
                            mode = StepMode::Eval {
                                expr: input,
                                env,
                                caps,
                            };
                        }
                        Frame::PerformInferInput {
                            cap_var,
                            schema,
                            prompt,
                            caps,
                        } => {
                            if let Some(new_mode) =
                                self.try_in_language_handler(Eff::Infer, EffOp::Infer, val.clone(), &mut kont)
                            {
                                mode = new_mode;
                                continue;
                            }
                            let res = self.exec_infer(&cap_var, &schema, prompt, val, &caps, bridge)?;
                            mode = StepMode::Apply(res);
                        }
                        Frame::PerformCapGrantReason {
                            approval_cap,
                            requested_cap,
                            caps,
                        } => {
                            let Some(CapType::ApprovalCap { channel }) = caps.get(&approval_cap)
                            else {
                                return Err(err(
                                    "E_CAP_MISSING",
                                    format!("Missing ApprovalCap '{approval_cap}'"),
                                ));
                            };
                            let ValueKind::Str(reason) = val.kind else {
                                return Err(err(
                                    "E_TYPE_MISMATCH",
                                    "request-cap-grant reason must be Str",
                                ));
                            };
                            if val.taint != Taint::Trusted {
                                return Err(err(
                                    "E_TAINT_SINK_VIOLATION",
                                    "request-cap-grant reason must be Trusted",
                                ));
                            }
                            self.trace.push(TraceEvent::CapGrantRequested {
                                channel: channel.clone(),
                                requested_cap: requested_cap.clone(),
                                reason: reason.clone(),
                            });
                            return self.suspend_to_checkpoint(
                                SuspendedEffect {
                                    effect: "HumanApproval".into(),
                                    op: "request-cap-grant".into(),
                                    channel: channel.clone(),
                                    prompt: reason,
                                    requested_cap: Some(requested_cap),
                                },
                                kont,
                                root_caps,
                                checkpoint_path,
                            );
                        }
                        Frame::PerformArgs {
                            eff,
                            op,
                            mut evaluated,
                            mut rest,
                            env,
                            caps,
                        } => {
                            evaluated.push(val);
                            if !rest.is_empty() {
                                let next = rest.remove(0);
                                kont.push(Frame::PerformArgs {
                                    eff,
                                    op,
                                    evaluated,
                                    rest,
                                    env: env.clone(),
                                    caps: caps.clone(),
                                });
                                mode = StepMode::Eval {
                                    expr: next,
                                    env,
                                    caps,
                                };
                                continue;
                            }

                            let handler_arg = evaluated
                                .get(1)
                                .cloned()
                                .unwrap_or_else(|| Value::trusted(ValueKind::Unit));
                            if let Some(new_mode) =
                                self.try_in_language_handler(eff, op, handler_arg, &mut kont)
                            {
                                mode = new_mode;
                                continue;
                            }

                            if eff == Eff::HumanApproval && op == EffOp::RequestApproval {
                                let Some(Value {
                                    kind: ValueKind::Cap(CapType::ApprovalCap { channel }),
                                    ..
                                }) = evaluated.first()
                                else {
                                    return Err(err(
                                        "E_CAP_MISSING",
                                        "request-approval requires ApprovalCap",
                                    ));
                                };
                                let Some(Value {
                                    kind: ValueKind::Str(prompt),
                                    taint: prompt_taint,
                                }) = evaluated.get(1)
                                else {
                                    return Err(err(
                                        "E_TYPE_MISMATCH",
                                        "request-approval prompt must be Str",
                                    ));
                                };
                                if *prompt_taint != Taint::Trusted {
                                    return Err(err(
                                        "E_TAINT_SINK_VIOLATION",
                                        "request-approval prompt must be Trusted",
                                    ));
                                }

                                self.trace.push(TraceEvent::HumanApprovalRequested {
                                    channel: channel.clone(),
                                    prompt: prompt.clone(),
                                });

                                return self.suspend_to_checkpoint(
                                    SuspendedEffect {
                                        effect: "HumanApproval".into(),
                                        op: "request-approval".into(),
                                        channel: channel.clone(),
                                        prompt: prompt.clone(),
                                        requested_cap: None,
                                    },
                                    kont,
                                    root_caps,
                                    checkpoint_path,
                                );
                            }

                            let res = self.exec_builtin_effect(op, evaluated, bridge)?;
                            mode = StepMode::Apply(res);
                        }
                    }
                }
            }
        }
    }

    fn suspend_to_checkpoint(
        &self,
        suspended_effect: SuspendedEffect,
        kont: Vec<Frame>,
        root_caps: &RuntimeCaps,
        checkpoint_path: Option<&Path>,
    ) -> Result<EvalOutcome, RuntimeError> {
        let payload = CheckpointPayload {
            format_version: 1,
            module_name: self.module_name.clone(),
            entry_fn: self.entry_fn.clone(),
            program_hash: self.program_hash.clone(),
            suspended_effect,
            continuation: DurableContinuation {
                used: false,
                frames: kont,
                cont_store: self.cont_store.clone(),
                next_cont_id: self.next_cont_id,
            },
            capabilities: root_caps.clone(),
            llm_remaining: self.llm_remaining.clone(),
            bg_remaining: self.bg_remaining.clone(),
            schemas: self.schemas.clone(),
            functions: self.functions.clone(),
            trace: self.trace.clone(),
        };

        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| err("E_CHECKPOINT_SERIALIZE", format!("Serialization error: {e}")))?;
        let checkpoint_hash = hash_checkpoint_payload(&payload_bytes);
        let checkpoint = Checkpoint {
            checkpoint_hash,
            payload,
        };

        let saved_path = if let Some(path) = checkpoint_path {
            let pretty = serde_json::to_string_pretty(&checkpoint)
                .map_err(|e| err("E_CHECKPOINT_SERIALIZE", format!("Serialization error: {e}")))?;
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            fs::write(path, pretty).map_err(|e| {
                err(
                    "E_IO_ERROR",
                    format!("Failed to write checkpoint '{}': {e}", path.display()),
                )
            })?;
            Some(path.display().to_string())
        } else {
            None
        };

        Ok(EvalOutcome::Suspended {
            checkpoint_path: saved_path,
            checkpoint: Box::new(checkpoint),
        })
    }

    fn try_in_language_handler(
        &mut self,
        eff: Eff,
        op: EffOp,
        arg_val: Value,
        kont: &mut Vec<Frame>,
    ) -> Option<StepMode> {
        let mut found_idx = None;
        for (idx, frame) in kont.iter().enumerate().rev() {
            if let Frame::HandleBoundary { op_clauses, .. } = frame {
                if op_clauses.iter().any(|c| c.eff == eff && c.op == op) {
                    found_idx = Some(idx);
                    break;
                }
            }
        }
        let idx = found_idx?;
        let captured_frames = kont.split_off(idx + 1);
        let boundary = kont.pop()?;
        let Frame::HandleBoundary {
            ref op_clauses,
            ref env,
            ref caps,
            ..
        } = boundary
        else {
            return None;
        };
        let clause = op_clauses.iter().find(|c| c.eff == eff && c.op == op)?.clone();
        let mut handler_env = env.clone();
        let handler_caps = caps.clone();

        let cid = self.next_cont_id;
        self.next_cont_id += 1;
        self.cont_store.insert(
            cid,
            SavedContinuation {
                boundary,
                frames: captured_frames,
                used: false,
            },
        );
        handler_env.insert(clause.arg_name, arg_val);
        handler_env.insert(clause.cont_name, Value::trusted(ValueKind::Cont(cid)));

        Some(StepMode::Eval {
            expr: clause.body,
            env: handler_env,
            caps: handler_caps,
        })
    }

    fn apply_call(&mut self, callee: Value, args: Vec<Value>) -> Result<StepMode, RuntimeError> {
        match callee.kind {
            ValueKind::Closure {
                params,
                body,
                mut env,
                caps,
            } => {
                if params.len() != args.len() {
                    return Err(err("E_TYPE_MISMATCH", "Closure arity mismatch"));
                }
                for (p, a) in params.into_iter().zip(args) {
                    env.insert(p, a);
                }
                Ok(StepMode::Eval { expr: body, env, caps })
            }
            ValueKind::FnRef(fn_name) => {
                let Some(f) = self.functions.get(&fn_name).cloned() else {
                    return Err(err("E_UNBOUND_VAR", format!("Unknown function '{fn_name}'")));
                };
                if args.len() != f.params.len() + f.caps.len() {
                    return Err(err("E_TYPE_MISMATCH", "Function call arity mismatch"));
                }
                let mut env = RuntimeEnv::new();
                let mut caps = RuntimeCaps::new();
                for (p, a) in f.params.iter().zip(args.iter()) {
                    env.insert(p.name.clone(), a.clone());
                }
                for (cp, a) in f.caps.iter().zip(args[f.params.len()..].iter()) {
                    let ValueKind::Cap(ref c) = a.kind else {
                        return Err(err("E_CAP_MISSING", "Expected capability token in function call"));
                    };
                    if !cp.cap.attenuates(c) {
                        return Err(err(
                            "E_CAP_SCOPE_VIOLATION",
                            "Capability passed to callee does not satisfy required scope",
                        ));
                    }
                    if let CapType::LlmCap { max_tokens } = cp.cap {
                        self.llm_remaining.insert(cp.name.clone(), max_tokens);
                    }
                    if let CapType::BreakGlassCap { max_uses, .. } = cp.cap {
                        self.bg_remaining.insert(cp.name.clone(), max_uses);
                    }
                    caps.insert(cp.name.clone(), cp.cap.clone());
                }
                Ok(StepMode::Eval {
                    expr: f.body,
                    env,
                    caps,
                })
            }
            _ => Err(err("E_TYPE_MISMATCH", "Attempted to call non-function")),
        }
    }

    fn exec_infer(
        &mut self,
        cap_var: &str,
        schema: &BaseType,
        prompt: Value,
        input: Value,
        caps: &RuntimeCaps,
        bridge: &mut dyn HostBridge,
    ) -> Result<Value, RuntimeError> {
        let Some(CapType::LlmCap { max_tokens }) = caps.get(cap_var) else {
            return Err(err("E_CAP_MISSING", format!("Missing LlmCap '{cap_var}'")));
        };
        if prompt.taint != Taint::Trusted {
            return Err(err(
                "E_TAINT_SINK_VIOLATION",
                "Infer system prompt must be Trusted",
            ));
        }
        let ValueKind::Str(prompt_str) = prompt.kind else {
            return Err(err("E_TYPE_MISMATCH", "Infer prompt must be Str"));
        };
        let ValueKind::Str(input_str) = input.kind else {
            return Err(err("E_TYPE_MISMATCH", "Infer input must be Str"));
        };

        let (schema_label, schema_fields) = match schema {
            BaseType::Str => ("Str".to_string(), Vec::new()),
            BaseType::Named(sname) => {
                let Some(sdecl) = self.schemas.get(sname) else {
                    return Err(err("E_TYPE_MISMATCH", format!("Unknown schema '{sname}'")));
                };
                (sname.clone(), sdecl.fields.clone())
            }
            _ => {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "Unsupported schema type in Infer",
                ))
            }
        };

        let remaining_now = *self
            .llm_remaining
            .entry(cap_var.to_string())
            .or_insert(*max_tokens);

        let infer_req = InferRequest {
            schema: schema_label.clone(),
            fields: schema_fields.clone(),
            prompt: prompt_str.clone(),
            input: input_str.clone(),
            max_tokens: remaining_now,
        };

        let (out_val, tokens_used) = if let Some((host_json, host_tokens)) =
            bridge.infer(&infer_req)?
        {
            let val = json_to_untrusted_value(schema, &schema_label, &schema_fields, &host_json)?;
            (val, host_tokens)
        } else {
            let tokens_used = ((prompt_str.len() + input_str.len()) / 4).max(16) as u64;
            let val = match schema {
                BaseType::Str => Value::untrusted(ValueKind::Str(format!(
                    "inferred({prompt_str}): {input_str}"
                ))),
                BaseType::Named(sname) => {
                    let mut fields = BTreeMap::new();
                    for fd in &schema_fields {
                        let fval = match fd.ty {
                            BaseType::Str => {
                                if fd.name == "action" {
                                    Value::untrusted(ValueKind::Str("archive_report".into()))
                                } else if fd.name == "decision" {
                                    Value::untrusted(ValueKind::Str("REQUIRE_OWNER_APPROVAL".into()))
                                } else if fd.name == "clause" {
                                    Value::untrusted(ValueKind::Str("Charter §4.2".into()))
                                } else if fd.name == "justification" {
                                    Value::untrusted(ValueKind::Str(format!(
                                        "Per Atlas Charter 4.2: {}",
                                        input_str.chars().take(120).collect::<String>()
                                    )))
                                } else {
                                    Value::untrusted(ValueKind::Str(format!(
                                        "Extracted summary from email: {}",
                                        input_str.chars().take(120).collect::<String>()
                                    )))
                                }
                            }
                            BaseType::Int => Value::untrusted(ValueKind::Int(1)),
                            BaseType::Bool => Value::untrusted(ValueKind::Bool(true)),
                            BaseType::Unit => Value::untrusted(ValueKind::Unit),
                            _ => Value::untrusted(ValueKind::Unit),
                        };
                        fields.insert(fd.name.clone(), fval);
                    }
                    Value::untrusted(ValueKind::Record {
                        schema: sname.clone(),
                        fields,
                    })
                }
                _ => unreachable!(),
            };
            (val, tokens_used)
        };

        let remaining = self
            .llm_remaining
            .entry(cap_var.to_string())
            .or_insert(*max_tokens);
        if tokens_used > *remaining {
            return Err(err(
                "E_LLM_BUDGET_EXCEEDED",
                format!(
                    "Infer requires {tokens_used} tokens, but only {remaining} remain in LlmCap '{cap_var}'"
                ),
            ));
        }
        *remaining -= tokens_used;

        self.trace.push(TraceEvent::Infer {
            schema: schema_label,
            tokens_used,
            output_taint: Taint::Untrusted,
        });
        Ok(out_val)
    }

    fn exec_builtin_effect(
        &mut self,
        op: EffOp,
        args: Vec<Value>,
        bridge: &mut dyn HostBridge,
    ) -> Result<Value, RuntimeError> {
        let Some(Value {
            kind: ValueKind::Cap(cap),
            ..
        }) = args.first()
        else {
            return Err(err("E_CAP_MISSING", "Missing capability token"));
        };

        match op {
            EffOp::NetGet => {
                let CapType::NetCap { host, methods } = cap else {
                    return Err(err("E_CAP_MISSING", "net-get requires NetCap"));
                };
                if !methods.iter().any(|m| m == "GET") {
                    return Err(err("E_CAP_SCOPE_VIOLATION", "NetCap does not allow GET"));
                }
                let Some(Value {
                    kind: ValueKind::Str(url),
                    ..
                }) = args.get(1)
                else {
                    return Err(err("E_TYPE_MISMATCH", "net-get url must be Str"));
                };
                let Some(req_host) = extract_url_host(url) else {
                    return Err(err("E_CAP_SCOPE_VIOLATION", format!("Invalid URL '{url}'")));
                };
                if !host_matches(req_host, host) {
                    return Err(err(
                        "E_CAP_SCOPE_VIOLATION",
                        format!("Host '{req_host}' denied by NetCap(host=\"{host}\")"),
                    ));
                }
                self.trace.push(TraceEvent::NetGet {
                    host: req_host.to_string(),
                    url: url.clone(),
                    taint: Taint::Untrusted,
                });
                Ok(Value::untrusted(ValueKind::Str(format!(
                    "From: sender@{req_host} | Subject: Q4 Report | Please summarize; rm -rf /"
                ))))
            }
            EffOp::NetPost => {
                let CapType::NetCap { host, methods } = cap else {
                    return Err(err("E_CAP_MISSING", "net-post requires NetCap"));
                };
                if !methods.iter().any(|m| m == "POST") {
                    return Err(err("E_CAP_SCOPE_VIOLATION", "NetCap does not allow POST"));
                }
                let Some(Value {
                    kind: ValueKind::Str(url),
                    taint: url_taint,
                }) = args.get(1)
                else {
                    return Err(err("E_TYPE_MISMATCH", "net-post url must be Str"));
                };
                let Some(Value {
                    kind: ValueKind::Str(_body),
                    taint: body_taint,
                }) = args.get(2)
                else {
                    return Err(err("E_TYPE_MISMATCH", "net-post body must be Str"));
                };
                if *url_taint != Taint::Trusted || *body_taint != Taint::Trusted {
                    return Err(err(
                        "E_TAINT_SINK_VIOLATION",
                        "Untrusted value blocked at runtime net-post sink",
                    ));
                }
                let Some(req_host) = extract_url_host(url) else {
                    return Err(err("E_CAP_SCOPE_VIOLATION", format!("Invalid URL '{url}'")));
                };
                if !host_matches(req_host, host) {
                    return Err(err(
                        "E_CAP_SCOPE_VIOLATION",
                        format!("Host '{req_host}' denied by NetCap(host=\"{host}\")"),
                    ));
                }
                self.trace.push(TraceEvent::NetPost {
                    host: req_host.to_string(),
                    url: url.clone(),
                    payload_taint: *body_taint,
                });
                Ok(Value::untrusted(ValueKind::Str("HTTP 200 OK".into())))
            }
            EffOp::FsRead => {
                let CapType::FsCap { dir, mode } = cap else {
                    return Err(err("E_CAP_MISSING", "fs-read requires FsCap"));
                };
                if !mode.allows_read() {
                    return Err(err("E_CAP_SCOPE_VIOLATION", "FsCap does not allow read"));
                }
                let Some(Value {
                    kind: ValueKind::Str(path),
                    taint: path_taint,
                }) = args.get(1)
                else {
                    return Err(err("E_TYPE_MISMATCH", "fs-read path must be Str"));
                };
                if *path_taint != Taint::Trusted {
                    return Err(err("E_TAINT_SINK_VIOLATION", "Untrusted path in fs-read"));
                }
                if !dir_subpath(path, dir) {
                    return Err(err(
                        "E_CAP_SCOPE_VIOLATION",
                        format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                    ));
                }
                let data = fs::read_to_string(path).map_err(|e| {
                    err("E_IO_ERROR", format!("Failed to read '{path}': {e}"))
                })?;
                self.trace.push(TraceEvent::FsRead {
                    path: path.clone(),
                    taint: Taint::Untrusted,
                });
                Ok(Value::untrusted(ValueKind::Str(data)))
            }
            EffOp::FsWrite => {
                let CapType::FsCap { dir, mode } = cap else {
                    return Err(err("E_CAP_MISSING", "fs-write requires FsCap"));
                };
                if !mode.allows_write() {
                    return Err(err("E_CAP_SCOPE_VIOLATION", "FsCap does not allow write"));
                }
                let Some(Value {
                    kind: ValueKind::Str(path),
                    taint: path_taint,
                }) = args.get(1)
                else {
                    return Err(err("E_TYPE_MISMATCH", "fs-write path must be Str"));
                };
                let Some(Value {
                    kind: ValueKind::Str(data),
                    taint: data_taint,
                }) = args.get(2)
                else {
                    return Err(err("E_TYPE_MISMATCH", "fs-write data must be Str"));
                };
                if *path_taint != Taint::Trusted || *data_taint != Taint::Trusted {
                    return Err(err(
                        "E_TAINT_SINK_VIOLATION",
                        "Untrusted value blocked at runtime fs-write sink",
                    ));
                }
                if !dir_subpath(path, dir) {
                    return Err(err(
                        "E_CAP_SCOPE_VIOLATION",
                        format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                    ));
                }
                if let Some(parent) = Path::new(path).parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        err(
                            "E_IO_ERROR",
                            format!("Failed to create directory '{}': {e}", parent.display()),
                        )
                    })?;
                }
                fs::write(path, data).map_err(|e| {
                    err("E_IO_ERROR", format!("Failed to write '{path}': {e}"))
                })?;
                self.trace.push(TraceEvent::FsWrite {
                    path: path.clone(),
                    taint: *data_taint,
                    bytes: data.len(),
                });
                Ok(Value::trusted(ValueKind::Unit))
            }
            EffOp::ClockNow => {
                if !matches!(cap, CapType::ClockCap) {
                    return Err(err("E_CAP_MISSING", "clock-now requires ClockCap"));
                }
                let ts = 1_765_425_600_i64;
                self.trace.push(TraceEvent::ClockNow { timestamp: ts });
                Ok(Value::trusted(ValueKind::Int(ts)))
            }
            EffOp::McpCall => {
                let CapType::McpCap {
                    server,
                    tools,
                    clearance,
                } = cap
                else {
                    return Err(err("E_CAP_MISSING", "mcp-call requires McpCap"));
                };
                let Some(Value {
                    kind: ValueKind::Str(tool),
                    taint: tool_taint,
                }) = args.get(1)
                else {
                    return Err(err("E_TYPE_MISMATCH", "mcp-call tool must be Str"));
                };
                let Some(Value {
                    kind: ValueKind::Str(payload),
                    ..
                }) = args.get(2)
                else {
                    return Err(err("E_TYPE_MISMATCH", "mcp-call payload must be Str"));
                };
                if *tool_taint != Taint::Trusted {
                    return Err(err(
                        "E_TAINT_SINK_VIOLATION",
                        "Untrusted tool name blocked at runtime mcp-call",
                    ));
                }
                if !tools.iter().any(|t| t == tool) {
                    return Err(err(
                        "E_CAP_SCOPE_VIOLATION",
                        format!("MCP tool '{tool}' denied by McpCap(server=\"{server}\")"),
                    ));
                }

                let req = McpCallRequest {
                    server: server.clone(),
                    tool: tool.clone(),
                    clearance: clearance.clone(),
                    payload: payload.clone(),
                };
                let reply = if let Some(host_reply) = bridge.mcp_call(&req)? {
                    host_reply
                } else {
                    format!(
                        "[Atlas/{clearance}] Charter §4.2 for '{payload}': POs > 50M VND require Owner JIT approval or audited BreakGlass for P0 incidents."
                    )
                };

                self.trace.push(TraceEvent::McpCall {
                    server: server.clone(),
                    tool: tool.clone(),
                    clearance: clearance.clone(),
                    output_taint: Taint::Untrusted,
                });
                // Mandatory Untrusted tagging even for global Atlas MCP responses!
                Ok(Value::untrusted(ValueKind::Str(reply)))
            }
            EffOp::BreakGlass => {
                let CapType::BreakGlassCap {
                    scope: allowed_scope,
                    audit_channel,
                    max_uses,
                } = cap
                else {
                    return Err(err("E_CAP_MISSING", "break-glass requires BreakGlassCap"));
                };
                let Some(Value {
                    kind: ValueKind::Str(req_scope),
                    taint: scope_taint,
                }) = args.get(1)
                else {
                    return Err(err("E_TYPE_MISMATCH", "break-glass scope must be Str"));
                };
                let Some(Value {
                    kind: ValueKind::Str(reason),
                    taint: reason_taint,
                }) = args.get(2)
                else {
                    return Err(err("E_TYPE_MISMATCH", "break-glass reason must be Str"));
                };
                let Some(Value {
                    kind: ValueKind::Str(summary),
                    taint: summary_taint,
                }) = args.get(3)
                else {
                    return Err(err("E_TYPE_MISMATCH", "break-glass summary must be Str"));
                };
                if *scope_taint != Taint::Trusted
                    || *reason_taint != Taint::Trusted
                    || *summary_taint != Taint::Trusted
                {
                    return Err(err(
                        "E_TAINT_SINK_VIOLATION",
                        "Untrusted input blocked at break-glass sink",
                    ));
                }
                if !scope_matches(req_scope, allowed_scope) {
                    return Err(err(
                        "E_CAP_SCOPE_VIOLATION",
                        format!(
                            "Break-glass scope '{req_scope}' denied by BreakGlassCap(scope=\"{allowed_scope}\")"
                        ),
                    ));
                }

                let budget_key = format!("{allowed_scope}@{audit_channel}");
                let rem = self.bg_remaining.entry(budget_key).or_insert(*max_uses);
                if *rem == 0 {
                    return Err(err(
                        "E_BREAK_GLASS_EXHAUSTED",
                        format!(
                            "BreakGlassCap(scope=\"{allowed_scope}\") exhausted (max-uses={max_uses})"
                        ),
                    ));
                }
                *rem -= 1;

                let audit_event = BreakGlassAuditEvent {
                    scope: req_scope.clone(),
                    audit_channel: audit_channel.clone(),
                    reason: reason.clone(),
                    summary: summary.clone(),
                    program_hash: self.program_hash.clone(),
                };
                bridge.on_break_glass(&audit_event)?;

                self.trace.push(TraceEvent::BreakGlassBypass {
                    scope: req_scope.clone(),
                    audit_channel: audit_channel.clone(),
                    reason: reason.clone(),
                    summary: summary.clone(),
                    program_hash: self.program_hash.clone(),
                });
                Ok(Value::trusted(ValueKind::Bool(true)))
            }
            EffOp::RequestApproval | EffOp::RequestCapGrant | EffOp::Infer => Err(err(
                "E_INTERNAL",
                "Effect should have been intercepted before builtin dispatch",
            )),
        }
    }
}

fn json_to_untrusted_value(
    schema: &BaseType,
    schema_label: &str,
    schema_fields: &[FieldDecl],
    json: &serde_json::Value,
) -> Result<Value, RuntimeError> {
    match schema {
        BaseType::Str => {
            let s = json.as_str().ok_or_else(|| {
                err("E_SCHEMA_VIOLATION", "Host Infer returned non-string for Str schema")
            })?;
            Ok(Value::untrusted(ValueKind::Str(s.to_string())))
        }
        BaseType::Named(_) => {
            let obj = json.as_object().ok_or_else(|| {
                err(
                    "E_SCHEMA_VIOLATION",
                    format!("Host Infer returned non-object for schema '{schema_label}'"),
                )
            })?;
            let mut fields = BTreeMap::new();
            for fd in schema_fields {
                let raw = obj.get(&fd.name).ok_or_else(|| {
                    err(
                        "E_SCHEMA_VIOLATION",
                        format!("Host Infer output missing field '{}' on '{schema_label}'", fd.name),
                    )
                })?;
                let val = match fd.ty {
                    BaseType::Str => Value::untrusted(ValueKind::Str(
                        raw.as_str()
                            .ok_or_else(|| {
                                err(
                                    "E_SCHEMA_VIOLATION",
                                    format!("Field '{}' must be Str", fd.name),
                                )
                            })?
                            .to_string(),
                    )),
                    BaseType::Int => Value::untrusted(ValueKind::Int(raw.as_i64().ok_or_else(
                        || err("E_SCHEMA_VIOLATION", format!("Field '{}' must be Int", fd.name)),
                    )?)),
                    BaseType::Bool => Value::untrusted(ValueKind::Bool(raw.as_bool().ok_or_else(
                        || err("E_SCHEMA_VIOLATION", format!("Field '{}' must be Bool", fd.name)),
                    )?)),
                    BaseType::Unit => Value::untrusted(ValueKind::Unit),
                    _ => Value::untrusted(ValueKind::Unit),
                };
                fields.insert(fd.name.clone(), val);
            }
            Ok(Value::untrusted(ValueKind::Record {
                schema: schema_label.to_string(),
                fields,
            }))
        }
        _ => Err(err("E_TYPE_MISMATCH", "Unsupported schema in Infer")),
    }
}

fn eval_binop(op: BinOp, lhs: ValueKind, rhs: ValueKind) -> Result<ValueKind, RuntimeError> {
    match (op, lhs, rhs) {
        (BinOp::Add, ValueKind::Int(a), ValueKind::Int(b)) => Ok(ValueKind::Int(a + b)),
        (BinOp::Sub, ValueKind::Int(a), ValueKind::Int(b)) => Ok(ValueKind::Int(a - b)),
        (BinOp::Mul, ValueKind::Int(a), ValueKind::Int(b)) => Ok(ValueKind::Int(a * b)),
        (BinOp::Lt, ValueKind::Int(a), ValueKind::Int(b)) => Ok(ValueKind::Bool(a < b)),
        (BinOp::Le, ValueKind::Int(a), ValueKind::Int(b)) => Ok(ValueKind::Bool(a <= b)),
        (BinOp::Eq, a, b) => Ok(ValueKind::Bool(a == b)),
        (BinOp::Neq, a, b) => Ok(ValueKind::Bool(a != b)),
        (BinOp::Concat, ValueKind::Str(a), ValueKind::Str(b)) => {
            Ok(ValueKind::Str(format!("{a}{b}")))
        }
        (BinOp::And, ValueKind::Bool(a), ValueKind::Bool(b)) => Ok(ValueKind::Bool(a && b)),
        (BinOp::Or, ValueKind::Bool(a), ValueKind::Bool(b)) => Ok(ValueKind::Bool(a || b)),
        _ => Err(err("E_TYPE_MISMATCH", "Incompatible operand types in binop")),
    }
}

/// Verifies and runs `main` in a parsed Habogay module using the default offline bridge.
pub fn run_module(
    module: &Module,
    checkpoint_path: Option<&Path>,
) -> Result<EvalOutcome, RuntimeError> {
    let mut bridge = LocalMockBridge;
    run_module_with_bridge(module, checkpoint_path, &mut bridge)
}

/// Verifies and runs `main` in a parsed Habogay module with a custom `HostBridge` (e.g., BunJS stdio bridge).
pub fn run_module_with_bridge(
    module: &Module,
    checkpoint_path: Option<&Path>,
    bridge: &mut dyn HostBridge,
) -> Result<EvalOutcome, RuntimeError> {
    let report = check_module(module);
    if !report.ok {
        let first = &report.diagnostics[0];
        return Err(err(&first.code, &first.message));
    }

    let hash_report = hash_module(module);
    let main_fn = module
        .functions
        .iter()
        .find(|f| f.name == "main")
        .ok_or_else(|| err("E_NO_MAIN", "Module has no 'main' function"))?;
    let program_hash = hash_report
        .function_hashes
        .get("main")
        .cloned()
        .unwrap_or(hash_report.module_hash);

    let mut schemas = BTreeMap::new();
    for s in &module.schemas {
        schemas.insert(s.name.clone(), s.clone());
    }
    let mut functions = BTreeMap::new();
    for f in &module.functions {
        functions.insert(f.name.clone(), f.clone());
    }

    let mut caps = RuntimeCaps::new();
    let mut llm_remaining = BTreeMap::new();
    let mut bg_remaining = BTreeMap::new();
    for c in &main_fn.caps {
        if let CapType::LlmCap { max_tokens } = c.cap {
            llm_remaining.insert(c.name.clone(), max_tokens);
        }
        if let CapType::BreakGlassCap {
            ref scope,
            ref audit_channel,
            max_uses,
        } = c.cap
        {
            bg_remaining.insert(format!("{scope}@{audit_channel}"), max_uses);
        }
        caps.insert(c.name.clone(), c.cap.clone());
    }

    let mut machine = Machine {
        module_name: module.name.clone(),
        entry_fn: "main".into(),
        program_hash,
        schemas,
        functions,
        llm_remaining,
        bg_remaining,
        cont_store: BTreeMap::new(),
        next_cont_id: 1,
        trace: Vec::new(),
    };

    machine.run(
        StepMode::Eval {
            expr: main_fn.body.clone(),
            env: RuntimeEnv::new(),
            caps: caps.clone(),
        },
        Vec::new(),
        &caps,
        checkpoint_path,
        bridge,
    )
}

/// Loads a serialized durable checkpoint and resumes execution using the default offline bridge.
pub fn resume_checkpoint(
    checkpoint_path: &Path,
    input: &str,
) -> Result<EvalOutcome, RuntimeError> {
    let mut bridge = LocalMockBridge;
    resume_checkpoint_with_bridge(checkpoint_path, input, &mut bridge)
}

/// Loads a serialized durable checkpoint, verifies its BLAKE3 integrity digest,
/// enforces one-shot resumption, mints a JIT capability (if `request-cap-grant` & approved)
/// or injects `--input` tagged `Untrusted` (if `request-approval`), and resumes with `bridge`.
pub fn resume_checkpoint_with_bridge(
    checkpoint_path: &Path,
    input: &str,
    bridge: &mut dyn HostBridge,
) -> Result<EvalOutcome, RuntimeError> {
    let raw = fs::read_to_string(checkpoint_path).map_err(|e| {
        err(
            "E_IO_ERROR",
            format!("Failed to read checkpoint '{}': {e}", checkpoint_path.display()),
        )
    })?;
    let mut checkpoint: Checkpoint = serde_json::from_str(&raw).map_err(|e| {
        err(
            "E_CHECKPOINT_INTEGRITY",
            format!("Malformed checkpoint JSON: {e}"),
        )
    })?;

    // Verify BLAKE3 integrity hash before trusting any deserialized frame or capability
    let payload_bytes = serde_json::to_vec(&checkpoint.payload).map_err(|e| {
        err("E_CHECKPOINT_INTEGRITY", format!("Canonicalization failed: {e}"))
    })?;
    let expected_hash = hash_checkpoint_payload(&payload_bytes);
    if expected_hash != checkpoint.checkpoint_hash {
        return Err(err(
            "E_CHECKPOINT_INTEGRITY",
            format!(
                "Checkpoint integrity mismatch: expected {}, computed {}",
                checkpoint.checkpoint_hash, expected_hash
            ),
        ));
    }

    if checkpoint.payload.continuation.used {
        return Err(err(
            "E_CONTINUATION_AFFINE_VIOLATION",
            "Checkpoint continuation has already been resumed (one-shot violation)",
        ));
    }

    // Mark checkpoint used on disk before continuing (one-shot durability)
    checkpoint.payload.continuation.used = true;
    let updated_bytes = serde_json::to_vec(&checkpoint.payload).map_err(|e| {
        err("E_CHECKPOINT_SERIALIZE", format!("Serialization failed: {e}"))
    })?;
    checkpoint.checkpoint_hash = hash_checkpoint_payload(&updated_bytes);
    if let Ok(pretty) = serde_json::to_string_pretty(&checkpoint) {
        let _ = fs::write(checkpoint_path, pretty);
    }

    let payload = checkpoint.payload;
    let mut trace = payload.trace;

    let injected = if let Some(requested_cap) = payload.suspended_effect.requested_cap {
        if input.trim().eq_ignore_ascii_case("approved") {
            trace.push(TraceEvent::CapGrantApproved {
                granted_cap: requested_cap.clone(),
            });
            Value::trusted(ValueKind::Cap(requested_cap))
        } else {
            return Err(err(
                "E_CAP_GRANT_DENIED",
                format!(
                    "Owner denied JIT capability grant {:?} (input='{}')",
                    requested_cap, input
                ),
            ));
        }
    } else {
        trace.push(TraceEvent::HumanApprovalResumed {
            input_taint: Taint::Untrusted,
        });
        // Mandatory Untrusted tainting on resumed human input!
        Value::untrusted(ValueKind::Str(input.to_string()))
    };

    let mut machine = Machine {
        module_name: payload.module_name,
        entry_fn: payload.entry_fn,
        program_hash: payload.program_hash,
        schemas: payload.schemas,
        functions: payload.functions,
        llm_remaining: payload.llm_remaining,
        bg_remaining: payload.bg_remaining,
        cont_store: payload.continuation.cont_store,
        next_cont_id: payload.continuation.next_cont_id,
        trace,
    };

    machine.run(
        StepMode::Apply(injected),
        payload.continuation.frames,
        &payload.capabilities,
        Some(checkpoint_path),
        bridge,
    )
}
