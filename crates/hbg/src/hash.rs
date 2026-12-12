use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ast::*;

pub const DOMAIN_AST: &str = "habogay.v1.ast";
pub const DOMAIN_FN: &str = "habogay.v1.fn";
pub const DOMAIN_SCHEMA: &str = "habogay.v1.schema";
pub const DOMAIN_MODULE: &str = "habogay.v1.module";
pub const DOMAIN_CHECKPOINT: &str = "habogay.v1.checkpoint";

pub const HBGB_MAGIC: &[u8; 4] = b"HBG1";
pub const HBGB_VERSION: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleHashReport {
    pub module_name: String,
    pub module_hash: String,
    pub schema_hashes: BTreeMap<String, String>,
    pub function_hashes: BTreeMap<String, String>,
}

pub fn format_digest(hash: &blake3::Hash) -> String {
    format!("hbg1:{}", hash.to_hex())
}

pub fn blake3_domain_hash(domain: &str, bytes: &[u8]) -> blake3::Hash {
    let key = blake3::derive_key(domain, bytes);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(bytes);
    hasher.finalize()
}

/// Computes the canonical BLAKE3 digest of a checkpoint payload.
pub fn hash_checkpoint_payload(canonical_json_bytes: &[u8]) -> String {
    format_digest(&blake3_domain_hash(DOMAIN_CHECKPOINT, canonical_json_bytes))
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    push_u32(buf, b.len() as u32);
    buf.extend_from_slice(b);
}

fn encode_taint(buf: &mut Vec<u8>, t: Taint) {
    buf.push(match t {
        Taint::Trusted => 0x00,
        Taint::Untrusted => 0x01,
    });
}

fn encode_effs(buf: &mut Vec<u8>, effs: &[Eff]) {
    let mut sorted: Vec<Eff> = effs.to_vec();
    sorted.sort_by_key(|e| e.discriminant());
    sorted.dedup();
    push_u32(buf, sorted.len() as u32);
    for e in sorted {
        buf.push(e.discriminant());
    }
}

fn encode_cap_type(buf: &mut Vec<u8>, cap: &CapType) {
    match cap {
        CapType::NetCap { host, methods } => {
            buf.push(0x01);
            push_str(buf, host);
            let mut m = methods.clone();
            m.sort();
            m.dedup();
            push_u32(buf, m.len() as u32);
            for item in m {
                push_str(buf, &item);
            }
        }
        CapType::FsCap { dir, mode } => {
            buf.push(0x02);
            push_str(buf, dir);
            buf.push(match mode {
                FsMode::Read => 0x01,
                FsMode::Write => 0x02,
                FsMode::ReadWrite => 0x03,
            });
        }
        CapType::LlmCap { max_tokens } => {
            buf.push(0x03);
            push_u64(buf, *max_tokens);
        }
        CapType::ClockCap => {
            buf.push(0x04);
        }
        CapType::ApprovalCap { channel } => {
            buf.push(0x05);
            push_str(buf, channel);
        }
        CapType::McpCap {
            server,
            tools,
            clearance,
        } => {
            buf.push(0x06);
            push_str(buf, server);
            let mut sorted_tools = tools.clone();
            sorted_tools.sort();
            sorted_tools.dedup();
            push_u32(buf, sorted_tools.len() as u32);
            for t in sorted_tools {
                push_str(buf, &t);
            }
            push_str(buf, clearance);
        }
        CapType::BreakGlassCap {
            scope,
            audit_channel,
            max_uses,
        } => {
            buf.push(0x07);
            push_str(buf, scope);
            push_str(buf, audit_channel);
            push_u64(buf, *max_uses);
        }
        CapType::CliCap {
            allow_env,
            allow_args,
            allow_stdio,
        } => {
            buf.push(0x08);
            let mut sorted_env = allow_env.clone();
            sorted_env.sort();
            sorted_env.dedup();
            push_u32(buf, sorted_env.len() as u32);
            for k in sorted_env {
                push_str(buf, &k);
            }
            buf.push(u8::from(*allow_args));
            buf.push(u8::from(*allow_stdio));
        }
        CapType::ProcCap { bins } => {
            buf.push(0x09);
            let mut sorted_bins = bins.clone();
            sorted_bins.sort();
            sorted_bins.dedup();
            push_u32(buf, sorted_bins.len() as u32);
            for b in sorted_bins {
                push_str(buf, &b);
            }
        }
        CapType::SqlCap { db, tables, mode } => {
            buf.push(0x0A);
            push_str(buf, db);
            let mut sorted_tables = tables.clone();
            sorted_tables.sort();
            sorted_tables.dedup();
            push_u32(buf, sorted_tables.len() as u32);
            for t in sorted_tables {
                push_str(buf, &t);
            }
            buf.push(match mode {
                FsMode::Read => 0x01,
                FsMode::Write => 0x02,
                FsMode::ReadWrite => 0x03,
            });
        }
        CapType::HttpServerCap { bind, routes } => {
            buf.push(0x0B);
            push_str(buf, bind);
            let mut sorted_routes = routes.clone();
            sorted_routes.sort();
            sorted_routes.dedup();
            push_u32(buf, sorted_routes.len() as u32);
            for r in sorted_routes {
                push_str(buf, &r);
            }
        }
        CapType::TuiCap {
            max_fps,
            allow_input,
            title,
        } => {
            buf.push(0x0C);
            push_u64(buf, *max_fps);
            buf.push(u8::from(*allow_input));
            push_str(buf, title);
        }
        CapType::GuiCap {
            title,
            width,
            height,
            max_fps,
            allow_input,
        } => {
            buf.push(0x0D);
            push_str(buf, title);
            push_u32(buf, *width);
            push_u32(buf, *height);
            push_u64(buf, *max_fps);
            buf.push(u8::from(*allow_input));
        }
    }
}

fn encode_base_type(buf: &mut Vec<u8>, ty: &BaseType) {
    match ty {
        BaseType::Unit => buf.push(0x01),
        BaseType::Bool => buf.push(0x02),
        BaseType::Int => buf.push(0x03),
        BaseType::Str => buf.push(0x04),
        BaseType::Named(n) => {
            buf.push(0x05);
            push_str(buf, n);
        }
        BaseType::Record(fields) => {
            buf.push(0x06);
            let mut sorted = fields.clone();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            push_u32(buf, sorted.len() as u32);
            for f in sorted {
                push_str(buf, &f.name);
                encode_base_type(buf, &f.ty);
            }
        }
        BaseType::Fn {
            params,
            caps,
            effs,
            ret,
        } => {
            buf.push(0x07);
            push_u32(buf, params.len() as u32);
            for p in params {
                encode_tainted_type(buf, p);
            }
            push_u32(buf, caps.len() as u32);
            for c in caps {
                encode_cap_type(buf, c);
            }
            encode_effs(buf, effs);
            encode_tainted_type(buf, ret);
        }
        BaseType::List(elem) => {
            buf.push(0x08);
            encode_base_type(buf, elem);
        }
    }
}

fn encode_tainted_type(buf: &mut Vec<u8>, tt: &TaintedType) {
    encode_base_type(buf, &tt.base);
    encode_taint(buf, tt.taint);
}

struct Normalizer<'a> {
    env: Vec<String>,
    current_fn: &'a str,
    known_fn_hashes: &'a BTreeMap<String, [u8; 32]>,
}

impl<'a> Normalizer<'a> {
    fn lookup_debruijn(&self, name: &str) -> Option<u32> {
        for (rev_idx, bound) in self.env.iter().rev().enumerate() {
            if bound == name {
                return Some(rev_idx as u32);
            }
        }
        None
    }

    fn encode_var_ref(&self, buf: &mut Vec<u8>, name: &str) {
        if let Some(idx) = self.lookup_debruijn(name) {
            buf.push(0x01); // Var(debruijn)
            push_u32(buf, idx);
        } else if name == self.current_fn {
            buf.push(0x02); // SelfRef(0)
            push_u32(buf, 0);
        } else if let Some(hash_bytes) = self.known_fn_hashes.get(name) {
            buf.push(0x03); // HashRef([u8; 32])
            buf.extend_from_slice(hash_bytes);
        } else {
            // Free/external symbol fallback (still deterministic)
            buf.push(0x04);
            push_str(buf, name);
        }
    }

    fn encode_expr(&mut self, buf: &mut Vec<u8>, expr: &Expr) {
        match expr {
            Expr::Lit(lit) => match lit {
                Literal::Unit => buf.push(0x10),
                Literal::Bool(b) => {
                    buf.push(0x11);
                    buf.push(u8::from(*b));
                }
                Literal::Int(n) => {
                    buf.push(0x12);
                    push_i64(buf, *n);
                }
                Literal::Str(s) => {
                    buf.push(0x13);
                    push_str(buf, s);
                }
            },
            Expr::Var(name) => self.encode_var_ref(buf, name),
            Expr::Let { bindings, body } => {
                // Desugar sequential `let` bindings into nested unary `Let` nodes
                for _ in bindings {
                    buf.push(0x20);
                }
                let saved_len = self.env.len();
                for (name, rhs) in bindings {
                    self.encode_expr(buf, rhs);
                    self.env.push(name.clone());
                }
                self.encode_expr(buf, body);
                self.env.truncate(saved_len);
            }
            Expr::If {
                cond,
                then_branch,
                else_branch,
            } => {
                buf.push(0x21);
                self.encode_expr(buf, cond);
                self.encode_expr(buf, then_branch);
                self.encode_expr(buf, else_branch);
            }
            Expr::Lam { params, body } => {
                buf.push(0x22);
                push_u32(buf, params.len() as u32);
                for p in params {
                    encode_tainted_type(buf, &p.ty);
                }
                let saved_len = self.env.len();
                for p in params {
                    self.env.push(p.name.clone());
                }
                self.encode_expr(buf, body);
                self.env.truncate(saved_len);
            }
            Expr::Fix {
                name,
                params,
                ret,
                body,
            } => {
                buf.push(0x23);
                push_u32(buf, params.len() as u32);
                for p in params {
                    encode_tainted_type(buf, &p.ty);
                }
                encode_tainted_type(buf, ret);
                let saved_len = self.env.len();
                self.env.push(name.clone());
                for p in params {
                    self.env.push(p.name.clone());
                }
                self.encode_expr(buf, body);
                self.env.truncate(saved_len);
            }
            Expr::Call { callee, args } => {
                buf.push(0x24);
                self.encode_expr(buf, callee);
                push_u32(buf, args.len() as u32);
                for a in args {
                    self.encode_expr(buf, a);
                }
            }
            Expr::BinOp { op, lhs, rhs } => {
                buf.push(0x25);
                buf.push(op.tag());
                self.encode_expr(buf, lhs);
                self.encode_expr(buf, rhs);
            }
            Expr::Record { schema, fields } => {
                buf.push(0x26);
                push_str(buf, schema);
                let mut sorted: Vec<&(String, Expr)> = fields.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                push_u32(buf, sorted.len() as u32);
                for (fname, fexpr) in sorted {
                    push_str(buf, fname);
                    self.encode_expr(buf, fexpr);
                }
            }
            Expr::Get { target, field } => {
                buf.push(0x27);
                self.encode_expr(buf, target);
                push_str(buf, field);
            }
            Expr::Seq(exprs) => {
                buf.push(0x28);
                push_u32(buf, exprs.len() as u32);
                for e in exprs {
                    self.encode_expr(buf, e);
                }
            }
            Expr::List { elem_ty, items } => {
                buf.push(0x29);
                encode_base_type(buf, elem_ty);
                push_u32(buf, items.len() as u32);
                for item in items {
                    self.encode_expr(buf, item);
                }
            }
            Expr::Std { op, args } => {
                buf.push(0x2A);
                buf.push(op.tag());
                push_u32(buf, args.len() as u32);
                for a in args {
                    self.encode_expr(buf, a);
                }
            }
            Expr::Attenuate { cap_var, target } => {
                buf.push(0x30);
                self.encode_var_ref(buf, cap_var);
                encode_cap_type(buf, target);
            }
            Expr::Sanitize { policy, expr } => {
                buf.push(0x31);
                push_str(buf, policy);
                self.encode_expr(buf, expr);
            }
            Expr::Perform { eff, op, args } => {
                buf.push(0x32);
                buf.push(eff.discriminant());
                buf.push(op.discriminant());
                push_u32(buf, args.len() as u32);
                for a in args {
                    self.encode_expr(buf, a);
                }
            }
            Expr::PerformInfer {
                cap_var,
                schema,
                prompt,
                input,
            } => {
                buf.push(0x35);
                self.encode_var_ref(buf, cap_var);
                encode_base_type(buf, schema);
                self.encode_expr(buf, prompt);
                self.encode_expr(buf, input);
            }
            Expr::PerformCapGrant {
                approval_cap,
                requested_cap,
                reason,
            } => {
                buf.push(0x36);
                self.encode_var_ref(buf, approval_cap);
                encode_cap_type(buf, requested_cap);
                self.encode_expr(buf, reason);
            }
            Expr::PerformHttpServe {
                cap_var,
                handler_fn,
                handler_caps,
            } => {
                buf.push(0x37);
                self.encode_var_ref(buf, cap_var);
                self.encode_var_ref(buf, handler_fn);
                push_u32(buf, handler_caps.len() as u32);
                for c in handler_caps {
                    self.encode_expr(buf, c);
                }
            }
            Expr::PerformGuiRun {
                cap_var,
                handler_fn,
                handler_caps,
            } => {
                buf.push(0x38);
                self.encode_var_ref(buf, cap_var);
                self.encode_var_ref(buf, handler_fn);
                push_u32(buf, handler_caps.len() as u32);
                for c in handler_caps {
                    self.encode_expr(buf, c);
                }
            }
            Expr::Handle {
                body,
                ret_var,
                ret_body,
                op_clauses,
            } => {
                buf.push(0x33);
                self.encode_expr(buf, body);

                let saved_len = self.env.len();
                self.env.push(ret_var.clone());
                self.encode_expr(buf, ret_body);
                self.env.truncate(saved_len);

                let mut sorted_ops: Vec<&OpClause> = op_clauses.iter().collect();
                sorted_ops.sort_by_key(|c| (c.eff.discriminant(), c.op.discriminant()));
                push_u32(buf, sorted_ops.len() as u32);
                for oc in sorted_ops {
                    buf.push(oc.eff.discriminant());
                    buf.push(oc.op.discriminant());
                    let saved = self.env.len();
                    self.env.push(oc.arg_name.clone());
                    self.env.push(oc.cont_name.clone());
                    self.encode_expr(buf, &oc.body);
                    self.env.truncate(saved);
                }
            }
            Expr::Resume { cont_var, value } => {
                buf.push(0x34);
                self.encode_var_ref(buf, cont_var);
                self.encode_expr(buf, value);
            }
        }
    }
}

pub fn encode_schema(schema: &SchemaDecl) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut fields = schema.fields.clone();
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    push_u32(&mut buf, fields.len() as u32);
    for f in fields {
        push_str(&mut buf, &f.name);
        encode_base_type(&mut buf, &f.ty);
    }
    buf
}

pub fn encode_fn_canonical(
    func: &FnDecl,
    known_fn_hashes: &BTreeMap<String, [u8; 32]>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    // Signature (types, caps, sorted effects, return type — NO parameter or cap names!)
    push_u32(&mut buf, func.params.len() as u32);
    for p in &func.params {
        encode_tainted_type(&mut buf, &p.ty);
    }
    push_u32(&mut buf, func.caps.len() as u32);
    for c in &func.caps {
        encode_cap_type(&mut buf, &c.cap);
    }
    encode_effs(&mut buf, &func.effs);
    encode_tainted_type(&mut buf, &func.ret);

    // Body in De Bruijn form
    let mut env = Vec::new();
    for p in &func.params {
        env.push(p.name.clone());
    }
    for c in &func.caps {
        env.push(c.name.clone());
    }
    let mut norm = Normalizer {
        env,
        current_fn: &func.name,
        known_fn_hashes,
    };
    norm.encode_expr(&mut buf, &func.body);
    buf
}

pub fn hash_function(
    func: &FnDecl,
    known_fn_hashes: &BTreeMap<String, [u8; 32]>,
) -> blake3::Hash {
    let payload = encode_fn_canonical(func, known_fn_hashes);
    blake3_domain_hash(DOMAIN_FN, &payload)
}

/// Computes canonical BLAKE3 hashes for all schemas, functions, and the module itself,
/// plus the complete `.hbgb` binary wire encoding.
pub fn hash_and_encode_module(module: &Module) -> (ModuleHashReport, Vec<u8>) {
    let mut schema_hashes = BTreeMap::new();
    let mut raw_schema_hashes: Vec<(String, [u8; 32])> = Vec::new();
    for s in &module.schemas {
        let bytes = encode_schema(s);
        let h = blake3_domain_hash(DOMAIN_SCHEMA, &bytes);
        schema_hashes.insert(s.name.clone(), format_digest(&h));
        raw_schema_hashes.push((s.name.clone(), *h.as_bytes()));
    }
    raw_schema_hashes.sort_by(|a, b| a.0.cmp(&b.0));

    let mut known_fn_hashes: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut function_hashes = BTreeMap::new();
    for f in &module.functions {
        let h = hash_function(f, &known_fn_hashes);
        known_fn_hashes.insert(f.name.clone(), *h.as_bytes());
        function_hashes.insert(f.name.clone(), format_digest(&h));
    }

    let mut payload = Vec::new();
    push_u32(&mut payload, raw_schema_hashes.len() as u32);
    for (_, sh) in &raw_schema_hashes {
        payload.extend_from_slice(sh);
    }
    push_u32(&mut payload, known_fn_hashes.len() as u32);
    for (fname, fh) in &known_fn_hashes {
        push_str(&mut payload, fname);
        payload.extend_from_slice(fh);
    }

    let mod_hash = blake3_domain_hash(DOMAIN_MODULE, &payload);
    let mut hbgb = Vec::with_capacity(6 + payload.len() + 32);
    hbgb.extend_from_slice(HBGB_MAGIC);
    hbgb.push(HBGB_VERSION);
    hbgb.push(0x03); // Kind = Module
    hbgb.extend_from_slice(&payload);
    hbgb.extend_from_slice(mod_hash.as_bytes());

    let report = ModuleHashReport {
        module_name: module.name.clone(),
        module_hash: format_digest(&mod_hash),
        schema_hashes,
        function_hashes,
    };
    (report, hbgb)
}

pub fn hash_module(module: &Module) -> ModuleHashReport {
    hash_and_encode_module(module).0
}
