use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ast::*;

pub const AUDITED_POLICIES: &[&str] = &[
    "strict-text",
    "alnum-ident",
    "approval-token",
    "path-segment",
    "int-str",
    "safe-json",
    "sql-param",
    "cli-flag",
    "http-route",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub function: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub ok: bool,
    pub module: String,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone)]
struct FnSig {
    params: Vec<TaintedType>,
    caps: Vec<CapType>,
    effs: BTreeSet<Eff>,
    ret: TaintedType,
}

#[derive(Debug, Clone)]
enum Binding {
    Val(TaintedType),
    Cap(CapType),
    Cont {
        input: TaintedType,
        output: TaintedType,
    },
}

struct Checker<'a> {
    module: &'a Module,
    schemas: BTreeMap<String, BTreeMap<String, BaseType>>,
    fn_sigs: BTreeMap<String, FnSig>,
    current_fn: String,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Checker<'a> {
    fn new(module: &'a Module) -> Self {
        let mut schemas = BTreeMap::new();
        for s in builtin_schemas() {
            let mut fields = BTreeMap::new();
            for f in s.fields {
                fields.insert(f.name, f.ty);
            }
            schemas.insert(s.name, fields);
        }
        for s in &module.schemas {
            let mut fields = BTreeMap::new();
            for f in &s.fields {
                fields.insert(f.name.clone(), f.ty.clone());
            }
            schemas.insert(s.name.clone(), fields);
        }

        let mut fn_sigs = BTreeMap::new();
        for f in &module.functions {
            fn_sigs.insert(
                f.name.clone(),
                FnSig {
                    params: f.params.iter().map(|p| p.ty.clone()).collect(),
                    caps: f.caps.iter().map(|c| c.cap.clone()).collect(),
                    effs: f.effs.iter().copied().collect(),
                    ret: f.ret.clone(),
                },
            );
        }

        Self {
            module,
            schemas,
            fn_sigs,
            current_fn: String::new(),
            diagnostics: Vec::new(),
        }
    }

    fn emit(&mut self, code: &str, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            code: code.to_string(),
            function: self.current_fn.clone(),
            message: message.into(),
        });
    }

    fn check_all(mut self) -> CheckReport {
        for f in &self.module.functions {
            self.check_fn(f);
        }
        CheckReport {
            ok: self.diagnostics.is_empty(),
            module: self.module.name.clone(),
            diagnostics: self.diagnostics,
        }
    }

    fn check_fn(&mut self, func: &FnDecl) {
        self.current_fn = func.name.clone();
        let mut env: BTreeMap<String, Binding> = BTreeMap::new();
        for p in &func.params {
            env.insert(p.name.clone(), Binding::Val(p.ty.clone()));
        }
        for c in &func.caps {
            if let CapType::LlmCap { max_tokens } = c.cap {
                if max_tokens == 0 {
                    self.emit(
                        "E_LLM_BUDGET_EXCEEDED",
                        format!("Capability '{}' has zero token budget", c.name),
                    );
                }
            }
            if let CapType::BreakGlassCap { max_uses, .. } = c.cap {
                if max_uses == 0 {
                    self.emit(
                        "E_CAP_SCOPE_VIOLATION",
                        format!("BreakGlassCap '{}' must have max-uses > 0", c.name),
                    );
                }
            }
            env.insert(c.name.clone(), Binding::Cap(c.cap.clone()));
        }

        let allowed_effs: BTreeSet<Eff> = func.effs.iter().copied().collect();
        let Some((body_ty, used_effs)) =
            self.check_expr(&func.body, &env, Taint::Trusted, &allowed_effs)
        else {
            return;
        };

        for eff in used_effs {
            if !allowed_effs.contains(&eff) {
                self.emit(
                    "E_EFFECT_UNHANDLED",
                    format!(
                        "Effect {:?} performed in '{}' is not declared in (eff ...)",
                        eff, func.name
                    ),
                );
            }
        }

        if body_ty.base != func.ret.base {
            self.emit(
                "E_TYPE_MISMATCH",
                format!(
                    "Function '{}' returns {:?}, expected {:?}",
                    func.name, body_ty.base, func.ret.base
                ),
            );
        } else if !body_ty.taint.flows_to(func.ret.taint) {
            self.emit(
                "E_TAINT_RETURN_MISMATCH",
                format!(
                    "Function '{}' returns {:?} taint, but declared (ret {:?}@{:?})",
                    func.name, body_ty.taint, func.ret.base, func.ret.taint
                ),
            );
        }
    }

    fn require_eff(&mut self, eff: Eff, allowed: &BTreeSet<Eff>) {
        if !allowed.contains(&eff) {
            self.emit(
                "E_EFFECT_UNHANDLED",
                format!("Effect {:?} is neither declared in (eff ...) nor handled", eff),
            );
        }
    }

    fn require_trusted_pc(&mut self, pc: Taint, sink_name: &str) {
        if pc != Taint::Trusted {
            self.emit(
                "E_TAINT_IMPLICIT_FLOW",
                format!(
                    "Sensitive sink '{}' executed under Untrusted control-flow context (pc = Untrusted)",
                    sink_name
                ),
            );
        }
    }

    fn lookup_cap(&mut self, expr: &Expr, env: &BTreeMap<String, Binding>) -> Option<CapType> {
        match expr {
            Expr::Var(name) => match env.get(name) {
                Some(Binding::Cap(c)) => Some(c.clone()),
                Some(_) => {
                    self.emit(
                        "E_CAP_MISSING",
                        format!("Variable '{}' is a value, not a capability token", name),
                    );
                    None
                }
                None => {
                    self.emit(
                        "E_CAP_MISSING",
                        format!("Capability token '{}' is not in scope", name),
                    );
                    None
                }
            },
            Expr::Attenuate { cap_var, target } => self.check_attenuate(cap_var, target, env),
            _ => {
                self.emit(
                    "E_CAP_MISSING",
                    "First argument to perform must be a capability token",
                );
                None
            }
        }
    }

    fn check_attenuate(
        &mut self,
        cap_var: &str,
        target: &CapType,
        env: &BTreeMap<String, Binding>,
    ) -> Option<CapType> {
        let Some(Binding::Cap(parent)) = env.get(cap_var) else {
            self.emit(
                "E_CAP_MISSING",
                format!("Capability '{}' not found for attenuation", cap_var),
            );
            return None;
        };
        if !target.attenuates(parent) {
            self.emit(
                "E_CAP_ATTENUATION_VIOLATION",
                format!(
                    "Cannot attenuate capability '{}' from {:?} to {:?} (violates ⪯_cap)",
                    cap_var, parent, target
                ),
            );
            return None;
        }
        Some(target.clone())
    }

    fn check_expr(
        &mut self,
        expr: &Expr,
        env: &BTreeMap<String, Binding>,
        pc: Taint,
        allowed_effs: &BTreeSet<Eff>,
    ) -> Option<(TaintedType, BTreeSet<Eff>)> {
        let empty = BTreeSet::new();
        match expr {
            Expr::Lit(lit) => {
                let base = match lit {
                    Literal::Unit => BaseType::Unit,
                    Literal::Bool(_) => BaseType::Bool,
                    Literal::Int(_) => BaseType::Int,
                    Literal::Str(_) => BaseType::Str,
                };
                Some((TaintedType::trusted(base), empty))
            }
            Expr::Var(name) => {
                if let Some(binding) = env.get(name) {
                    match binding {
                        Binding::Val(tt) => Some((tt.clone(), empty)),
                        Binding::Cap(_) => {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                format!("Capability '{}' cannot be used as a plain value", name),
                            );
                            None
                        }
                        Binding::Cont { .. } => {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                format!("Continuation '{}' can only be used in (resume ...)", name),
                            );
                            None
                        }
                    }
                } else if let Some(sig) = self.fn_sigs.get(name) {
                    Some((
                        TaintedType::trusted(BaseType::Fn {
                            params: sig.params.clone(),
                            caps: sig.caps.clone(),
                            effs: sig.effs.iter().copied().collect(),
                            ret: Box::new(sig.ret.clone()),
                        }),
                        empty,
                    ))
                } else {
                    self.emit("E_UNBOUND_VAR", format!("Unbound variable '{name}'"));
                    None
                }
            }
            Expr::Let { bindings, body } => {
                let mut local_env = env.clone();
                let mut effs = BTreeSet::new();
                for (name, rhs) in bindings {
                    match rhs {
                        Expr::Attenuate { cap_var, target } => {
                            let new_cap = self.check_attenuate(cap_var, target, &local_env)?;
                            local_env.insert(name.clone(), Binding::Cap(new_cap));
                        }
                        Expr::PerformCapGrant {
                            approval_cap,
                            requested_cap,
                            reason,
                        } => {
                            self.require_eff(Eff::HumanApproval, allowed_effs);
                            self.require_trusted_pc(pc, "request-cap-grant");
                            let cap = self.lookup_cap(&Expr::Var(approval_cap.clone()), &local_env)?;
                            if !matches!(cap, CapType::ApprovalCap { .. }) {
                                self.emit(
                                    "E_CAP_MISSING",
                                    "request-cap-grant requires ApprovalCap",
                                );
                                return None;
                            }
                            let (reason_ty, re) =
                                self.check_expr(reason, &local_env, pc, allowed_effs)?;
                            effs.extend(re);
                            if reason_ty.base != BaseType::Str {
                                self.emit(
                                    "E_TYPE_MISMATCH",
                                    "request-cap-grant reason must be Str",
                                );
                                return None;
                            }
                            if reason_ty.taint != Taint::Trusted {
                                self.emit(
                                    "E_TAINT_SINK_VIOLATION",
                                    "request-cap-grant reason must be Trusted (sanitize first)",
                                );
                                return None;
                            }
                            effs.insert(Eff::HumanApproval);
                            local_env.insert(name.clone(), Binding::Cap(requested_cap.clone()));
                        }
                        _ => {
                            let (rhs_ty, rhs_effs) =
                                self.check_expr(rhs, &local_env, pc, allowed_effs)?;
                            effs.extend(rhs_effs);
                            local_env.insert(name.clone(), Binding::Val(rhs_ty));
                        }
                    }
                }
                let (body_ty, body_effs) = self.check_expr(body, &local_env, pc, allowed_effs)?;
                effs.extend(body_effs);
                Some((body_ty, effs))
            }
            Expr::PerformCapGrant { .. } => {
                self.emit(
                    "E_TYPE_MISMATCH",
                    "(perform HumanApproval request-cap-grant ...) must be bound in (let ...)",
                );
                None
            }
            Expr::Attenuate { cap_var, target } => {
                self.check_attenuate(cap_var, target, env)?;
                self.emit(
                    "E_TYPE_MISMATCH",
                    "(attenuate ...) must be bound in (let ...) or passed as a capability argument",
                );
                None
            }
            Expr::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let (cond_ty, mut effs) = self.check_expr(cond, env, pc, allowed_effs)?;
                if cond_ty.base != BaseType::Bool {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!("if condition must be Bool, found {:?}", cond_ty.base),
                    );
                    return None;
                }
                let branch_pc = pc.join(cond_ty.taint);
                let (t_ty, t_effs) = self.check_expr(then_branch, env, branch_pc, allowed_effs)?;
                let (e_ty, e_effs) = self.check_expr(else_branch, env, branch_pc, allowed_effs)?;
                effs.extend(t_effs);
                effs.extend(e_effs);
                if t_ty.base != e_ty.base {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!(
                            "if branches have mismatched types: {:?} vs {:?}",
                            t_ty.base, e_ty.base
                        ),
                    );
                    return None;
                }
                let out_taint = cond_ty.taint.join(t_ty.taint).join(e_ty.taint);
                Some((
                    TaintedType {
                        base: t_ty.base,
                        taint: out_taint,
                    },
                    effs,
                ))
            }
            Expr::Lam { params, body } => {
                let mut lam_env = env.clone();
                for p in params {
                    lam_env.insert(p.name.clone(), Binding::Val(p.ty.clone()));
                }
                let (ret_ty, body_effs) =
                    self.check_expr(body, &lam_env, Taint::Trusted, allowed_effs)?;
                Some((
                    TaintedType::trusted(BaseType::Fn {
                        params: params.iter().map(|p| p.ty.clone()).collect(),
                        caps: Vec::new(),
                        effs: body_effs.iter().copied().collect(),
                        ret: Box::new(ret_ty),
                    }),
                    empty,
                ))
            }
            Expr::Fix {
                name,
                params,
                ret,
                body,
            } => {
                let mut fix_env = env.clone();
                let fn_base = BaseType::Fn {
                    params: params.iter().map(|p| p.ty.clone()).collect(),
                    caps: Vec::new(),
                    effs: allowed_effs.iter().copied().collect(),
                    ret: Box::new(ret.clone()),
                };
                fix_env.insert(name.clone(), Binding::Val(TaintedType::trusted(fn_base.clone())));
                for p in params {
                    fix_env.insert(p.name.clone(), Binding::Val(p.ty.clone()));
                }
                let (body_ty, _) =
                    self.check_expr(body, &fix_env, Taint::Trusted, allowed_effs)?;
                if body_ty.base != ret.base || !body_ty.taint.flows_to(ret.taint) {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!(
                            "fix '{}' body has type {:?}@{:?}, expected {:?}@{:?}",
                            name, body_ty.base, body_ty.taint, ret.base, ret.taint
                        ),
                    );
                    return None;
                }
                Some((TaintedType::trusted(fn_base), empty))
            }
            Expr::Call { callee, args } => {
                // Support calling module functions with capability parameters (caps passed after params)
                if let Expr::Var(fn_name) = callee.as_ref() {
                    if let Some(sig) = self.fn_sigs.get(fn_name).cloned() {
                        let expected_total = sig.params.len() + sig.caps.len();
                        if args.len() != expected_total {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                format!(
                                    "Call to '{}' expected {} args ({} params + {} caps), got {}",
                                    fn_name,
                                    expected_total,
                                    sig.params.len(),
                                    sig.caps.len(),
                                    args.len()
                                ),
                            );
                            return None;
                        }
                        let mut effs = sig.effs.clone();
                        for e in &sig.effs {
                            self.require_eff(*e, allowed_effs);
                        }
                        let mut arg_taint_join = Taint::Trusted;
                        for (arg_expr, expected) in args.iter().zip(sig.params.iter()) {
                            let (at, ae) = self.check_expr(arg_expr, env, pc, allowed_effs)?;
                            effs.extend(ae);
                            if at.base != expected.base {
                                self.emit(
                                    "E_TYPE_MISMATCH",
                                    format!(
                                        "Argument to '{}' has type {:?}, expected {:?}",
                                        fn_name, at.base, expected.base
                                    ),
                                );
                                return None;
                            }
                            if !at.taint.flows_to(expected.taint) {
                                self.emit(
                                    "E_TAINT_SINK_VIOLATION",
                                    format!(
                                        "Argument to '{}' has taint {:?}, expected {:?}",
                                        fn_name, at.taint, expected.taint
                                    ),
                                );
                                return None;
                            }
                            arg_taint_join = arg_taint_join.join(at.taint);
                        }
                        for (cap_arg, required_cap) in
                            args[sig.params.len()..].iter().zip(sig.caps.iter())
                        {
                            let provided = self.lookup_cap(cap_arg, env)?;
                            if !required_cap.attenuates(&provided) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!(
                                        "Provided capability {:?} does not satisfy required {:?} for '{}'",
                                        provided, required_cap, fn_name
                                    ),
                                );
                                return None;
                            }
                        }
                        return Some((
                            TaintedType {
                                base: sig.ret.base,
                                taint: sig.ret.taint.join(pc),
                            },
                            effs,
                        ));
                    }
                }

                let (callee_ty, mut effs) = self.check_expr(callee, env, pc, allowed_effs)?;
                let BaseType::Fn {
                    params,
                    effs: fn_effs,
                    ret,
                    ..
                } = callee_ty.base
                else {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!("Cannot call non-function of type {:?}", callee_ty.base),
                    );
                    return None;
                };
                if args.len() != params.len() {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!("Expected {} arguments, got {}", params.len(), args.len()),
                    );
                    return None;
                }
                for (a, p) in args.iter().zip(params.iter()) {
                    let (at, ae) = self.check_expr(a, env, pc, allowed_effs)?;
                    effs.extend(ae);
                    if at.base != p.base || !at.taint.flows_to(p.taint) {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!(
                                "Argument mismatch: got {:?}@{:?}, expected {:?}@{:?}",
                                at.base, at.taint, p.base, p.taint
                            ),
                        );
                        return None;
                    }
                }
                for e in fn_effs {
                    self.require_eff(e, allowed_effs);
                    effs.insert(e);
                }
                Some((*ret, effs))
            }
            Expr::BinOp { op, lhs, rhs } => {
                let (lt, mut effs) = self.check_expr(lhs, env, pc, allowed_effs)?;
                let (rt, re) = self.check_expr(rhs, env, pc, allowed_effs)?;
                effs.extend(re);
                let out_taint = lt.taint.join(rt.taint);
                let out_base = match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if lt.base != BaseType::Int || rt.base != BaseType::Int {
                            self.emit("E_TYPE_MISMATCH", "Arithmetic binop requires Int operands");
                            return None;
                        }
                        BaseType::Int
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if lt.base != BaseType::Int || rt.base != BaseType::Int {
                            self.emit("E_TYPE_MISMATCH", "Ordering binop requires Int operands");
                            return None;
                        }
                        BaseType::Bool
                    }
                    BinOp::Eq | BinOp::Neq => {
                        if lt.base != rt.base {
                            self.emit("E_TYPE_MISMATCH", "Equality binop requires matching operand types");
                            return None;
                        }
                        BaseType::Bool
                    }
                    BinOp::Concat => {
                        if lt.base != BaseType::Str || rt.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "concat requires Str operands");
                            return None;
                        }
                        BaseType::Str
                    }
                    BinOp::And | BinOp::Or => {
                        if lt.base != BaseType::Bool || rt.base != BaseType::Bool {
                            self.emit("E_TYPE_MISMATCH", "Boolean binop requires Bool operands");
                            return None;
                        }
                        BaseType::Bool
                    }
                };
                Some((
                    TaintedType {
                        base: out_base,
                        taint: out_taint,
                    },
                    effs,
                ))
            }
            Expr::List { elem_ty, items } => {
                let mut effs = BTreeSet::new();
                let mut agg_taint = Taint::Trusted;
                for item in items {
                    let (it, ie) = self.check_expr(item, env, pc, allowed_effs)?;
                    effs.extend(ie);
                    if &it.base != elem_ty {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!("List element has type {:?}, expected {:?}", it.base, elem_ty),
                        );
                        return None;
                    }
                    agg_taint = agg_taint.join(it.taint);
                }
                Some((
                    TaintedType {
                        base: BaseType::List(Box::new(elem_ty.clone())),
                        taint: agg_taint,
                    },
                    effs,
                ))
            }
            Expr::Std { op, args } => self.check_std(*op, args, env, pc, allowed_effs),
            Expr::Record { schema, fields } => {
                let Some(schema_fields) = self.schemas.get(schema).cloned() else {
                    self.emit("E_TYPE_MISMATCH", format!("Unknown schema '{schema}'"));
                    return None;
                };
                let mut effs = BTreeSet::new();
                let mut agg_taint = Taint::Trusted;
                let mut seen = BTreeSet::new();
                for (fname, fexpr) in fields {
                    let Some(expected_base) = schema_fields.get(fname) else {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!("Unknown field '{fname}' on schema '{schema}'"),
                        );
                        return None;
                    };
                    let (ft, fe) = self.check_expr(fexpr, env, pc, allowed_effs)?;
                    effs.extend(fe);
                    if &ft.base != expected_base {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!(
                                "Field '{fname}' on '{schema}' expects {:?}, got {:?}",
                                expected_base, ft.base
                            ),
                        );
                        return None;
                    }
                    agg_taint = agg_taint.join(ft.taint);
                    seen.insert(fname.clone());
                }
                if seen.len() != schema_fields.len() {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!("Incomplete record literal for schema '{schema}'"),
                    );
                    return None;
                }
                Some((
                    TaintedType {
                        base: BaseType::Named(schema.clone()),
                        taint: agg_taint,
                    },
                    effs,
                ))
            }
            Expr::Get { target, field } => {
                let (tt, effs) = self.check_expr(target, env, pc, allowed_effs)?;
                match &tt.base {
                    BaseType::Named(schema_name) => {
                        let Some(fields) = self.schemas.get(schema_name) else {
                            self.emit("E_TYPE_MISMATCH", format!("Unknown schema '{schema_name}'"));
                            return None;
                        };
                        let Some(field_ty) = fields.get(field) else {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                format!("Schema '{schema_name}' has no field '{field}'"),
                            );
                            return None;
                        };
                        Some((
                            TaintedType {
                                base: field_ty.clone(),
                                taint: tt.taint,
                            },
                            effs,
                        ))
                    }
                    BaseType::Record(fields) => {
                        let Some(fd) = fields.iter().find(|f| &f.name == field) else {
                            self.emit("E_TYPE_MISMATCH", format!("Record has no field '{field}'"));
                            return None;
                        };
                        Some((
                            TaintedType {
                                base: fd.ty.clone(),
                                taint: tt.taint,
                            },
                            effs,
                        ))
                    }
                    other => {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!("Cannot project field '{field}' from non-record type {:?}", other),
                        );
                        None
                    }
                }
            }
            Expr::Sanitize { policy, expr } => {
                if !AUDITED_POLICIES.contains(&policy.as_str()) {
                    self.emit(
                        "E_UNKNOWN_SANITIZER_POLICY",
                        format!("Unregistered sanitizer policy '{policy}'"),
                    );
                    return None;
                }
                let (inner_ty, effs) = self.check_expr(expr, env, pc, allowed_effs)?;
                Some((
                    TaintedType {
                        base: inner_ty.base,
                        taint: Taint::Trusted,
                    },
                    effs,
                ))
            }
            Expr::PerformInfer {
                cap_var,
                schema,
                prompt,
                input,
            } => {
                self.require_eff(Eff::Infer, allowed_effs);
                self.require_trusted_pc(pc, "infer");

                let cap = self.lookup_cap(&Expr::Var(cap_var.clone()), env)?;
                match cap {
                    CapType::LlmCap { max_tokens } => {
                        if max_tokens == 0 {
                            self.emit("E_LLM_BUDGET_EXCEEDED", "LlmCap max_tokens must be > 0");
                            return None;
                        }
                    }
                    other => {
                        self.emit(
                            "E_CAP_MISSING",
                            format!("Infer requires LlmCap, found {:?}", other),
                        );
                        return None;
                    }
                }

                // Validate schema exists if Named
                match schema {
                    BaseType::Str => {}
                    BaseType::Named(s) => {
                        if !self.schemas.contains_key(s) {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                format!("Infer target schema '{s}' is not declared"),
                            );
                            return None;
                        }
                    }
                    other => {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!("Infer schema must be Str or a declared schema, got {:?}", other),
                        );
                        return None;
                    }
                }

                let (prompt_ty, mut effs) = self.check_expr(prompt, env, pc, allowed_effs)?;
                if prompt_ty.base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "Infer prompt must have type Str");
                    return None;
                }
                if prompt_ty.taint != Taint::Trusted {
                    self.emit(
                        "E_TAINT_SINK_VIOLATION",
                        "Infer system prompt must be Trusted (pass untrusted data via input channel)",
                    );
                    return None;
                }

                let (input_ty, input_effs) = self.check_expr(input, env, pc, allowed_effs)?;
                if input_ty.base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "Infer input must have type Str");
                    return None;
                }
                effs.extend(input_effs);
                effs.insert(Eff::Infer);

                // Mandatory Untrusted return taint!
                Some((TaintedType::untrusted(schema.clone()), effs))
            }
            Expr::Perform { eff, op, args } => {
                if op.expected_eff() != *eff {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!(
                            "Operation {:?} belongs to effect {:?}, not {:?}",
                            op,
                            op.expected_eff(),
                            eff
                        ),
                    );
                    return None;
                }
                self.require_eff(*eff, allowed_effs);
                if args.is_empty() {
                    self.emit("E_CAP_MISSING", "perform requires a capability argument");
                    return None;
                }
                let cap = self.lookup_cap(&args[0], env)?;
                let mut effs = BTreeSet::new();
                effs.insert(*eff);

                match op {
                    EffOp::NetGet => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "net-get expects (cap, url)");
                            return None;
                        }
                        let CapType::NetCap { host, methods } = cap else {
                            self.emit("E_CAP_MISSING", "net-get requires NetCap");
                            return None;
                        };
                        if !methods.iter().any(|m| m == "GET") {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("NetCap for '{}' does not allow HTTP method GET", host),
                            );
                            return None;
                        }
                        let (url_ty, ue) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(ue);
                        if url_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "net-get url must be Str");
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(url)) = &args[1] {
                            let Some(req_host) = extract_url_host(url) else {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Invalid URL literal '{url}' for net-get"),
                                );
                                return None;
                            };
                            if !host_matches(req_host, &host) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!(
                                        "Unauthorized host '{req_host}' is outside NetCap(host=\"{host}\")"
                                    ),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::NetPost => {
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", "net-post expects (cap, url, body)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "net-post");
                        let CapType::NetCap { host, methods } = cap else {
                            self.emit("E_CAP_MISSING", "net-post requires NetCap");
                            return None;
                        };
                        if !methods.iter().any(|m| m == "POST") {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("NetCap for '{}' does not allow HTTP method POST", host),
                            );
                            return None;
                        }
                        let (url_ty, ue) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (body_ty, be) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(ue);
                        effs.extend(be);
                        if url_ty.base != BaseType::Str || body_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "net-post url and body must be Str");
                            return None;
                        }
                        if url_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "net-post URL must be Trusted (sanitize first)",
                            );
                            return None;
                        }
                        if body_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted value cannot flow into sensitive sink 'net-post' without Sanitizer",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(url)) = &args[1] {
                            let Some(req_host) = extract_url_host(url) else {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Invalid URL literal '{url}' for net-post"),
                                );
                                return None;
                            };
                            if !host_matches(req_host, &host) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!(
                                        "Unauthorized host '{req_host}' is outside NetCap(host=\"{host}\")"
                                    ),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::FsRead => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "fs-read expects (cap, path)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "fs-read");
                        let CapType::FsCap { dir, mode } = cap else {
                            self.emit("E_CAP_MISSING", "fs-read requires FsCap");
                            return None;
                        };
                        if !mode.allows_read() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("FsCap(dir=\"{dir}\", mode=\"{}\") does not allow read", mode.as_str()),
                            );
                            return None;
                        }
                        let (path_ty, pe) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(pe);
                        if path_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "fs-read path must be Str");
                            return None;
                        }
                        if path_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "fs-read path must be Trusted (sanitize first)",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(path)) = &args[1] {
                            if !dir_subpath(path, &dir) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::FsWrite => {
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", "fs-write expects (cap, path, data)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "fs-write");
                        let CapType::FsCap { dir, mode } = cap else {
                            self.emit("E_CAP_MISSING", "fs-write requires FsCap");
                            return None;
                        };
                        if !mode.allows_write() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("FsCap(dir=\"{dir}\", mode=\"{}\") does not allow write", mode.as_str()),
                            );
                            return None;
                        }
                        let (path_ty, pe) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (data_ty, de) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(pe);
                        effs.extend(de);
                        if path_ty.base != BaseType::Str || data_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "fs-write path and data must be Str");
                            return None;
                        }
                        if path_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted path cannot flow into sensitive sink 'fs-write' without Sanitizer",
                            );
                            return None;
                        }
                        if data_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted value cannot flow into sensitive sink 'fs-write' without Sanitizer",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(path)) = &args[1] {
                            if !dir_subpath(path, &dir) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::trusted(BaseType::Unit), effs))
                    }
                    EffOp::ClockNow => {
                        if args.len() != 1 {
                            self.emit("E_TYPE_MISMATCH", "clock-now expects (cap)");
                            return None;
                        }
                        if !matches!(cap, CapType::ClockCap) {
                            self.emit("E_CAP_MISSING", "clock-now requires ClockCap");
                            return None;
                        }
                        Some((TaintedType::trusted(BaseType::Int), effs))
                    }
                    EffOp::RequestApproval => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "request-approval expects (cap, prompt)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "request-approval");
                        if !matches!(cap, CapType::ApprovalCap { .. }) {
                            self.emit("E_CAP_MISSING", "request-approval requires ApprovalCap");
                            return None;
                        }
                        let (prompt_ty, pe) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(pe);
                        if prompt_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "request-approval prompt must be Str");
                            return None;
                        }
                        if prompt_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "request-approval prompt must be Trusted",
                            );
                            return None;
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::McpCall => {
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", "mcp-call expects (cap, tool, payload)");
                            return None;
                        }
                        let CapType::McpCap {
                            server,
                            tools,
                            clearance: _,
                        } = cap
                        else {
                            self.emit("E_CAP_MISSING", "mcp-call requires McpCap");
                            return None;
                        };
                        let (tool_ty, te) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (payload_ty, pe) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(te);
                        effs.extend(pe);
                        if tool_ty.base != BaseType::Str || payload_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "mcp-call tool and payload must be Str");
                            return None;
                        }
                        if tool_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "mcp-call tool name must be Trusted (cannot be selected by untrusted data)",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(tool_name)) = &args[1] {
                            if !tools.iter().any(|t| t == tool_name) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!(
                                        "MCP tool '{tool_name}' is not allowed by McpCap(server=\"{server}\", tools={tools:?})"
                                    ),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::BreakGlass => {
                        if args.len() != 4 {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                "break-glass expects (cap, scope, reason, summary)",
                            );
                            return None;
                        }
                        self.require_trusted_pc(pc, "break-glass");
                        let CapType::BreakGlassCap {
                            scope: allowed_scope,
                            max_uses,
                            ..
                        } = cap
                        else {
                            self.emit("E_CAP_MISSING", "break-glass requires BreakGlassCap");
                            return None;
                        };
                        if max_uses == 0 {
                            self.emit(
                                "E_BREAK_GLASS_EXHAUSTED",
                                "BreakGlassCap has 0 remaining uses",
                            );
                            return None;
                        }
                        let (scope_ty, se) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (reason_ty, re) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        let (summary_ty, sme) = self.check_expr(&args[3], env, pc, allowed_effs)?;
                        effs.extend(se);
                        effs.extend(re);
                        effs.extend(sme);
                        if scope_ty.base != BaseType::Str
                            || reason_ty.base != BaseType::Str
                            || summary_ty.base != BaseType::Str
                        {
                            self.emit(
                                "E_TYPE_MISMATCH",
                                "break-glass scope, reason, and summary must be Str",
                            );
                            return None;
                        }
                        if scope_ty.taint != Taint::Trusted
                            || reason_ty.taint != Taint::Trusted
                            || summary_ty.taint != Taint::Trusted
                        {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "break-glass scope, reason, and summary must all be Trusted",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(req_scope)) = &args[1] {
                            if !scope_matches(req_scope, &allowed_scope) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!(
                                        "Break-glass scope '{req_scope}' exceeds BreakGlassCap(scope=\"{allowed_scope}\")"
                                    ),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::trusted(BaseType::Bool), effs))
                    }
                    EffOp::FsExists => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "fs-exists expects (cap, path)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "fs-exists");
                        let CapType::FsCap { dir, mode } = cap else {
                            self.emit("E_CAP_MISSING", "fs-exists requires FsCap");
                            return None;
                        };
                        if !mode.allows_read() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("FsCap(dir=\"{dir}\", mode=\"{}\") does not allow read", mode.as_str()),
                            );
                            return None;
                        }
                        let (path_ty, pe) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(pe);
                        if path_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "fs-exists path must be Str");
                            return None;
                        }
                        if path_ty.taint != Taint::Trusted {
                            self.emit("E_TAINT_SINK_VIOLATION", "fs-exists path must be Trusted");
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(path)) = &args[1] {
                            if !dir_subpath(path, &dir) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::trusted(BaseType::Bool), effs))
                    }
                    EffOp::FsList => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "fs-list expects (cap, dir)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "fs-list");
                        let CapType::FsCap { dir, mode } = cap else {
                            self.emit("E_CAP_MISSING", "fs-list requires FsCap");
                            return None;
                        };
                        if !mode.allows_read() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("FsCap(dir=\"{dir}\", mode=\"{}\") does not allow read", mode.as_str()),
                            );
                            return None;
                        }
                        let (path_ty, pe) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(pe);
                        if path_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "fs-list dir must be Str");
                            return None;
                        }
                        if path_ty.taint != Taint::Trusted {
                            self.emit("E_TAINT_SINK_VIOLATION", "fs-list dir must be Trusted");
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(path)) = &args[1] {
                            if !dir_subpath(path, &dir) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::List(Box::new(BaseType::Str))), effs))
                    }
                    EffOp::FsAppend => {
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", "fs-append expects (cap, path, data)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "fs-append");
                        let CapType::FsCap { dir, mode } = cap else {
                            self.emit("E_CAP_MISSING", "fs-append requires FsCap");
                            return None;
                        };
                        if !mode.allows_write() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("FsCap(dir=\"{dir}\", mode=\"{}\") does not allow write", mode.as_str()),
                            );
                            return None;
                        }
                        let (path_ty, pe) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (data_ty, de) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(pe);
                        effs.extend(de);
                        if path_ty.base != BaseType::Str || data_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "fs-append path and data must be Str");
                            return None;
                        }
                        if path_ty.taint != Taint::Trusted || data_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted value cannot flow into sensitive sink 'fs-append' without Sanitizer",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(path)) = &args[1] {
                            if !dir_subpath(path, &dir) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Path '{path}' escapes FsCap(dir=\"{dir}\")"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::trusted(BaseType::Unit), effs))
                    }
                    EffOp::CliArgs => {
                        if args.len() != 1 {
                            self.emit("E_TYPE_MISMATCH", "cli-args expects (cap)");
                            return None;
                        }
                        let CapType::CliCap { allow_args, .. } = cap else {
                            self.emit("E_CAP_MISSING", "cli-args requires CliCap");
                            return None;
                        };
                        if !allow_args {
                            self.emit("E_CAP_SCOPE_VIOLATION", "CliCap does not allow reading CLI args");
                            return None;
                        }
                        Some((TaintedType::untrusted(BaseType::List(Box::new(BaseType::Str))), effs))
                    }
                    EffOp::CliArg => {
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", "cli-arg expects (cap, index, default)");
                            return None;
                        }
                        let CapType::CliCap { allow_args, .. } = cap else {
                            self.emit("E_CAP_MISSING", "cli-arg requires CliCap");
                            return None;
                        };
                        if !allow_args {
                            self.emit("E_CAP_SCOPE_VIOLATION", "CliCap does not allow reading CLI args");
                            return None;
                        }
                        let (idx_ty, ie) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (def_ty, de) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(ie);
                        effs.extend(de);
                        if idx_ty.base != BaseType::Int || def_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "cli-arg expects (cap, Int, Str)");
                            return None;
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::CliEnv => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "cli-env expects (cap, var_name)");
                            return None;
                        }
                        let CapType::CliCap { allow_env, .. } = cap else {
                            self.emit("E_CAP_MISSING", "cli-env requires CliCap");
                            return None;
                        };
                        let (key_ty, ke) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(ke);
                        if key_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "cli-env variable name must be Str");
                            return None;
                        }
                        if key_ty.taint != Taint::Trusted {
                            self.emit("E_TAINT_SINK_VIOLATION", "cli-env variable name must be Trusted");
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(var_name)) = &args[1] {
                            if !allow_env.iter().any(|k| k == var_name) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Environment variable '{var_name}' is not allowed by CliCap(allow-env={allow_env:?})"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::CliPrint | EffOp::CliEprint => {
                        let op_name = if *op == EffOp::CliPrint { "cli-print" } else { "cli-eprint" };
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", format!("{op_name} expects (cap, message)"));
                            return None;
                        }
                        self.require_trusted_pc(pc, op_name);
                        let CapType::CliCap { allow_stdio, .. } = cap else {
                            self.emit("E_CAP_MISSING", format!("{op_name} requires CliCap"));
                            return None;
                        };
                        if !allow_stdio {
                            self.emit("E_CAP_SCOPE_VIOLATION", format!("CliCap does not allow stdio for {op_name}"));
                            return None;
                        }
                        let (msg_ty, me) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(me);
                        if msg_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", format!("{op_name} message must be Str"));
                            return None;
                        }
                        if msg_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                format!("Untrusted value cannot flow into '{op_name}' without Sanitizer"),
                            );
                            return None;
                        }
                        Some((TaintedType::trusted(BaseType::Unit), effs))
                    }
                    EffOp::CliReadLine => {
                        if args.len() != 1 {
                            self.emit("E_TYPE_MISMATCH", "cli-read-line expects (cap)");
                            return None;
                        }
                        let CapType::CliCap { allow_stdio, .. } = cap else {
                            self.emit("E_CAP_MISSING", "cli-read-line requires CliCap");
                            return None;
                        };
                        if !allow_stdio {
                            self.emit("E_CAP_SCOPE_VIOLATION", "CliCap does not allow stdio");
                            return None;
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::ProcExec => {
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", "proc-exec expects (cap, bin, args_list)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "proc-exec");
                        let CapType::ProcCap { bins } = cap else {
                            self.emit("E_CAP_MISSING", "proc-exec requires ProcCap");
                            return None;
                        };
                        let (bin_ty, be) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (argv_ty, ae) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(be);
                        effs.extend(ae);
                        if bin_ty.base != BaseType::Str
                            || argv_ty.base != BaseType::List(Box::new(BaseType::Str))
                        {
                            self.emit("E_TYPE_MISMATCH", "proc-exec expects (cap, Str, List<Str>)");
                            return None;
                        }
                        if bin_ty.taint != Taint::Trusted || argv_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted binary or argument list cannot flow into sensitive sink 'proc-exec' without Sanitizer",
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(bin_name)) = &args[1] {
                            if !bins.iter().any(|b| b == bin_name) {
                                self.emit(
                                    "E_CAP_SCOPE_VIOLATION",
                                    format!("Binary '{bin_name}' is not allowed by ProcCap(bins={bins:?})"),
                                );
                                return None;
                            }
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::SqlExec | EffOp::SqlQuery => {
                        let is_exec = *op == EffOp::SqlExec;
                        let op_name = if is_exec { "sql-exec" } else { "sql-query" };
                        if args.len() != 3 {
                            self.emit("E_TYPE_MISMATCH", format!("{op_name} expects (cap, sql, params_list)"));
                            return None;
                        }
                        self.require_trusted_pc(pc, op_name);
                        let CapType::SqlCap { db, tables, mode } = cap else {
                            self.emit("E_CAP_MISSING", format!("{op_name} requires SqlCap"));
                            return None;
                        };
                        if is_exec && !mode.allows_write() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("SqlCap(db=\"{db}\", mode=\"{}\") does not allow write", mode.as_str()),
                            );
                            return None;
                        }
                        if !is_exec && !mode.allows_read() {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                format!("SqlCap(db=\"{db}\", mode=\"{}\") does not allow read", mode.as_str()),
                            );
                            return None;
                        }
                        let (sql_ty, se) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        let (params_ty, pe) = self.check_expr(&args[2], env, pc, allowed_effs)?;
                        effs.extend(se);
                        effs.extend(pe);
                        if sql_ty.base != BaseType::Str
                            || params_ty.base != BaseType::List(Box::new(BaseType::Str))
                        {
                            self.emit("E_TYPE_MISMATCH", format!("{op_name} expects (cap, Str, List<Str>)"));
                            return None;
                        }
                        if sql_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                format!("Untrusted SQL query string blocked at '{op_name}' sink (use Trusted SQL + parameterized params)"),
                            );
                            return None;
                        }
                        if params_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                format!("Untrusted SQL parameters blocked at '{op_name}' sink (sanitize with 'sql-param' / 'alnum-ident' / 'int-str')"),
                            );
                            return None;
                        }
                        if let Expr::Lit(Literal::Str(sql_lit)) = &args[1] {
                            match extract_sql_tables(sql_lit) {
                                Err(msg) => {
                                    self.emit("E_CAP_SCOPE_VIOLATION", msg);
                                    return None;
                                }
                                Ok(referenced) => {
                                    for tbl in referenced {
                                        if !tables.iter().any(|t| t.eq_ignore_ascii_case(&tbl)) {
                                            self.emit(
                                                "E_CAP_SCOPE_VIOLATION",
                                                format!(
                                                    "SQL table '{tbl}' is outside SqlCap(db=\"{db}\", tables={tables:?})"
                                                ),
                                            );
                                            return None;
                                        }
                                    }
                                }
                            }
                        }
                        if is_exec {
                            Some((TaintedType::trusted(BaseType::Int), effs))
                        } else {
                            Some((TaintedType::untrusted(BaseType::Str), effs))
                        }
                    }
                    EffOp::TuiRender => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "tui-render expects (cap, scene_json)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "tui-render");
                        let CapType::TuiCap { max_fps, .. } = cap else {
                            self.emit("E_CAP_MISSING", "tui-render requires TuiCap");
                            return None;
                        };
                        if max_fps == 0 {
                            self.emit("E_CAP_SCOPE_VIOLATION", "TuiCap max-fps must be > 0");
                            return None;
                        }
                        let (scene_ty, se) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(se);
                        if scene_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "tui-render scene_json must be Str");
                            return None;
                        }
                        if scene_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted TUI scene blocked at 'tui-render' sink (prevents ANSI/OSC escape injection; sanitize first)",
                            );
                            return None;
                        }
                        Some((TaintedType::trusted(BaseType::Str), effs))
                    }
                    EffOp::TuiPollKey => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "tui-poll-key expects (cap, timeout_ms)");
                            return None;
                        }
                        let CapType::TuiCap { allow_input, .. } = cap else {
                            self.emit("E_CAP_MISSING", "tui-poll-key requires TuiCap");
                            return None;
                        };
                        if !allow_input {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                "TuiCap does not allow keyboard input (:allow-input false)",
                            );
                            return None;
                        }
                        let (ms_ty, me) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(me);
                        if ms_ty.base != BaseType::Int {
                            self.emit("E_TYPE_MISMATCH", "tui-poll-key timeout_ms must be Int");
                            return None;
                        }
                        Some((TaintedType::untrusted(BaseType::Str), effs))
                    }
                    EffOp::GuiRenderFrame => {
                        if args.len() != 2 {
                            self.emit("E_TYPE_MISMATCH", "gui-render-frame expects (cap, scene_json)");
                            return None;
                        }
                        self.require_trusted_pc(pc, "gui-render-frame");
                        let CapType::GuiCap {
                            width,
                            height,
                            max_fps,
                            ..
                        } = cap
                        else {
                            self.emit("E_CAP_MISSING", "gui-render-frame requires GuiCap");
                            return None;
                        };
                        if width == 0 || height == 0 || max_fps == 0 {
                            self.emit(
                                "E_CAP_SCOPE_VIOLATION",
                                "GuiCap width, height, and max-fps must be > 0",
                            );
                            return None;
                        }
                        let (scene_ty, se) = self.check_expr(&args[1], env, pc, allowed_effs)?;
                        effs.extend(se);
                        if scene_ty.base != BaseType::Str {
                            self.emit("E_TYPE_MISMATCH", "gui-render-frame scene_json must be Str");
                            return None;
                        }
                        if scene_ty.taint != Taint::Trusted {
                            self.emit(
                                "E_TAINT_SINK_VIOLATION",
                                "Untrusted GUI scene blocked at 'gui-render-frame' sink (sanitize user/LLM text first)",
                            );
                            return None;
                        }
                        Some((TaintedType::trusted(BaseType::Str), effs))
                    }
                    EffOp::Infer | EffOp::RequestCapGrant | EffOp::HttpServe | EffOp::GuiRun => {
                        self.emit("E_TYPE_MISMATCH", "Invalid special perform syntax");
                        None
                    }
                }
            }
            Expr::PerformHttpServe {
                cap_var,
                handler_fn,
                handler_caps,
            } => {
                self.require_eff(Eff::Http, allowed_effs);
                self.require_trusted_pc(pc, "http-serve");
                let cap = self.lookup_cap(&Expr::Var(cap_var.clone()), env)?;
                if !matches!(cap, CapType::HttpServerCap { .. }) {
                    self.emit("E_CAP_MISSING", "http-serve requires HttpServerCap");
                    return None;
                }
                let Some(sig) = self.fn_sigs.get(handler_fn).cloned() else {
                    self.emit(
                        "E_UNBOUND_VAR",
                        format!("HTTP handler function '{handler_fn}' is not defined"),
                    );
                    return None;
                };
                if sig.params.len() != 1
                    || sig.params[0].base != BaseType::Named("HttpRequest".into())
                    || sig.params[0].taint != Taint::Untrusted
                {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!(
                            "HTTP handler '{handler_fn}' must take exactly (req HttpRequest@Untrusted)"
                        ),
                    );
                    return None;
                }
                if sig.ret.base != BaseType::Named("HttpResponse".into())
                    || sig.ret.taint != Taint::Trusted
                {
                    self.emit(
                        "E_TAINT_RETURN_MISMATCH",
                        format!(
                            "HTTP handler '{handler_fn}' must return HttpResponse@Trusted"
                        ),
                    );
                    return None;
                }
                if handler_caps.len() != sig.caps.len() {
                    self.emit(
                        "E_CAP_MISSING",
                        format!(
                            "http-serve handler '{handler_fn}' requires {} capabilities, got {}",
                            sig.caps.len(),
                            handler_caps.len()
                        ),
                    );
                    return None;
                }
                for (cap_expr, required) in handler_caps.iter().zip(sig.caps.iter()) {
                    let provided = self.lookup_cap(cap_expr, env)?;
                    if !required.attenuates(&provided) {
                        self.emit(
                            "E_CAP_SCOPE_VIOLATION",
                            format!(
                                "Capability {:?} passed to HTTP handler '{handler_fn}' does not satisfy {:?}",
                                provided, required
                            ),
                        );
                        return None;
                    }
                }
                let mut effs = BTreeSet::new();
                effs.insert(Eff::Http);
                for e in sig.effs {
                    self.require_eff(e, allowed_effs);
                    effs.insert(e);
                }
                Some((TaintedType::trusted(BaseType::Unit), effs))
            }
            Expr::PerformGuiRun {
                cap_var,
                handler_fn,
                handler_caps,
            } => {
                self.require_eff(Eff::Gui, allowed_effs);
                self.require_trusted_pc(pc, "gui-run");
                let cap = self.lookup_cap(&Expr::Var(cap_var.clone()), env)?;
                let CapType::GuiCap {
                    width,
                    height,
                    max_fps,
                    ..
                } = cap
                else {
                    self.emit("E_CAP_MISSING", "gui-run requires GuiCap");
                    return None;
                };
                if width == 0 || height == 0 || max_fps == 0 {
                    self.emit(
                        "E_CAP_SCOPE_VIOLATION",
                        "GuiCap width, height, and max-fps must be > 0",
                    );
                    return None;
                }
                let Some(sig) = self.fn_sigs.get(handler_fn).cloned() else {
                    self.emit(
                        "E_UNBOUND_VAR",
                        format!("GUI handler function '{handler_fn}' is not defined"),
                    );
                    return None;
                };
                if sig.params.len() != 1
                    || sig.params[0].base != BaseType::Named("GuiEvent".into())
                    || sig.params[0].taint != Taint::Untrusted
                {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!(
                            "GUI handler '{handler_fn}' must take exactly (ev GuiEvent@Untrusted)"
                        ),
                    );
                    return None;
                }
                if sig.ret.base != BaseType::Str || sig.ret.taint != Taint::Trusted {
                    self.emit(
                        "E_TAINT_RETURN_MISMATCH",
                        format!("GUI handler '{handler_fn}' must return Str@Trusted (GPU scene JSON)"),
                    );
                    return None;
                }
                if handler_caps.len() != sig.caps.len() {
                    self.emit(
                        "E_CAP_MISSING",
                        format!(
                            "gui-run handler '{handler_fn}' requires {} capabilities, got {}",
                            sig.caps.len(),
                            handler_caps.len()
                        ),
                    );
                    return None;
                }
                for (cap_expr, required) in handler_caps.iter().zip(sig.caps.iter()) {
                    let provided = self.lookup_cap(cap_expr, env)?;
                    if !required.attenuates(&provided) {
                        self.emit(
                            "E_CAP_SCOPE_VIOLATION",
                            format!(
                                "Capability {:?} passed to GUI handler '{handler_fn}' does not satisfy {:?}",
                                provided, required
                            ),
                        );
                        return None;
                    }
                }
                let mut effs = BTreeSet::new();
                effs.insert(Eff::Gui);
                for e in sig.effs {
                    self.require_eff(e, allowed_effs);
                    effs.insert(e);
                }
                Some((TaintedType::trusted(BaseType::Str), effs))
            }
            Expr::Handle {
                body,
                ret_var,
                ret_body,
                op_clauses,
            } => {
                let mut inner_allowed = allowed_effs.clone();
                let mut handled_effs = BTreeSet::new();
                for oc in op_clauses {
                    inner_allowed.insert(oc.eff);
                    handled_effs.insert(oc.eff);
                }
                let (body_ty, body_effs) = self.check_expr(body, env, pc, &inner_allowed)?;

                let mut ret_env = env.clone();
                ret_env.insert(ret_var.clone(), Binding::Val(body_ty));
                let (out_ty, mut out_effs) =
                    self.check_expr(ret_body, &ret_env, pc, allowed_effs)?;

                for e in body_effs {
                    if !handled_effs.contains(&e) {
                        out_effs.insert(e);
                    }
                }

                for oc in op_clauses {
                    let (arg_ty, resume_in_ty) = match oc.op {
                        EffOp::NetGet => (
                            TaintedType::untrusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::NetPost => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::FsRead => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::FsWrite | EffOp::FsAppend => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::trusted(BaseType::Unit),
                        ),
                        EffOp::FsExists => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::trusted(BaseType::Bool),
                        ),
                        EffOp::FsList => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::List(Box::new(BaseType::Str))),
                        ),
                        EffOp::ClockNow => (
                            TaintedType::trusted(BaseType::Unit),
                            TaintedType::trusted(BaseType::Int),
                        ),
                        EffOp::RequestApproval | EffOp::RequestCapGrant => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::Infer | EffOp::McpCall => (
                            TaintedType::untrusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::BreakGlass => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::trusted(BaseType::Bool),
                        ),
                        EffOp::CliArgs => (
                            TaintedType::trusted(BaseType::Unit),
                            TaintedType::untrusted(BaseType::List(Box::new(BaseType::Str))),
                        ),
                        EffOp::CliArg | EffOp::CliEnv | EffOp::CliReadLine | EffOp::TuiPollKey => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::CliPrint | EffOp::CliEprint | EffOp::HttpServe => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::trusted(BaseType::Unit),
                        ),
                        EffOp::TuiRender | EffOp::GuiRenderFrame | EffOp::GuiRun => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::trusted(BaseType::Str),
                        ),
                        EffOp::ProcExec | EffOp::SqlQuery => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::untrusted(BaseType::Str),
                        ),
                        EffOp::SqlExec => (
                            TaintedType::trusted(BaseType::Str),
                            TaintedType::trusted(BaseType::Int),
                        ),
                    };
                    let mut h_env = env.clone();
                    h_env.insert(oc.arg_name.clone(), Binding::Val(arg_ty));
                    h_env.insert(
                        oc.cont_name.clone(),
                        Binding::Cont {
                            input: resume_in_ty,
                            output: out_ty.clone(),
                        },
                    );
                    let (clause_ty, clause_effs) =
                        self.check_expr(&oc.body, &h_env, pc, allowed_effs)?;
                    out_effs.extend(clause_effs);
                    if clause_ty.base != out_ty.base {
                        self.emit(
                            "E_TYPE_MISMATCH",
                            format!(
                                "Handler clause ({:?} {:?}) returns {:?}, expected {:?}",
                                oc.eff, oc.op, clause_ty.base, out_ty.base
                            ),
                        );
                        return None;
                    }
                }
                Some((out_ty, out_effs))
            }
            Expr::Resume { cont_var, value } => {
                let Some(Binding::Cont { input, output }) = env.get(cont_var).cloned() else {
                    self.emit(
                        "E_UNBOUND_VAR",
                        format!("Continuation '{}' is not in scope", cont_var),
                    );
                    return None;
                };
                let (val_ty, effs) = self.check_expr(value, env, pc, allowed_effs)?;
                if val_ty.base != input.base {
                    self.emit(
                        "E_TYPE_MISMATCH",
                        format!(
                            "resume '{}' expects {:?}, got {:?}",
                            cont_var, input.base, val_ty.base
                        ),
                    );
                    return None;
                }
                if !val_ty.taint.flows_to(input.taint) {
                    self.emit(
                        "E_TAINT_SINK_VIOLATION",
                        format!(
                            "resume '{}' expects taint {:?}, got {:?}",
                            cont_var, input.taint, val_ty.taint
                        ),
                    );
                    return None;
                }
                Some((output, effs))
            }
            Expr::Seq(exprs) => {
                let mut effs = BTreeSet::new();
                let mut last = TaintedType::trusted(BaseType::Unit);
                for e in exprs {
                    let (t, ef) = self.check_expr(e, env, pc, allowed_effs)?;
                    effs.extend(ef);
                    last = t;
                }
                Some((last, effs))
            }
        }
    }

    fn check_std(
        &mut self,
        op: StdOp,
        args: &[Expr],
        env: &BTreeMap<String, Binding>,
        pc: Taint,
        allowed_effs: &BTreeSet<Eff>,
    ) -> Option<(TaintedType, BTreeSet<Eff>)> {
        let mut effs = BTreeSet::new();
        let mut arg_tys = Vec::with_capacity(args.len());
        let mut agg_taint = Taint::Trusted;
        for a in args {
            let (at, ae) = self.check_expr(a, env, pc, allowed_effs)?;
            effs.extend(ae);
            agg_taint = agg_taint.join(at.taint);
            arg_tys.push(at);
        }

        let check_arity = |this: &mut Self, expected: usize, name: &str| -> bool {
            if arg_tys.len() != expected {
                this.emit(
                    "E_TYPE_MISMATCH",
                    format!("std '{name}' expects {expected} arguments, got {}", arg_tys.len()),
                );
                false
            } else {
                true
            }
        };

        let out_base = match op {
            StdOp::Not => {
                if !check_arity(self, 1, "not") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Bool {
                    self.emit("E_TYPE_MISMATCH", "std 'not' expects Bool");
                    return None;
                }
                BaseType::Bool
            }
            StdOp::StrLen => {
                if !check_arity(self, 1, "str-len") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std 'str-len' expects Str");
                    return None;
                }
                BaseType::Int
            }
            StdOp::StrContains | StdOp::StrStartsWith | StdOp::StrEndsWith | StdOp::RegexMatch | StdOp::MapHas => {
                if !check_arity(self, 2, "str predicate") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str || arg_tys[1].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std string predicate expects (Str, Str)");
                    return None;
                }
                BaseType::Bool
            }
            StdOp::StrTrim
            | StdOp::StrLower
            | StdOp::StrUpper
            | StdOp::JsonEscape
            | StdOp::Blake3
            | StdOp::Base64Encode
            | StdOp::Base64Decode
            | StdOp::HexEncode
            | StdOp::UrlEncode
            | StdOp::PathBasename
            | StdOp::PathDirname
            | StdOp::PathExt => {
                if !check_arity(self, 1, "str transform") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std string transform expects Str");
                    return None;
                }
                BaseType::Str
            }
            StdOp::StrSplit => {
                if !check_arity(self, 2, "str-split") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str || arg_tys[1].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std 'str-split' expects (Str, Str)");
                    return None;
                }
                BaseType::List(Box::new(BaseType::Str))
            }
            StdOp::StrReplace | StdOp::RegexReplace | StdOp::MapSet => {
                if !check_arity(self, 3, "str 3-arg op") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str
                    || arg_tys[1].base != BaseType::Str
                    || arg_tys[2].base != BaseType::Str
                {
                    self.emit("E_TYPE_MISMATCH", "std 3-arg string op expects (Str, Str, Str)");
                    return None;
                }
                BaseType::Str
            }
            StdOp::StrSlice => {
                if !check_arity(self, 3, "str-slice") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str
                    || arg_tys[1].base != BaseType::Int
                    || arg_tys[2].base != BaseType::Int
                {
                    self.emit("E_TYPE_MISMATCH", "std 'str-slice' expects (Str, Int, Int)");
                    return None;
                }
                BaseType::Str
            }
            StdOp::IntToStr | StdOp::TimeIso => {
                if !check_arity(self, 1, "int-to-str/time-iso") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Int {
                    self.emit("E_TYPE_MISMATCH", "std int formatter expects Int");
                    return None;
                }
                BaseType::Str
            }
            StdOp::StrToInt => {
                if !check_arity(self, 2, "str-to-int") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str || arg_tys[1].base != BaseType::Int {
                    self.emit("E_TYPE_MISMATCH", "std 'str-to-int' expects (Str, default_Int)");
                    return None;
                }
                BaseType::Int
            }
            StdOp::MathAbs => {
                if !check_arity(self, 1, "math-abs") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Int {
                    self.emit("E_TYPE_MISMATCH", "std 'math-abs' expects Int");
                    return None;
                }
                BaseType::Int
            }
            StdOp::MathMin | StdOp::MathMax | StdOp::MathPow => {
                if !check_arity(self, 2, "math binary") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Int || arg_tys[1].base != BaseType::Int {
                    self.emit("E_TYPE_MISMATCH", "std math op expects (Int, Int)");
                    return None;
                }
                BaseType::Int
            }
            StdOp::MathClamp => {
                if !check_arity(self, 3, "math-clamp") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Int
                    || arg_tys[1].base != BaseType::Int
                    || arg_tys[2].base != BaseType::Int
                {
                    self.emit("E_TYPE_MISMATCH", "std 'math-clamp' expects (Int, Int, Int)");
                    return None;
                }
                BaseType::Int
            }
            StdOp::ListLen => {
                if !check_arity(self, 1, "list-len") {
                    return None;
                }
                if !matches!(arg_tys[0].base, BaseType::List(_)) {
                    self.emit("E_TYPE_MISMATCH", "std 'list-len' expects List<T>");
                    return None;
                }
                BaseType::Int
            }
            StdOp::ListReverse => {
                if !check_arity(self, 1, "list-reverse") {
                    return None;
                }
                if !matches!(arg_tys[0].base, BaseType::List(_)) {
                    self.emit("E_TYPE_MISMATCH", "std 'list-reverse' expects List<T>");
                    return None;
                }
                arg_tys[0].base.clone()
            }
            StdOp::ListConcat => {
                if !check_arity(self, 2, "list-concat") {
                    return None;
                }
                if !matches!(arg_tys[0].base, BaseType::List(_)) || arg_tys[0].base != arg_tys[1].base {
                    self.emit("E_TYPE_MISMATCH", "std 'list-concat' expects (List<T>, List<T>)");
                    return None;
                }
                arg_tys[0].base.clone()
            }
            StdOp::ListGet => {
                if !check_arity(self, 3, "list-get") {
                    return None;
                }
                let BaseType::List(elem) = &arg_tys[0].base else {
                    self.emit("E_TYPE_MISMATCH", "std 'list-get' first argument must be List<T>");
                    return None;
                };
                if arg_tys[1].base != BaseType::Int {
                    self.emit("E_TYPE_MISMATCH", "std 'list-get' index must be Int");
                    return None;
                }
                if &arg_tys[2].base != elem.as_ref() {
                    self.emit("E_TYPE_MISMATCH", "std 'list-get' default must match list element type");
                    return None;
                }
                elem.as_ref().clone()
            }
            StdOp::ListPush => {
                if !check_arity(self, 2, "list-push") {
                    return None;
                }
                let BaseType::List(elem) = &arg_tys[0].base else {
                    self.emit("E_TYPE_MISMATCH", "std 'list-push' first argument must be List<T>");
                    return None;
                };
                if &arg_tys[1].base != elem.as_ref() {
                    self.emit("E_TYPE_MISMATCH", "std 'list-push' value must match list element type");
                    return None;
                }
                arg_tys[0].base.clone()
            }
            StdOp::ListJoin => {
                if !check_arity(self, 2, "list-join") {
                    return None;
                }
                if arg_tys[0].base != BaseType::List(Box::new(BaseType::Str))
                    || arg_tys[1].base != BaseType::Str
                {
                    self.emit("E_TYPE_MISMATCH", "std 'list-join' expects (List<Str>, Str)");
                    return None;
                }
                BaseType::Str
            }
            StdOp::ListContains => {
                if !check_arity(self, 2, "list-contains") {
                    return None;
                }
                let BaseType::List(elem) = &arg_tys[0].base else {
                    self.emit("E_TYPE_MISMATCH", "std 'list-contains' first argument must be List<T>");
                    return None;
                };
                if &arg_tys[1].base != elem.as_ref() {
                    self.emit("E_TYPE_MISMATCH", "std 'list-contains' needle must match list element type");
                    return None;
                }
                BaseType::Bool
            }
            StdOp::JsonGet
            | StdOp::RegexFind
            | StdOp::PathJoin
            | StdOp::MapGet
            | StdOp::JsonArrayPush => {
                if !check_arity(self, 2, "str 2-arg op") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str || arg_tys[1].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std 2-arg string op expects (Str, Str)");
                    return None;
                }
                BaseType::Str
            }
            StdOp::MapKeys => {
                if !check_arity(self, 1, "map-keys") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std 'map-keys' expects Str");
                    return None;
                }
                BaseType::List(Box::new(BaseType::Str))
            }
            StdOp::JsonObj => {
                if !arg_tys.len().is_multiple_of(2) {
                    self.emit("E_TYPE_MISMATCH", "std 'json-obj' expects even number of (key val) args");
                    return None;
                }
                for pair in arg_tys.chunks(2) {
                    if pair[0].base != BaseType::Str {
                        self.emit("E_TYPE_MISMATCH", "std 'json-obj' keys must be Str");
                        return None;
                    }
                    if !matches!(
                        pair[1].base,
                        BaseType::Str | BaseType::Int | BaseType::Bool
                    ) {
                        self.emit("E_TYPE_MISMATCH", "std 'json-obj' values must be Str, Int, or Bool");
                        return None;
                    }
                }
                BaseType::Str
            }
            StdOp::JsonArrayLen => {
                if !check_arity(self, 1, "json-array-len") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str {
                    self.emit("E_TYPE_MISMATCH", "std 'json-array-len' expects Str");
                    return None;
                }
                BaseType::Int
            }
            StdOp::JsonArrayGet => {
                if !check_arity(self, 2, "json-array-get") {
                    return None;
                }
                if arg_tys[0].base != BaseType::Str || arg_tys[1].base != BaseType::Int {
                    self.emit("E_TYPE_MISMATCH", "std 'json-array-get' expects (json_Str, index_Int)");
                    return None;
                }
                BaseType::Str
            }
        };

        Some((
            TaintedType {
                base: out_base,
                taint: agg_taint,
            },
            effs,
        ))
    }
}

pub fn check_module(module: &Module) -> CheckReport {
    Checker::new(module).check_all()
}
