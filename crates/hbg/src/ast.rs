use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    pub schemas: Vec<SchemaDecl>,
    pub functions: Vec<FnDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDecl {
    pub name: String,
    pub fields: Vec<FieldDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDecl {
    pub name: String,
    pub ty: BaseType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<ParamDecl>,
    pub caps: Vec<CapParam>,
    pub effs: Vec<Eff>,
    pub ret: TaintedType,
    pub body: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamDecl {
    pub name: String,
    pub ty: TaintedType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapParam {
    pub name: String,
    pub cap: CapType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Taint {
    Trusted,
    Untrusted,
}

impl Taint {
    pub fn join(self, other: Taint) -> Taint {
        match (self, other) {
            (Taint::Trusted, Taint::Trusted) => Taint::Trusted,
            _ => Taint::Untrusted,
        }
    }

    pub fn flows_to(self, other: Taint) -> bool {
        matches!(
            (self, other),
            (Taint::Trusted, _) | (Taint::Untrusted, Taint::Untrusted)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintedType {
    pub base: BaseType,
    pub taint: Taint,
}

impl TaintedType {
    pub fn trusted(base: BaseType) -> Self {
        Self {
            base,
            taint: Taint::Trusted,
        }
    }

    pub fn untrusted(base: BaseType) -> Self {
        Self {
            base,
            taint: Taint::Untrusted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaseType {
    Unit,
    Bool,
    Int,
    Str,
    Named(String),
    Record(Vec<FieldDecl>),
    Fn {
        params: Vec<TaintedType>,
        caps: Vec<CapType>,
        effs: Vec<Eff>,
        ret: Box<TaintedType>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Eff {
    BreakGlass,
    Clock,
    Fs,
    HumanApproval,
    Infer,
    Mcp,
    Net,
}

impl Eff {
    pub fn discriminant(self) -> u8 {
        match self {
            Eff::Clock => 0,
            Eff::Fs => 1,
            Eff::HumanApproval => 2,
            Eff::Infer => 3,
            Eff::Net => 4,
            Eff::Mcp => 5,
            Eff::BreakGlass => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EffOp {
    NetGet,
    NetPost,
    FsRead,
    FsWrite,
    ClockNow,
    RequestApproval,
    RequestCapGrant,
    Infer,
    McpCall,
    BreakGlass,
}

impl EffOp {
    pub fn discriminant(self) -> u8 {
        match self {
            EffOp::NetGet => 0,
            EffOp::NetPost => 1,
            EffOp::FsRead => 2,
            EffOp::FsWrite => 3,
            EffOp::ClockNow => 4,
            EffOp::RequestApproval => 5,
            EffOp::Infer => 6,
            EffOp::McpCall => 7,
            EffOp::BreakGlass => 8,
            EffOp::RequestCapGrant => 9,
        }
    }

    pub fn expected_eff(self) -> Eff {
        match self {
            EffOp::NetGet | EffOp::NetPost => Eff::Net,
            EffOp::FsRead | EffOp::FsWrite => Eff::Fs,
            EffOp::ClockNow => Eff::Clock,
            EffOp::RequestApproval | EffOp::RequestCapGrant => Eff::HumanApproval,
            EffOp::Infer => Eff::Infer,
            EffOp::McpCall => Eff::Mcp,
            EffOp::BreakGlass => Eff::BreakGlass,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FsMode {
    Read,
    Write,
    ReadWrite,
}

impl FsMode {
    pub fn allows_read(self) -> bool {
        matches!(self, FsMode::Read | FsMode::ReadWrite)
    }

    pub fn allows_write(self) -> bool {
        matches!(self, FsMode::Write | FsMode::ReadWrite)
    }

    pub fn is_subset_of(self, parent: FsMode) -> bool {
        match (self, parent) {
            (_, FsMode::ReadWrite) => true,
            (FsMode::Read, FsMode::Read) => true,
            (FsMode::Write, FsMode::Write) => true,
            _ => false,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FsMode::Read => "r",
            FsMode::Write => "w",
            FsMode::ReadWrite => "rw",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapType {
    NetCap {
        host: String,
        methods: Vec<String>,
    },
    FsCap {
        dir: String,
        mode: FsMode,
    },
    LlmCap {
        max_tokens: u64,
    },
    ClockCap,
    ApprovalCap {
        channel: String,
    },
    McpCap {
        server: String,
        tools: Vec<String>,
        clearance: String,
    },
    BreakGlassCap {
        scope: String,
        audit_channel: String,
        max_uses: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Eq,
    Neq,
    Lt,
    Le,
    Concat,
    And,
    Or,
}

impl BinOp {
    pub fn tag(self) -> u8 {
        match self {
            BinOp::Add => 0,
            BinOp::Sub => 1,
            BinOp::Mul => 2,
            BinOp::Eq => 3,
            BinOp::Neq => 4,
            BinOp::Lt => 5,
            BinOp::Le => 6,
            BinOp::Concat => 7,
            BinOp::And => 8,
            BinOp::Or => 9,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Literal {
    Unit,
    Bool(bool),
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpClause {
    pub eff: Eff,
    pub op: EffOp,
    pub arg_name: String,
    pub cont_name: String,
    pub body: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expr {
    Lit(Literal),
    Var(String),
    Let {
        bindings: Vec<(String, Expr)>,
        body: Box<Expr>,
    },
    If {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Box<Expr>,
    },
    Lam {
        params: Vec<ParamDecl>,
        body: Box<Expr>,
    },
    Fix {
        name: String,
        params: Vec<ParamDecl>,
        ret: TaintedType,
        body: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    BinOp {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Record {
        schema: String,
        fields: Vec<(String, Expr)>,
    },
    Get {
        target: Box<Expr>,
        field: String,
    },
    Attenuate {
        cap_var: String,
        target: CapType,
    },
    Sanitize {
        policy: String,
        expr: Box<Expr>,
    },
    Perform {
        eff: Eff,
        op: EffOp,
        args: Vec<Expr>,
    },
    PerformInfer {
        cap_var: String,
        schema: BaseType,
        prompt: Box<Expr>,
        input: Box<Expr>,
    },
    PerformCapGrant {
        approval_cap: String,
        requested_cap: CapType,
        reason: Box<Expr>,
    },
    Handle {
        body: Box<Expr>,
        ret_var: String,
        ret_body: Box<Expr>,
        op_clauses: Vec<OpClause>,
    },
    Resume {
        cont_var: String,
        value: Box<Expr>,
    },
    Seq(Vec<Expr>),
}

/// Validates host containment (`hostMatch`): exact match or wildcard `*.domain` / subdomain suffix.
pub fn host_matches(child: &str, parent: &str) -> bool {
    if child.is_empty()
        || parent.is_empty()
        || child.contains('/')
        || child.contains('@')
        || child.contains(' ')
    {
        return false;
    }
    if child == parent {
        return true;
    }
    if let Some(base) = parent.strip_prefix("*.") {
        return child.ends_with(&format!(".{base}")) && child.len() > base.len() + 1;
    }
    false
}

/// Validates organizational clearance partial order:
/// `public ⊑ internal ⊑ <dept> ⊑ executive` (distinct departments are incomparable).
pub fn clearance_le(child: &str, parent: &str) -> bool {
    if child == parent || child == "public" || parent == "executive" {
        return true;
    }
    if child == "internal" && parent != "public" {
        return true;
    }
    false
}

/// Validates dotted scope containment (`"erp.po"` matches `"erp"` or `"erp.po"`).
pub fn scope_matches(child: &str, parent: &str) -> bool {
    if child.is_empty() || parent.is_empty() {
        return false;
    }
    child == parent || child.starts_with(&format!("{parent}."))
}

/// Validates clean absolute directory containment (`dirSubpath`), rejecting any `..` traversal.
pub fn dir_subpath(child: &str, parent: &str) -> bool {
    let Some(c_norm) = normalize_abs_path(child) else {
        return false;
    };
    let Some(p_norm) = normalize_abs_path(parent) else {
        return false;
    };
    if c_norm == p_norm {
        return true;
    }
    if p_norm == "/" {
        return c_norm.starts_with('/');
    }
    c_norm.starts_with(&format!("{p_norm}/"))
}

fn normalize_abs_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

/// Extracts the host portion of an `http://` or `https://` URL.
pub fn extract_url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

impl CapType {
    /// Checks `self ⪯_cap parent` (attenuation preorder).
    pub fn attenuates(&self, parent: &CapType) -> bool {
        match (self, parent) {
            (
                CapType::NetCap {
                    host: hc,
                    methods: mc,
                },
                CapType::NetCap {
                    host: hp,
                    methods: mp,
                },
            ) => {
                !mc.is_empty()
                    && host_matches(hc, hp)
                    && mc.iter().all(|m| mp.iter().any(|pm| pm == m))
            }
            (
                CapType::FsCap { dir: dc, mode: mc },
                CapType::FsCap { dir: dp, mode: mp },
            ) => dir_subpath(dc, dp) && mc.is_subset_of(*mp),
            (
                CapType::LlmCap { max_tokens: nc },
                CapType::LlmCap { max_tokens: np },
            ) => *nc > 0 && nc <= np,
            (CapType::ClockCap, CapType::ClockCap) => true,
            (
                CapType::ApprovalCap { channel: chc },
                CapType::ApprovalCap { channel: chp },
            ) => chc == chp,
            (
                CapType::McpCap {
                    server: sc,
                    tools: tc,
                    clearance: clc,
                },
                CapType::McpCap {
                    server: sp,
                    tools: tp,
                    clearance: clp,
                },
            ) => {
                sc == sp
                    && !tc.is_empty()
                    && tc.iter().all(|t| tp.iter().any(|pt| pt == t))
                    && clearance_le(clc, clp)
            }
            (
                CapType::BreakGlassCap {
                    scope: sc,
                    audit_channel: ac,
                    max_uses: uc,
                },
                CapType::BreakGlassCap {
                    scope: sp,
                    audit_channel: ap,
                    max_uses: up,
                },
            ) => scope_matches(sc, sp) && ac == ap && *uc > 0 && uc <= up,
            _ => false,
        }
    }
}
