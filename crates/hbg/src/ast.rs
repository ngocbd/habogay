use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    #[serde(default)]
    pub imports: Vec<String>,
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

/// Built-in standard schemas available automatically in every Habogay module.
pub fn builtin_schemas() -> Vec<SchemaDecl> {
    vec![
        SchemaDecl {
            name: "HttpRequest".into(),
            fields: vec![
                FieldDecl {
                    name: "method".into(),
                    ty: BaseType::Str,
                },
                FieldDecl {
                    name: "path".into(),
                    ty: BaseType::Str,
                },
                FieldDecl {
                    name: "query".into(),
                    ty: BaseType::Str,
                },
                FieldDecl {
                    name: "body".into(),
                    ty: BaseType::Str,
                },
            ],
        },
        SchemaDecl {
            name: "HttpResponse".into(),
            fields: vec![
                FieldDecl {
                    name: "status".into(),
                    ty: BaseType::Int,
                },
                FieldDecl {
                    name: "content_type".into(),
                    ty: BaseType::Str,
                },
                FieldDecl {
                    name: "body".into(),
                    ty: BaseType::Str,
                },
            ],
        },
        SchemaDecl {
            name: "GuiEvent".into(),
            fields: vec![
                FieldDecl {
                    name: "kind".into(),
                    ty: BaseType::Str,
                },
                FieldDecl {
                    name: "target".into(),
                    ty: BaseType::Str,
                },
                FieldDecl {
                    name: "x".into(),
                    ty: BaseType::Int,
                },
                FieldDecl {
                    name: "y".into(),
                    ty: BaseType::Int,
                },
                FieldDecl {
                    name: "key".into(),
                    ty: BaseType::Str,
                },
            ],
        },
    ]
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
    List(Box<BaseType>),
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
    Cli,
    Clock,
    Fs,
    Gui,
    Http,
    HumanApproval,
    Infer,
    Mcp,
    Net,
    Proc,
    Sql,
    Tui,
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
            Eff::Cli => 7,
            Eff::Proc => 8,
            Eff::Sql => 9,
            Eff::Http => 10,
            Eff::Tui => 11,
            Eff::Gui => 12,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EffOp {
    NetGet,
    NetPost,
    FsRead,
    FsWrite,
    FsExists,
    FsList,
    FsAppend,
    ClockNow,
    RequestApproval,
    RequestCapGrant,
    Infer,
    McpCall,
    BreakGlass,
    CliArgs,
    CliArg,
    CliEnv,
    CliPrint,
    CliEprint,
    CliReadLine,
    ProcExec,
    SqlExec,
    SqlQuery,
    HttpServe,
    TuiRender,
    TuiPollKey,
    GuiRenderFrame,
    GuiRun,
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
            EffOp::FsExists => 10,
            EffOp::FsList => 11,
            EffOp::FsAppend => 12,
            EffOp::CliArgs => 13,
            EffOp::CliArg => 14,
            EffOp::CliEnv => 15,
            EffOp::CliPrint => 16,
            EffOp::CliEprint => 17,
            EffOp::CliReadLine => 18,
            EffOp::ProcExec => 19,
            EffOp::SqlExec => 20,
            EffOp::SqlQuery => 21,
            EffOp::HttpServe => 22,
            EffOp::TuiRender => 23,
            EffOp::TuiPollKey => 24,
            EffOp::GuiRenderFrame => 25,
            EffOp::GuiRun => 26,
        }
    }

    pub fn expected_eff(self) -> Eff {
        match self {
            EffOp::NetGet | EffOp::NetPost => Eff::Net,
            EffOp::FsRead | EffOp::FsWrite | EffOp::FsExists | EffOp::FsList | EffOp::FsAppend => {
                Eff::Fs
            }
            EffOp::ClockNow => Eff::Clock,
            EffOp::RequestApproval | EffOp::RequestCapGrant => Eff::HumanApproval,
            EffOp::Infer => Eff::Infer,
            EffOp::McpCall => Eff::Mcp,
            EffOp::BreakGlass => Eff::BreakGlass,
            EffOp::CliArgs
            | EffOp::CliArg
            | EffOp::CliEnv
            | EffOp::CliPrint
            | EffOp::CliEprint
            | EffOp::CliReadLine => Eff::Cli,
            EffOp::ProcExec => Eff::Proc,
            EffOp::SqlExec | EffOp::SqlQuery => Eff::Sql,
            EffOp::HttpServe => Eff::Http,
            EffOp::TuiRender | EffOp::TuiPollKey => Eff::Tui,
            EffOp::GuiRenderFrame | EffOp::GuiRun => Eff::Gui,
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
        matches!(
            (self, parent),
            (_, FsMode::ReadWrite)
                | (FsMode::Read, FsMode::Read)
                | (FsMode::Write, FsMode::Write)
        )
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
    CliCap {
        allow_env: Vec<String>,
        allow_args: bool,
        allow_stdio: bool,
    },
    ProcCap {
        bins: Vec<String>,
    },
    SqlCap {
        db: String,
        tables: Vec<String>,
        mode: FsMode,
    },
    HttpServerCap {
        bind: String,
        routes: Vec<String>,
    },
    TuiCap {
        max_fps: u64,
        allow_input: bool,
        title: String,
    },
    GuiCap {
        title: String,
        width: u32,
        height: u32,
        max_fps: u64,
        allow_input: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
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
            BinOp::Div => 10,
            BinOp::Mod => 11,
            BinOp::Gt => 12,
            BinOp::Ge => 13,
        }
    }
}

/// Pure, deterministic, taint-preserving standard library operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StdOp {
    Not,
    StrLen,
    StrContains,
    StrStartsWith,
    StrEndsWith,
    StrTrim,
    StrLower,
    StrUpper,
    StrSplit,
    StrReplace,
    StrSlice,
    IntToStr,
    StrToInt,
    ListLen,
    ListGet,
    ListPush,
    ListJoin,
    ListContains,
    JsonGet,
    JsonObj,
    JsonEscape,
    JsonArrayLen,
    JsonArrayGet,
    Blake3,
    MathAbs,
    MathMin,
    MathMax,
    MathClamp,
    MathPow,
    Base64Encode,
    Base64Decode,
    HexEncode,
    UrlEncode,
    RegexMatch,
    RegexReplace,
    RegexFind,
    TimeIso,
    PathJoin,
    PathBasename,
    PathDirname,
    PathExt,
    MapGet,
    MapSet,
    MapHas,
    MapKeys,
    JsonArrayPush,
    ListReverse,
    ListConcat,
}

impl StdOp {
    pub fn tag(self) -> u8 {
        match self {
            StdOp::Not => 0,
            StdOp::StrLen => 1,
            StdOp::StrContains => 2,
            StdOp::StrStartsWith => 3,
            StdOp::StrEndsWith => 4,
            StdOp::StrTrim => 5,
            StdOp::StrLower => 6,
            StdOp::StrUpper => 7,
            StdOp::StrSplit => 8,
            StdOp::StrReplace => 9,
            StdOp::StrSlice => 10,
            StdOp::IntToStr => 11,
            StdOp::StrToInt => 12,
            StdOp::ListLen => 13,
            StdOp::ListGet => 14,
            StdOp::ListPush => 15,
            StdOp::ListJoin => 16,
            StdOp::ListContains => 17,
            StdOp::JsonGet => 18,
            StdOp::JsonObj => 19,
            StdOp::JsonEscape => 20,
            StdOp::JsonArrayLen => 21,
            StdOp::JsonArrayGet => 22,
            StdOp::Blake3 => 23,
            StdOp::MathAbs => 24,
            StdOp::MathMin => 25,
            StdOp::MathMax => 26,
            StdOp::MathClamp => 27,
            StdOp::MathPow => 28,
            StdOp::Base64Encode => 29,
            StdOp::Base64Decode => 30,
            StdOp::HexEncode => 31,
            StdOp::UrlEncode => 32,
            StdOp::RegexMatch => 33,
            StdOp::RegexReplace => 34,
            StdOp::RegexFind => 35,
            StdOp::TimeIso => 36,
            StdOp::PathJoin => 37,
            StdOp::PathBasename => 38,
            StdOp::PathDirname => 39,
            StdOp::PathExt => 40,
            StdOp::MapGet => 41,
            StdOp::MapSet => 42,
            StdOp::MapHas => 43,
            StdOp::MapKeys => 44,
            StdOp::JsonArrayPush => 45,
            StdOp::ListReverse => 46,
            StdOp::ListConcat => 47,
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
    List {
        elem_ty: BaseType,
        items: Vec<Expr>,
    },
    Std {
        op: StdOp,
        args: Vec<Expr>,
    },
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
    PerformHttpServe {
        cap_var: String,
        handler_fn: String,
        handler_caps: Vec<Expr>,
    },
    PerformGuiRun {
        cap_var: String,
        handler_fn: String,
        handler_caps: Vec<Expr>,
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

/// Validates HTTP route containment: exact match or prefix wildcard `"/api/*"` / `"/*"`.
pub fn route_matches(path: &str, pattern: &str) -> bool {
    if !path.starts_with('/') || !pattern.starts_with('/') || path.contains("..") {
        return false;
    }
    if path == pattern {
        return true;
    }
    if pattern == "/*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    false
}

/// Validates SQLite database path containment (`":memory:"` or clean subpath).
pub fn sql_db_matches(child: &str, parent: &str) -> bool {
    if child == ":memory:" && parent == ":memory:" {
        return true;
    }
    dir_subpath(child, parent)
}

/// Extracts all table identifiers referenced by a single SQL statement, rejecting multi-statement SQL.
pub fn extract_sql_tables(sql: &str) -> Result<Vec<String>, String> {
    // Reject embedded semicolons (multi-statement injection), allowing an optional trailing semicolon.
    let mut in_single = false;
    let mut in_double = false;
    let trimmed = sql.trim().trim_end_matches(';');
    for ch in trimmed.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ';' if !in_single && !in_double => {
                return Err("Multi-statement SQL containing ';' is forbidden".into());
            }
            _ => {}
        }
    }

    // Tokenize identifiers outside quoted strings
    let mut cleaned = String::with_capacity(trimmed.len());
    in_single = false;
    for ch in trimmed.chars() {
        if ch == '\'' {
            in_single = !in_single;
            cleaned.push(' ');
        } else if !in_single {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
                cleaned.push(ch);
            } else {
                cleaned.push(' ');
            }
        }
    }

    let words: Vec<&str> = cleaned.split_whitespace().collect();
    let mut tables = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let upper = words[i].to_ascii_uppercase();
        if matches!(upper.as_str(), "FROM" | "JOIN" | "INTO" | "UPDATE") {
            if let Some(next) = words.get(i + 1) {
                let candidate = next.to_ascii_lowercase();
                if !matches!(candidate.as_str(), "select" | "values" | "set" | "where") {
                    tables.push(candidate);
                }
            }
            i += 2;
            continue;
        }
        if upper == "TABLE" {
            let mut j = i + 1;
            if words
                .get(j)
                .is_some_and(|w| w.eq_ignore_ascii_case("IF"))
            {
                j += 1;
                if words
                    .get(j)
                    .is_some_and(|w| w.eq_ignore_ascii_case("NOT"))
                {
                    j += 1;
                }
                if words
                    .get(j)
                    .is_some_and(|w| w.eq_ignore_ascii_case("EXISTS"))
                {
                    j += 1;
                }
            }
            if let Some(next) = words.get(j) {
                tables.push(next.to_ascii_lowercase());
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }

    tables.sort();
    tables.dedup();
    Ok(tables)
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
            (
                CapType::CliCap {
                    allow_env: ec,
                    allow_args: ac,
                    allow_stdio: sc,
                },
                CapType::CliCap {
                    allow_env: ep,
                    allow_args: ap,
                    allow_stdio: sp,
                },
            ) => {
                ec.iter().all(|k| ep.iter().any(|pk| pk == k))
                    && (!*ac || *ap)
                    && (!*sc || *sp)
            }
            (CapType::ProcCap { bins: bc }, CapType::ProcCap { bins: bp }) => {
                !bc.is_empty() && bc.iter().all(|b| bp.iter().any(|pb| pb == b))
            }
            (
                CapType::SqlCap {
                    db: dc,
                    tables: tc,
                    mode: mc,
                },
                CapType::SqlCap {
                    db: dp,
                    tables: tp,
                    mode: mp,
                },
            ) => {
                sql_db_matches(dc, dp)
                    && !tc.is_empty()
                    && tc
                        .iter()
                        .all(|t| tp.iter().any(|pt| pt.eq_ignore_ascii_case(t)))
                    && mc.is_subset_of(*mp)
            }
            (
                CapType::HttpServerCap {
                    bind: bc,
                    routes: rc,
                },
                CapType::HttpServerCap {
                    bind: bp,
                    routes: rp,
                },
            ) => {
                bc == bp
                    && !rc.is_empty()
                    && rc
                        .iter()
                        .all(|r| rp.iter().any(|pr| route_matches(r, pr)))
            }
            (
                CapType::TuiCap {
                    max_fps: fc,
                    allow_input: ic,
                    ..
                },
                CapType::TuiCap {
                    max_fps: fp,
                    allow_input: ip,
                    ..
                },
            ) => *fc > 0 && fc <= fp && (!*ic || *ip),
            (
                CapType::GuiCap {
                    width: wc,
                    height: hc,
                    max_fps: fc,
                    allow_input: ic,
                    ..
                },
                CapType::GuiCap {
                    width: wp,
                    height: hp,
                    max_fps: fp,
                    allow_input: ip,
                    ..
                },
            ) => {
                *wc > 0
                    && wc <= wp
                    && *hc > 0
                    && hc <= hp
                    && *fc > 0
                    && fc <= fp
                    && (!*ic || *ip)
            }
            _ => false,
        }
    }
}
