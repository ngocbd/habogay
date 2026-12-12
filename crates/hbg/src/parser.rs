use crate::ast::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub line: usize,
    pub col: usize,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Parse error at line {}, col {}: {}",
            self.line, self.col, self.message
        )
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone)]
enum SExpr {
    Atom(String, usize, usize),
    Str(String, usize, usize),
    List(Vec<SExpr>, usize, usize),
}

impl SExpr {
    fn loc(&self) -> (usize, usize) {
        match self {
            SExpr::Atom(_, l, c) | SExpr::Str(_, l, c) | SExpr::List(_, l, c) => (*l, *c),
        }
    }
}

#[derive(Debug, Clone)]
enum TokenKind {
    LParen,
    RParen,
    Str(String),
    Atom(String),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
    col: usize,
}

fn tokenize(src: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut line = 1;
    let mut col = 1;

    while i < chars.len() {
        let ch = chars[i];
        if ch == ';' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }
        if ch.is_whitespace() {
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }
        if ch == '(' {
            tokens.push(Token {
                kind: TokenKind::LParen,
                line,
                col,
            });
            i += 1;
            col += 1;
            continue;
        }
        if ch == ')' {
            tokens.push(Token {
                kind: TokenKind::RParen,
                line,
                col,
            });
            i += 1;
            col += 1;
            continue;
        }
        if ch == '"' {
            let start_line = line;
            let start_col = col;
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\\' {
                    i += 1;
                    col += 1;
                    if i >= chars.len() {
                        return Err(ParseError {
                            message: "Unterminated escape sequence in string literal".into(),
                            line,
                            col,
                        });
                    }
                    let esc = match chars[i] {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '"' => '"',
                        '\\' => '\\',
                        other => other,
                    };
                    s.push(esc);
                    i += 1;
                    col += 1;
                } else {
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    s.push(c);
                    i += 1;
                }
            }
            if !closed {
                return Err(ParseError {
                    message: "Unterminated string literal".into(),
                    line: start_line,
                    col: start_col,
                });
            }
            tokens.push(Token {
                kind: TokenKind::Str(s),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        let start_line = line;
        let start_col = col;
        let mut atom = String::new();
        while i < chars.len() {
            let c = chars[i];
            if c.is_whitespace() || c == '(' || c == ')' || c == ';' || c == '"' {
                break;
            }
            atom.push(c);
            i += 1;
            col += 1;
        }
        tokens.push(Token {
            kind: TokenKind::Atom(atom),
            line: start_line,
            col: start_col,
        });
    }

    Ok(tokens)
}

fn parse_sexprs(tokens: &[Token]) -> Result<Vec<SExpr>, ParseError> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < tokens.len() {
        out.push(parse_one_sexpr(tokens, &mut pos)?);
    }
    Ok(out)
}

fn parse_one_sexpr(tokens: &[Token], pos: &mut usize) -> Result<SExpr, ParseError> {
    if *pos >= tokens.len() {
        return Err(ParseError {
            message: "Unexpected end of input".into(),
            line: 1,
            col: 1,
        });
    }
    let tok = &tokens[*pos];
    *pos += 1;
    match &tok.kind {
        TokenKind::Atom(a) => Ok(SExpr::Atom(a.clone(), tok.line, tok.col)),
        TokenKind::Str(s) => Ok(SExpr::Str(s.clone(), tok.line, tok.col)),
        TokenKind::RParen => Err(ParseError {
            message: "Unexpected ')'".into(),
            line: tok.line,
            col: tok.col,
        }),
        TokenKind::LParen => {
            let mut items = Vec::new();
            while *pos < tokens.len() {
                if matches!(tokens[*pos].kind, TokenKind::RParen) {
                    *pos += 1;
                    return Ok(SExpr::List(items, tok.line, tok.col));
                }
                items.push(parse_one_sexpr(tokens, pos)?);
            }
            Err(ParseError {
                message: "Unclosed '('".into(),
                line: tok.line,
                col: tok.col,
            })
        }
    }
}

fn err_at(sexpr: &SExpr, msg: impl Into<String>) -> ParseError {
    let (line, col) = sexpr.loc();
    ParseError {
        message: msg.into(),
        line,
        col,
    }
}

fn expect_atom(sexpr: &SExpr) -> Result<&str, ParseError> {
    match sexpr {
        SExpr::Atom(s, _, _) => Ok(s.as_str()),
        _ => Err(err_at(sexpr, "Expected identifier/atom")),
    }
}

fn expect_str(sexpr: &SExpr) -> Result<&str, ParseError> {
    match sexpr {
        SExpr::Str(s, _, _) => Ok(s.as_str()),
        _ => Err(err_at(sexpr, "Expected string literal")),
    }
}

fn expect_list(sexpr: &SExpr) -> Result<&[SExpr], ParseError> {
    match sexpr {
        SExpr::List(items, _, _) => Ok(items.as_slice()),
        _ => Err(err_at(sexpr, "Expected list '(...)'")),
    }
}

pub fn parse_expr_str(src: &str) -> Result<Expr, ParseError> {
    let tokens = tokenize(src)?;
    let sexprs = parse_sexprs(&tokens)?;
    if sexprs.len() != 1 {
        return Err(ParseError {
            message: format!("Expected a single expression, found {}", sexprs.len()),
            line: 1,
            col: 1,
        });
    }
    parse_expr(&sexprs[0])
}

pub fn parse_module(src: &str) -> Result<Module, ParseError> {
    let tokens = tokenize(src)?;
    let sexprs = parse_sexprs(&tokens)?;
    if sexprs.len() != 1 {
        return Err(ParseError {
            message: format!("Expected a single top-level (module ...), found {}", sexprs.len()),
            line: 1,
            col: 1,
        });
    }
    let items = expect_list(&sexprs[0])?;
    if items.len() < 2 || expect_atom(&items[0])? != "module" {
        return Err(err_at(&sexprs[0], "Top-level form must be (module <name> <decl>*)"));
    }
    let name = expect_atom(&items[1])?.to_string();
    let mut imports = Vec::new();
    let mut schemas = Vec::new();
    let mut functions = Vec::new();

    for decl in &items[2..] {
        let d_items = expect_list(decl)?;
        if d_items.is_empty() {
            return Err(err_at(decl, "Empty declaration"));
        }
        match expect_atom(&d_items[0])? {
            "import" => {
                if d_items.len() != 2 {
                    return Err(err_at(decl, "Expected (import \"path/to/module.hbg\")"));
                }
                imports.push(expect_str(&d_items[1])?.to_string());
            }
            "schema" => schemas.push(parse_schema(decl, d_items)?),
            "fn" => functions.push(parse_fn(decl, d_items)?),
            other => {
                return Err(err_at(
                    &d_items[0],
                    format!("Unknown declaration '{other}'; expected 'import', 'schema', or 'fn'"),
                ))
            }
        }
    }

    Ok(Module {
        name,
        imports,
        schemas,
        functions,
    })
}

fn parse_schema(whole: &SExpr, items: &[SExpr]) -> Result<SchemaDecl, ParseError> {
    if items.len() < 3 {
        return Err(err_at(whole, "(schema <Name> (field <name> <type>)+) requires at least one field"));
    }
    let name = expect_atom(&items[1])?.to_string();
    let mut fields = Vec::new();
    for f in &items[2..] {
        fields.push(parse_field_decl(f)?);
    }
    Ok(SchemaDecl { name, fields })
}

fn parse_field_decl(sexpr: &SExpr) -> Result<FieldDecl, ParseError> {
    let items = expect_list(sexpr)?;
    if items.len() != 3 || expect_atom(&items[0])? != "field" {
        return Err(err_at(sexpr, "Expected (field <name> <base-type>)"));
    }
    let name = expect_atom(&items[1])?.to_string();
    let ty = parse_base_type(&items[2])?;
    Ok(FieldDecl { name, ty })
}

fn parse_fn(whole: &SExpr, items: &[SExpr]) -> Result<FnDecl, ParseError> {
    if items.len() != 7 {
        return Err(err_at(
            whole,
            "Expected (fn <name> (params ...) (caps ...) (eff ...) (ret <type>) <body>)",
        ));
    }
    let name = expect_atom(&items[1])?.to_string();

    let params_list = expect_list(&items[2])?;
    if params_list.is_empty() || expect_atom(&params_list[0])? != "params" {
        return Err(err_at(&items[2], "Expected (params ...)"));
    }
    let mut params = Vec::new();
    for p in &params_list[1..] {
        params.push(parse_param_decl(p)?);
    }

    let caps_list = expect_list(&items[3])?;
    if caps_list.is_empty() || expect_atom(&caps_list[0])? != "caps" {
        return Err(err_at(&items[3], "Expected (caps ...)"));
    }
    let mut caps = Vec::new();
    for c in &caps_list[1..] {
        let c_items = expect_list(c)?;
        if c_items.len() != 2 {
            return Err(err_at(c, "Expected (<cap-var> <cap-type>)"));
        }
        caps.push(CapParam {
            name: expect_atom(&c_items[0])?.to_string(),
            cap: parse_cap_type(&c_items[1])?,
        });
    }

    let eff_list = expect_list(&items[4])?;
    if eff_list.is_empty() || expect_atom(&eff_list[0])? != "eff" {
        return Err(err_at(&items[4], "Expected (eff ...)"));
    }
    let mut effs = Vec::new();
    for e in &eff_list[1..] {
        effs.push(parse_eff(e)?);
    }

    let ret_list = expect_list(&items[5])?;
    if ret_list.len() != 2 || expect_atom(&ret_list[0])? != "ret" {
        return Err(err_at(&items[5], "Expected (ret <tainted-type>)"));
    }
    let ret = parse_tainted_type(&ret_list[1])?;
    let body = parse_expr(&items[6])?;

    Ok(FnDecl {
        name,
        params,
        caps,
        effs,
        ret,
        body,
    })
}

fn parse_param_decl(sexpr: &SExpr) -> Result<ParamDecl, ParseError> {
    let items = expect_list(sexpr)?;
    if items.len() != 2 {
        return Err(err_at(sexpr, "Expected (<name> <tainted-type>)"));
    }
    Ok(ParamDecl {
        name: expect_atom(&items[0])?.to_string(),
        ty: parse_tainted_type(&items[1])?,
    })
}

fn parse_taint_str(s: &str, sexpr: &SExpr) -> Result<Taint, ParseError> {
    match s {
        "Trusted" => Ok(Taint::Trusted),
        "Untrusted" => Ok(Taint::Untrusted),
        _ => Err(err_at(
            sexpr,
            format!("Unknown taint '{s}'; expected 'Trusted' or 'Untrusted'"),
        )),
    }
}

fn parse_tainted_type(sexpr: &SExpr) -> Result<TaintedType, ParseError> {
    match sexpr {
        SExpr::Atom(a, _, _) => {
            if let Some((base_s, taint_s)) = a.split_once('@') {
                let base = parse_base_type_atom(base_s, sexpr)?;
                let taint = parse_taint_str(taint_s, sexpr)?;
                Ok(TaintedType { base, taint })
            } else {
                Ok(TaintedType::trusted(parse_base_type_atom(a, sexpr)?))
            }
        }
        SExpr::List(items, _, _) => {
            if items.len() == 2 {
                if let Ok(head) = expect_atom(&items[0]) {
                    if head == "Trusted" {
                        return Ok(TaintedType::trusted(parse_base_type(&items[1])?));
                    }
                    if head == "Untrusted" {
                        return Ok(TaintedType::untrusted(parse_base_type(&items[1])?));
                    }
                }
            }
            Ok(TaintedType::trusted(parse_base_type(sexpr)?))
        }
        SExpr::Str(_, _, _) => Err(err_at(sexpr, "Unexpected string in type position")),
    }
}

fn parse_base_type_atom(a: &str, sexpr: &SExpr) -> Result<BaseType, ParseError> {
    if let Some(inner) = a.strip_prefix("List<").and_then(|s| s.strip_suffix('>')) {
        let elem = parse_base_type_atom(inner, sexpr)?;
        return Ok(BaseType::List(Box::new(elem)));
    }
    match a {
        "Unit" => Ok(BaseType::Unit),
        "Bool" => Ok(BaseType::Bool),
        "Int" => Ok(BaseType::Int),
        "Str" => Ok(BaseType::Str),
        other => {
            if other.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                Ok(BaseType::Named(other.to_string()))
            } else {
                Err(err_at(sexpr, format!("Invalid base type '{other}'")))
            }
        }
    }
}

fn parse_base_type(sexpr: &SExpr) -> Result<BaseType, ParseError> {
    match sexpr {
        SExpr::Atom(a, _, _) => parse_base_type_atom(a, sexpr),
        SExpr::List(items, _, _) => {
            if items.is_empty() {
                return Err(err_at(sexpr, "Empty type expression"));
            }
            match expect_atom(&items[0])? {
                "List" => {
                    if items.len() != 2 {
                        return Err(err_at(sexpr, "Expected (List <base-type>)"));
                    }
                    Ok(BaseType::List(Box::new(parse_base_type(&items[1])?)))
                }
                "Record" => {
                    let mut fields = Vec::new();
                    for f in &items[1..] {
                        fields.push(parse_field_decl(f)?);
                    }
                    Ok(BaseType::Record(fields))
                }
                "Fn" => {
                    if items.len() != 6 || expect_atom(&items[4])? != "->" {
                        return Err(err_at(
                            sexpr,
                            "Expected (Fn (<types>*) (caps ...) (eff ...) -> <ret>)",
                        ));
                    }
                    let mut params = Vec::new();
                    for p in expect_list(&items[1])? {
                        params.push(parse_tainted_type(p)?);
                    }
                    let cap_items = expect_list(&items[2])?;
                    if cap_items.is_empty() || expect_atom(&cap_items[0])? != "caps" {
                        return Err(err_at(&items[2], "Expected (caps ...)"));
                    }
                    let mut caps = Vec::new();
                    for c in &cap_items[1..] {
                        caps.push(parse_cap_type(c)?);
                    }
                    let eff_items = expect_list(&items[3])?;
                    if eff_items.is_empty() || expect_atom(&eff_items[0])? != "eff" {
                        return Err(err_at(&items[3], "Expected (eff ...)"));
                    }
                    let mut effs = Vec::new();
                    for e in &eff_items[1..] {
                        effs.push(parse_eff(e)?);
                    }
                    let ret = Box::new(parse_tainted_type(&items[5])?);
                    Ok(BaseType::Fn {
                        params,
                        caps,
                        effs,
                        ret,
                    })
                }
                other => Err(err_at(&items[0], format!("Unknown type constructor '{other}'"))),
            }
        }
        SExpr::Str(_, _, _) => Err(err_at(sexpr, "Unexpected string in base type")),
    }
}

fn parse_eff(sexpr: &SExpr) -> Result<Eff, ParseError> {
    match expect_atom(sexpr)? {
        "Net" => Ok(Eff::Net),
        "Fs" => Ok(Eff::Fs),
        "Clock" => Ok(Eff::Clock),
        "HumanApproval" => Ok(Eff::HumanApproval),
        "Infer" => Ok(Eff::Infer),
        "Mcp" => Ok(Eff::Mcp),
        "BreakGlass" => Ok(Eff::BreakGlass),
        "Cli" => Ok(Eff::Cli),
        "Proc" => Ok(Eff::Proc),
        "Sql" => Ok(Eff::Sql),
        "Http" => Ok(Eff::Http),
        "Tui" => Ok(Eff::Tui),
        "Gui" => Ok(Eff::Gui),
        other => Err(err_at(sexpr, format!("Unknown effect label '{other}'"))),
    }
}

fn parse_eff_op(sexpr: &SExpr) -> Result<EffOp, ParseError> {
    match expect_atom(sexpr)? {
        "net-get" => Ok(EffOp::NetGet),
        "net-post" => Ok(EffOp::NetPost),
        "fs-read" => Ok(EffOp::FsRead),
        "fs-write" => Ok(EffOp::FsWrite),
        "fs-exists" => Ok(EffOp::FsExists),
        "fs-list" => Ok(EffOp::FsList),
        "fs-append" => Ok(EffOp::FsAppend),
        "clock-now" => Ok(EffOp::ClockNow),
        "request-approval" => Ok(EffOp::RequestApproval),
        "request-cap-grant" => Ok(EffOp::RequestCapGrant),
        "infer" => Ok(EffOp::Infer),
        "mcp-call" => Ok(EffOp::McpCall),
        "break-glass" => Ok(EffOp::BreakGlass),
        "cli-args" => Ok(EffOp::CliArgs),
        "cli-arg" => Ok(EffOp::CliArg),
        "cli-env" => Ok(EffOp::CliEnv),
        "cli-print" => Ok(EffOp::CliPrint),
        "cli-eprint" => Ok(EffOp::CliEprint),
        "cli-read-line" => Ok(EffOp::CliReadLine),
        "proc-exec" => Ok(EffOp::ProcExec),
        "sql-exec" => Ok(EffOp::SqlExec),
        "sql-query" => Ok(EffOp::SqlQuery),
        "http-serve" => Ok(EffOp::HttpServe),
        "tui-render" => Ok(EffOp::TuiRender),
        "tui-poll-key" => Ok(EffOp::TuiPollKey),
        "gui-render-frame" => Ok(EffOp::GuiRenderFrame),
        "gui-run" => Ok(EffOp::GuiRun),
        other => Err(err_at(sexpr, format!("Unknown effect operation '{other}'"))),
    }
}

fn parse_bool_atom(sexpr: &SExpr) -> Result<bool, ParseError> {
    match expect_atom(sexpr)? {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(err_at(sexpr, format!("Expected 'true' or 'false', got '{other}'"))),
    }
}

fn parse_cap_type(sexpr: &SExpr) -> Result<CapType, ParseError> {
    let items = expect_list(sexpr)?;
    if items.is_empty() {
        return Err(err_at(sexpr, "Empty capability type"));
    }
    match expect_atom(&items[0])? {
        "NetCap" => {
            if items.len() != 5
                || expect_atom(&items[1])? != ":host"
                || expect_atom(&items[3])? != ":methods"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (NetCap :host \"...\" :methods (\"GET\" ...))",
                ));
            }
            let host = expect_str(&items[2])?.to_string();
            let method_items = expect_list(&items[4])?;
            if method_items.is_empty() {
                return Err(err_at(&items[4], "NetCap :methods list cannot be empty"));
            }
            let mut methods = Vec::new();
            for m in method_items {
                methods.push(expect_str(m)?.to_string());
            }
            Ok(CapType::NetCap { host, methods })
        }
        "FsCap" => {
            if items.len() != 5
                || expect_atom(&items[1])? != ":dir"
                || expect_atom(&items[3])? != ":mode"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (FsCap :dir \"...\" :mode \"r\"|\"w\"|\"rw\")",
                ));
            }
            let dir = expect_str(&items[2])?.to_string();
            let mode = match expect_str(&items[4])? {
                "r" => FsMode::Read,
                "w" => FsMode::Write,
                "rw" => FsMode::ReadWrite,
                other => {
                    return Err(err_at(
                        &items[4],
                        format!("Invalid FsCap mode '{other}'; expected 'r', 'w', or 'rw'"),
                    ))
                }
            };
            Ok(CapType::FsCap { dir, mode })
        }
        "LlmCap" => {
            if items.len() != 3 || expect_atom(&items[1])? != ":max-tokens" {
                return Err(err_at(sexpr, "Expected (LlmCap :max-tokens <int>)"));
            }
            let n_str = expect_atom(&items[2])?;
            let max_tokens: u64 = n_str
                .parse()
                .map_err(|_| err_at(&items[2], "Expected positive integer for :max-tokens"))?;
            Ok(CapType::LlmCap { max_tokens })
        }
        "ClockCap" => {
            if items.len() != 1 {
                return Err(err_at(sexpr, "Expected (ClockCap)"));
            }
            Ok(CapType::ClockCap)
        }
        "ApprovalCap" => {
            if items.len() != 3 || expect_atom(&items[1])? != ":channel" {
                return Err(err_at(sexpr, "Expected (ApprovalCap :channel \"...\")"));
            }
            Ok(CapType::ApprovalCap {
                channel: expect_str(&items[2])?.to_string(),
            })
        }
        "McpCap" => {
            if items.len() != 7
                || expect_atom(&items[1])? != ":server"
                || expect_atom(&items[3])? != ":tools"
                || expect_atom(&items[5])? != ":clearance"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (McpCap :server \"...\" :tools (\"...\"+) :clearance \"...\")",
                ));
            }
            let server = expect_str(&items[2])?.to_string();
            let tool_items = expect_list(&items[4])?;
            if tool_items.is_empty() {
                return Err(err_at(&items[4], "McpCap :tools list cannot be empty"));
            }
            let mut tools = Vec::new();
            for t in tool_items {
                tools.push(expect_str(t)?.to_string());
            }
            let clearance = expect_str(&items[6])?.to_string();
            Ok(CapType::McpCap {
                server,
                tools,
                clearance,
            })
        }
        "BreakGlassCap" => {
            if items.len() != 7
                || expect_atom(&items[1])? != ":scope"
                || expect_atom(&items[3])? != ":audit-channel"
                || expect_atom(&items[5])? != ":max-uses"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (BreakGlassCap :scope \"...\" :audit-channel \"...\" :max-uses <int>)",
                ));
            }
            let scope = expect_str(&items[2])?.to_string();
            let audit_channel = expect_str(&items[4])?.to_string();
            let max_uses: u64 = expect_atom(&items[6])?
                .parse()
                .map_err(|_| err_at(&items[6], "Expected positive integer for :max-uses"))?;
            Ok(CapType::BreakGlassCap {
                scope,
                audit_channel,
                max_uses,
            })
        }
        "CliCap" => {
            if items.len() != 7
                || expect_atom(&items[1])? != ":allow-env"
                || expect_atom(&items[3])? != ":allow-args"
                || expect_atom(&items[5])? != ":allow-stdio"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (CliCap :allow-env (\"VAR\"*) :allow-args true|false :allow-stdio true|false)",
                ));
            }
            let mut allow_env = Vec::new();
            for e in expect_list(&items[2])? {
                allow_env.push(expect_str(e)?.to_string());
            }
            let allow_args = parse_bool_atom(&items[4])?;
            let allow_stdio = parse_bool_atom(&items[6])?;
            Ok(CapType::CliCap {
                allow_env,
                allow_args,
                allow_stdio,
            })
        }
        "ProcCap" => {
            if items.len() != 3 || expect_atom(&items[1])? != ":bins" {
                return Err(err_at(sexpr, "Expected (ProcCap :bins (\"git\" ...))"));
            }
            let bin_items = expect_list(&items[2])?;
            if bin_items.is_empty() {
                return Err(err_at(&items[2], "ProcCap :bins list cannot be empty"));
            }
            let mut bins = Vec::new();
            for b in bin_items {
                bins.push(expect_str(b)?.to_string());
            }
            Ok(CapType::ProcCap { bins })
        }
        "SqlCap" => {
            if items.len() != 7
                || expect_atom(&items[1])? != ":db"
                || expect_atom(&items[3])? != ":tables"
                || expect_atom(&items[5])? != ":mode"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (SqlCap :db \"...\" :tables (\"t1\"+) :mode \"r\"|\"w\"|\"rw\")",
                ));
            }
            let db = expect_str(&items[2])?.to_string();
            let table_items = expect_list(&items[4])?;
            if table_items.is_empty() {
                return Err(err_at(&items[4], "SqlCap :tables list cannot be empty"));
            }
            let mut tables = Vec::new();
            for t in table_items {
                tables.push(expect_str(t)?.to_string());
            }
            let mode = match expect_str(&items[6])? {
                "r" => FsMode::Read,
                "w" => FsMode::Write,
                "rw" => FsMode::ReadWrite,
                other => {
                    return Err(err_at(
                        &items[6],
                        format!("Invalid SqlCap mode '{other}'; expected 'r', 'w', or 'rw'"),
                    ))
                }
            };
            Ok(CapType::SqlCap { db, tables, mode })
        }
        "HttpServerCap" => {
            if items.len() != 5
                || expect_atom(&items[1])? != ":bind"
                || expect_atom(&items[3])? != ":routes"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (HttpServerCap :bind \"127.0.0.1:8080\" :routes (\"/health\" ...))",
                ));
            }
            let bind = expect_str(&items[2])?.to_string();
            let route_items = expect_list(&items[4])?;
            if route_items.is_empty() {
                return Err(err_at(&items[4], "HttpServerCap :routes list cannot be empty"));
            }
            let mut routes = Vec::new();
            for r in route_items {
                routes.push(expect_str(r)?.to_string());
            }
            Ok(CapType::HttpServerCap { bind, routes })
        }
        "TuiCap" => {
            if items.len() != 7
                || expect_atom(&items[1])? != ":max-fps"
                || expect_atom(&items[3])? != ":allow-input"
                || expect_atom(&items[5])? != ":title"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (TuiCap :max-fps <int> :allow-input true|false :title \"...\")",
                ));
            }
            let max_fps: u64 = expect_atom(&items[2])?
                .parse()
                .map_err(|_| err_at(&items[2], "Expected positive integer for :max-fps"))?;
            let allow_input = parse_bool_atom(&items[4])?;
            let title = expect_str(&items[6])?.to_string();
            Ok(CapType::TuiCap {
                max_fps,
                allow_input,
                title,
            })
        }
        "GuiCap" => {
            if items.len() != 11
                || expect_atom(&items[1])? != ":title"
                || expect_atom(&items[3])? != ":width"
                || expect_atom(&items[5])? != ":height"
                || expect_atom(&items[7])? != ":max-fps"
                || expect_atom(&items[9])? != ":allow-input"
            {
                return Err(err_at(
                    sexpr,
                    "Expected (GuiCap :title \"...\" :width <int> :height <int> :max-fps <int> :allow-input true|false)",
                ));
            }
            let title = expect_str(&items[2])?.to_string();
            let width: u32 = expect_atom(&items[4])?
                .parse()
                .map_err(|_| err_at(&items[4], "Expected positive integer for :width"))?;
            let height: u32 = expect_atom(&items[6])?
                .parse()
                .map_err(|_| err_at(&items[6], "Expected positive integer for :height"))?;
            let max_fps: u64 = expect_atom(&items[8])?
                .parse()
                .map_err(|_| err_at(&items[8], "Expected positive integer for :max-fps"))?;
            let allow_input = parse_bool_atom(&items[10])?;
            Ok(CapType::GuiCap {
                title,
                width,
                height,
                max_fps,
                allow_input,
            })
        }
        other => Err(err_at(&items[0], format!("Unknown capability type '{other}'"))),
    }
}

fn parse_binop(sexpr: &SExpr) -> Result<BinOp, ParseError> {
    match expect_atom(sexpr)? {
        "+" => Ok(BinOp::Add),
        "-" => Ok(BinOp::Sub),
        "*" => Ok(BinOp::Mul),
        "/" => Ok(BinOp::Div),
        "%" => Ok(BinOp::Mod),
        "==" => Ok(BinOp::Eq),
        "!=" => Ok(BinOp::Neq),
        "<" => Ok(BinOp::Lt),
        "<=" => Ok(BinOp::Le),
        ">" => Ok(BinOp::Gt),
        ">=" => Ok(BinOp::Ge),
        "concat" => Ok(BinOp::Concat),
        "and" => Ok(BinOp::And),
        "or" => Ok(BinOp::Or),
        other => Err(err_at(sexpr, format!("Unknown binary operator '{other}'"))),
    }
}

fn parse_stdop(sexpr: &SExpr) -> Result<StdOp, ParseError> {
    match expect_atom(sexpr)? {
        "not" => Ok(StdOp::Not),
        "str-len" => Ok(StdOp::StrLen),
        "str-contains" => Ok(StdOp::StrContains),
        "str-starts-with" => Ok(StdOp::StrStartsWith),
        "str-ends-with" => Ok(StdOp::StrEndsWith),
        "str-trim" => Ok(StdOp::StrTrim),
        "str-lower" => Ok(StdOp::StrLower),
        "str-upper" => Ok(StdOp::StrUpper),
        "str-split" => Ok(StdOp::StrSplit),
        "str-replace" => Ok(StdOp::StrReplace),
        "str-slice" => Ok(StdOp::StrSlice),
        "int-to-str" => Ok(StdOp::IntToStr),
        "str-to-int" => Ok(StdOp::StrToInt),
        "list-len" => Ok(StdOp::ListLen),
        "list-get" => Ok(StdOp::ListGet),
        "list-push" => Ok(StdOp::ListPush),
        "list-join" => Ok(StdOp::ListJoin),
        "list-contains" => Ok(StdOp::ListContains),
        "list-reverse" => Ok(StdOp::ListReverse),
        "list-concat" => Ok(StdOp::ListConcat),
        "json-get" => Ok(StdOp::JsonGet),
        "json-obj" => Ok(StdOp::JsonObj),
        "json-escape" => Ok(StdOp::JsonEscape),
        "json-array-len" => Ok(StdOp::JsonArrayLen),
        "json-array-get" => Ok(StdOp::JsonArrayGet),
        "json-array-push" => Ok(StdOp::JsonArrayPush),
        "blake3" => Ok(StdOp::Blake3),
        "math-abs" => Ok(StdOp::MathAbs),
        "math-min" => Ok(StdOp::MathMin),
        "math-max" => Ok(StdOp::MathMax),
        "math-clamp" => Ok(StdOp::MathClamp),
        "math-pow" => Ok(StdOp::MathPow),
        "base64-encode" => Ok(StdOp::Base64Encode),
        "base64-decode" => Ok(StdOp::Base64Decode),
        "hex-encode" => Ok(StdOp::HexEncode),
        "url-encode" => Ok(StdOp::UrlEncode),
        "regex-match" => Ok(StdOp::RegexMatch),
        "regex-replace" => Ok(StdOp::RegexReplace),
        "regex-find" => Ok(StdOp::RegexFind),
        "time-iso" => Ok(StdOp::TimeIso),
        "path-join" => Ok(StdOp::PathJoin),
        "path-basename" => Ok(StdOp::PathBasename),
        "path-dirname" => Ok(StdOp::PathDirname),
        "path-ext" => Ok(StdOp::PathExt),
        "map-get" => Ok(StdOp::MapGet),
        "map-set" => Ok(StdOp::MapSet),
        "map-has" => Ok(StdOp::MapHas),
        "map-keys" => Ok(StdOp::MapKeys),
        other => Err(err_at(sexpr, format!("Unknown stdlib operation '{other}'"))),
    }
}

fn parse_expr(sexpr: &SExpr) -> Result<Expr, ParseError> {
    match sexpr {
        SExpr::Str(s, _, _) => Ok(Expr::Lit(Literal::Str(s.clone()))),
        SExpr::Atom(a, _, _) => match a.as_str() {
            "unit" => Ok(Expr::Lit(Literal::Unit)),
            "true" => Ok(Expr::Lit(Literal::Bool(true))),
            "false" => Ok(Expr::Lit(Literal::Bool(false))),
            other => {
                if let Ok(n) = other.parse::<i64>() {
                    Ok(Expr::Lit(Literal::Int(n)))
                } else {
                    Ok(Expr::Var(other.to_string()))
                }
            }
        },
        SExpr::List(items, _, _) => {
            if items.is_empty() {
                return Err(err_at(sexpr, "Empty expression '()'"));
            }
            let head = expect_atom(&items[0])?;
            match head {
                "let" => {
                    if items.len() != 3 {
                        return Err(err_at(sexpr, "Expected (let ((<var> <expr>)+) <body>)"));
                    }
                    let bind_list = expect_list(&items[1])?;
                    if bind_list.is_empty() {
                        return Err(err_at(&items[1], "let requires at least one binding"));
                    }
                    let mut bindings = Vec::new();
                    for b in bind_list {
                        let b_items = expect_list(b)?;
                        if b_items.len() != 2 {
                            return Err(err_at(b, "Expected (<var> <expr>) binding"));
                        }
                        bindings.push((expect_atom(&b_items[0])?.to_string(), parse_expr(&b_items[1])?));
                    }
                    Ok(Expr::Let {
                        bindings,
                        body: Box::new(parse_expr(&items[2])?),
                    })
                }
                "if" => {
                    if items.len() != 4 {
                        return Err(err_at(sexpr, "Expected (if <cond> <then> <else>)"));
                    }
                    Ok(Expr::If {
                        cond: Box::new(parse_expr(&items[1])?),
                        then_branch: Box::new(parse_expr(&items[2])?),
                        else_branch: Box::new(parse_expr(&items[3])?),
                    })
                }
                "lam" => {
                    if items.len() != 3 {
                        return Err(err_at(sexpr, "Expected (lam ((<var> <type>)*) <body>)"));
                    }
                    let mut params = Vec::new();
                    for p in expect_list(&items[1])? {
                        params.push(parse_param_decl(p)?);
                    }
                    Ok(Expr::Lam {
                        params,
                        body: Box::new(parse_expr(&items[2])?),
                    })
                }
                "fix" => {
                    if items.len() != 5 {
                        return Err(err_at(
                            sexpr,
                            "Expected (fix <name> ((<var> <type>)+) <ret-type> <body>)",
                        ));
                    }
                    let name = expect_atom(&items[1])?.to_string();
                    let mut params = Vec::new();
                    for p in expect_list(&items[2])? {
                        params.push(parse_param_decl(p)?);
                    }
                    let ret = parse_tainted_type(&items[3])?;
                    let body = Box::new(parse_expr(&items[4])?);
                    Ok(Expr::Fix {
                        name,
                        params,
                        ret,
                        body,
                    })
                }
                "call" => {
                    if items.len() < 2 {
                        return Err(err_at(sexpr, "Expected (call <callee> <arg>*)"));
                    }
                    let callee = Box::new(parse_expr(&items[1])?);
                    let mut args = Vec::new();
                    for a in &items[2..] {
                        args.push(parse_expr(a)?);
                    }
                    Ok(Expr::Call { callee, args })
                }
                "binop" => {
                    if items.len() != 4 {
                        return Err(err_at(sexpr, "Expected (binop <op> <lhs> <rhs>)"));
                    }
                    Ok(Expr::BinOp {
                        op: parse_binop(&items[1])?,
                        lhs: Box::new(parse_expr(&items[2])?),
                        rhs: Box::new(parse_expr(&items[3])?),
                    })
                }
                "record" => {
                    if items.len() < 3 {
                        return Err(err_at(sexpr, "Expected (record <Schema> (<field> <expr>)+)"));
                    }
                    let schema = expect_atom(&items[1])?.to_string();
                    let mut fields = Vec::new();
                    for f in &items[2..] {
                        let fi = expect_list(f)?;
                        if fi.len() != 2 {
                            return Err(err_at(f, "Expected (<field> <expr>)"));
                        }
                        fields.push((expect_atom(&fi[0])?.to_string(), parse_expr(&fi[1])?));
                    }
                    Ok(Expr::Record { schema, fields })
                }
                "get" => {
                    if items.len() != 3 {
                        return Err(err_at(sexpr, "Expected (get <expr> <field>)"));
                    }
                    Ok(Expr::Get {
                        target: Box::new(parse_expr(&items[1])?),
                        field: expect_atom(&items[2])?.to_string(),
                    })
                }
                "attenuate" => {
                    if items.len() != 3 {
                        return Err(err_at(sexpr, "Expected (attenuate <cap-var> <cap-type>)"));
                    }
                    Ok(Expr::Attenuate {
                        cap_var: expect_atom(&items[1])?.to_string(),
                        target: parse_cap_type(&items[2])?,
                    })
                }
                "sanitize" => {
                    if items.len() != 4 || expect_atom(&items[1])? != ":policy" {
                        return Err(err_at(
                            sexpr,
                            "Expected (sanitize :policy \"<name>\" <expr>)",
                        ));
                    }
                    Ok(Expr::Sanitize {
                        policy: expect_str(&items[2])?.to_string(),
                        expr: Box::new(parse_expr(&items[3])?),
                    })
                }
                "list" => {
                    if items.len() < 2 {
                        return Err(err_at(sexpr, "Expected (list <ElemType> <expr>*)"));
                    }
                    let elem_ty = parse_base_type(&items[1])?;
                    let mut elems = Vec::new();
                    for item in &items[2..] {
                        elems.push(parse_expr(item)?);
                    }
                    Ok(Expr::List {
                        elem_ty,
                        items: elems,
                    })
                }
                "std" => {
                    if items.len() < 2 {
                        return Err(err_at(sexpr, "Expected (std <op> <arg>*)"));
                    }
                    let op = parse_stdop(&items[1])?;
                    let mut args = Vec::new();
                    for a in &items[2..] {
                        args.push(parse_expr(a)?);
                    }
                    Ok(Expr::Std { op, args })
                }
                "perform" => {
                    if items.len() < 3 {
                        return Err(err_at(sexpr, "Expected (perform <Eff> <op> <args>*)"));
                    }
                    let eff = parse_eff(&items[1])?;
                    let op = parse_eff_op(&items[2])?;
                    if eff == Eff::Infer && op == EffOp::Infer {
                        if items.len() != 7 {
                            return Err(err_at(
                                sexpr,
                                "Expected (perform Infer infer <cap> <Schema> <prompt> <input>)",
                            ));
                        }
                        let cap_var = expect_atom(&items[3])?.to_string();
                        let schema = parse_base_type(&items[4])?;
                        let prompt = Box::new(parse_expr(&items[5])?);
                        let input = Box::new(parse_expr(&items[6])?);
                        Ok(Expr::PerformInfer {
                            cap_var,
                            schema,
                            prompt,
                            input,
                        })
                    } else if eff == Eff::HumanApproval && op == EffOp::RequestCapGrant {
                        if items.len() != 6 {
                            return Err(err_at(
                                sexpr,
                                "Expected (perform HumanApproval request-cap-grant <approval-cap> <CapType> <reason>)",
                            ));
                        }
                        let approval_cap = expect_atom(&items[3])?.to_string();
                        let requested_cap = parse_cap_type(&items[4])?;
                        let reason = Box::new(parse_expr(&items[5])?);
                        Ok(Expr::PerformCapGrant {
                            approval_cap,
                            requested_cap,
                            reason,
                        })
                    } else if eff == Eff::Http && op == EffOp::HttpServe {
                        if items.len() < 5 {
                            return Err(err_at(
                                sexpr,
                                "Expected (perform Http http-serve <http-cap> <handler-fn> <cap-arg>*)",
                            ));
                        }
                        let cap_var = expect_atom(&items[3])?.to_string();
                        let handler_fn = expect_atom(&items[4])?.to_string();
                        let mut handler_caps = Vec::new();
                        for c in &items[5..] {
                            handler_caps.push(parse_expr(c)?);
                        }
                        Ok(Expr::PerformHttpServe {
                            cap_var,
                            handler_fn,
                            handler_caps,
                        })
                    } else if eff == Eff::Gui && op == EffOp::GuiRun {
                        if items.len() < 5 {
                            return Err(err_at(
                                sexpr,
                                "Expected (perform Gui gui-run <gui-cap> <handler-fn> <cap-arg>*)",
                            ));
                        }
                        let cap_var = expect_atom(&items[3])?.to_string();
                        let handler_fn = expect_atom(&items[4])?.to_string();
                        let mut handler_caps = Vec::new();
                        for c in &items[5..] {
                            handler_caps.push(parse_expr(c)?);
                        }
                        Ok(Expr::PerformGuiRun {
                            cap_var,
                            handler_fn,
                            handler_caps,
                        })
                    } else {
                        let mut args = Vec::new();
                        for a in &items[3..] {
                            args.push(parse_expr(a)?);
                        }
                        Ok(Expr::Perform { eff, op, args })
                    }
                }
                "handle" => {
                    if items.len() != 3 {
                        return Err(err_at(
                            sexpr,
                            "Expected (handle <body> (with (return (x) ...) (op ...)*))",
                        ));
                    }
                    let body = Box::new(parse_expr(&items[1])?);
                    let with_list = expect_list(&items[2])?;
                    if with_list.len() < 2 || expect_atom(&with_list[0])? != "with" {
                        return Err(err_at(&items[2], "Expected (with (return ...) (op ...)*)"));
                    }
                    let ret_items = expect_list(&with_list[1])?;
                    if ret_items.len() != 3 || expect_atom(&ret_items[0])? != "return" {
                        return Err(err_at(&with_list[1], "Expected (return (<var>) <expr>)"));
                    }
                    let ret_vars = expect_list(&ret_items[1])?;
                    if ret_vars.len() != 1 {
                        return Err(err_at(&ret_items[1], "Expected single binder (<var>) in return clause"));
                    }
                    let ret_var = expect_atom(&ret_vars[0])?.to_string();
                    let ret_body = Box::new(parse_expr(&ret_items[2])?);

                    let mut op_clauses = Vec::new();
                    for oc in &with_list[2..] {
                        let oc_items = expect_list(oc)?;
                        if oc_items.len() != 5 || expect_atom(&oc_items[0])? != "op" {
                            return Err(err_at(
                                oc,
                                "Expected (op <Eff> <eff-op> (<arg> <k>) <expr>)",
                            ));
                        }
                        let eff = parse_eff(&oc_items[1])?;
                        let op = parse_eff_op(&oc_items[2])?;
                        let binders = expect_list(&oc_items[3])?;
                        if binders.len() != 2 {
                            return Err(err_at(&oc_items[3], "Expected (<arg> <k>) in op clause"));
                        }
                        let arg_name = expect_atom(&binders[0])?.to_string();
                        let cont_name = expect_atom(&binders[1])?.to_string();
                        let clause_body = parse_expr(&oc_items[4])?;
                        op_clauses.push(OpClause {
                            eff,
                            op,
                            arg_name,
                            cont_name,
                            body: clause_body,
                        });
                    }

                    Ok(Expr::Handle {
                        body,
                        ret_var,
                        ret_body,
                        op_clauses,
                    })
                }
                "resume" => {
                    if items.len() != 3 {
                        return Err(err_at(sexpr, "Expected (resume <k> <expr>)"));
                    }
                    Ok(Expr::Resume {
                        cont_var: expect_atom(&items[1])?.to_string(),
                        value: Box::new(parse_expr(&items[2])?),
                    })
                }
                "seq" => {
                    if items.len() < 2 {
                        return Err(err_at(sexpr, "Expected (seq <expr>+)"));
                    }
                    let mut exprs = Vec::new();
                    for e in &items[1..] {
                        exprs.push(parse_expr(e)?);
                    }
                    Ok(Expr::Seq(exprs))
                }
                other => Err(err_at(&items[0], format!("Unknown expression form '{other}'"))),
            }
        }
    }
}
