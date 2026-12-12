use std::path::Path;
use std::process::Command;
use std::time::Duration;

use rusqlite::{params_from_iter, types::ValueRef, Connection};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::ast::{extract_sql_tables, StdOp, Taint};
use crate::eval::{RuntimeError, Value, ValueKind};

fn err(code: &str, msg: impl Into<String>) -> RuntimeError {
    RuntimeError {
        code: code.to_string(),
        message: msg.into(),
    }
}

/// Evaluates pure standard library operations while strictly preserving taint lattice monotonicity:
/// `out_taint = join(arg_1.taint, ..., arg_n.taint)`.
pub fn eval_stdop(op: StdOp, args: Vec<Value>) -> Result<Value, RuntimeError> {
    let agg_taint = args
        .iter()
        .fold(Taint::Trusted, |acc, v| acc.join(v.taint));

    let kind = match op {
        StdOp::Not => {
            let ValueKind::Bool(b) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'not' expects Bool"));
            };
            ValueKind::Bool(!b)
        }
        StdOp::StrLen => {
            let ValueKind::Str(s) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-len' expects Str"));
            };
            ValueKind::Int(s.chars().count() as i64)
        }
        StdOp::StrContains => {
            let (ValueKind::Str(hay), ValueKind::Str(needle)) = (&args[0].kind, &args[1].kind)
            else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-contains' expects (Str, Str)"));
            };
            ValueKind::Bool(hay.contains(needle.as_str()))
        }
        StdOp::StrStartsWith => {
            let (ValueKind::Str(s), ValueKind::Str(prefix)) = (&args[0].kind, &args[1].kind)
            else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-starts-with' expects (Str, Str)"));
            };
            ValueKind::Bool(s.starts_with(prefix.as_str()))
        }
        StdOp::StrEndsWith => {
            let (ValueKind::Str(s), ValueKind::Str(suffix)) = (&args[0].kind, &args[1].kind)
            else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-ends-with' expects (Str, Str)"));
            };
            ValueKind::Bool(s.ends_with(suffix.as_str()))
        }
        StdOp::StrTrim => {
            let ValueKind::Str(s) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-trim' expects Str"));
            };
            ValueKind::Str(s.trim().to_string())
        }
        StdOp::StrLower => {
            let ValueKind::Str(s) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-lower' expects Str"));
            };
            ValueKind::Str(s.to_lowercase())
        }
        StdOp::StrUpper => {
            let ValueKind::Str(s) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-upper' expects Str"));
            };
            ValueKind::Str(s.to_uppercase())
        }
        StdOp::StrSplit => {
            let (ValueKind::Str(s), ValueKind::Str(delim)) = (&args[0].kind, &args[1].kind) else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-split' expects (Str, Str)"));
            };
            let parts = if s.is_empty() {
                Vec::new()
            } else {
                s.split(delim.as_str())
                    .map(|p| Value {
                        kind: ValueKind::Str(p.to_string()),
                        taint: agg_taint,
                    })
                    .collect()
            };
            ValueKind::List(parts)
        }
        StdOp::StrReplace => {
            let (ValueKind::Str(s), ValueKind::Str(from), ValueKind::Str(to)) =
                (&args[0].kind, &args[1].kind, &args[2].kind)
            else {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'str-replace' expects (Str, Str, Str)",
                ));
            };
            ValueKind::Str(s.replace(from.as_str(), to.as_str()))
        }
        StdOp::StrSlice => {
            let (ValueKind::Str(s), ValueKind::Int(start), ValueKind::Int(end)) =
                (&args[0].kind, &args[1].kind, &args[2].kind)
            else {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'str-slice' expects (Str, Int, Int)",
                ));
            };
            let chars: Vec<char> = s.chars().collect();
            let s_idx = (*start).max(0) as usize;
            let e_idx = (*end).max(0) as usize;
            let clamped_s = s_idx.min(chars.len());
            let clamped_e = e_idx.min(chars.len()).max(clamped_s);
            let out: String = chars[clamped_s..clamped_e].iter().collect();
            ValueKind::Str(out)
        }
        StdOp::IntToStr => {
            let ValueKind::Int(n) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'int-to-str' expects Int"));
            };
            ValueKind::Str(n.to_string())
        }
        StdOp::StrToInt => {
            let (ValueKind::Str(s), ValueKind::Int(default)) = (&args[0].kind, &args[1].kind)
            else {
                return Err(err("E_TYPE_MISMATCH", "std 'str-to-int' expects (Str, Int)"));
            };
            let parsed = s.trim().parse::<i64>().unwrap_or(*default);
            ValueKind::Int(parsed)
        }
        StdOp::ListLen => {
            let ValueKind::List(items) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'list-len' expects List"));
            };
            ValueKind::Int(items.len() as i64)
        }
        StdOp::ListGet => {
            let (ValueKind::List(items), ValueKind::Int(idx)) = (&args[0].kind, &args[1].kind)
            else {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'list-get' expects (List, Int, default)",
                ));
            };
            if *idx >= 0 && (*idx as usize) < items.len() {
                let mut item = items[*idx as usize].clone();
                item.taint = item.taint.join(agg_taint);
                return Ok(item);
            } else {
                let mut def = args[2].clone();
                def.taint = def.taint.join(agg_taint);
                return Ok(def);
            }
        }
        StdOp::ListPush => {
            let ValueKind::List(mut items) = args[0].kind.clone() else {
                return Err(err("E_TYPE_MISMATCH", "std 'list-push' expects (List, val)"));
            };
            items.push(args[1].clone());
            ValueKind::List(items)
        }
        StdOp::ListJoin => {
            let (ValueKind::List(items), ValueKind::Str(sep)) = (&args[0].kind, &args[1].kind)
            else {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'list-join' expects (List<Str>, Str)",
                ));
            };
            let mut parts = Vec::with_capacity(items.len());
            for it in items {
                let ValueKind::Str(s) = &it.kind else {
                    return Err(err("E_TYPE_MISMATCH", "list-join element must be Str"));
                };
                parts.push(s.as_str());
            }
            ValueKind::Str(parts.join(sep.as_str()))
        }
        StdOp::ListContains => {
            let ValueKind::List(items) = &args[0].kind else {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'list-contains' expects (List, val)",
                ));
            };
            let needle = &args[1].kind;
            ValueKind::Bool(items.iter().any(|it| &it.kind == needle))
        }
        StdOp::JsonGet => {
            let (ValueKind::Str(raw), ValueKind::Str(path)) = (&args[0].kind, &args[1].kind) else {
                return Err(err("E_TYPE_MISMATCH", "std 'json-get' expects (Str, Str)"));
            };
            let Ok(parsed) = serde_json::from_str::<JsonValue>(raw) else {
                return Ok(Value {
                    kind: ValueKind::Str(String::new()),
                    taint: agg_taint,
                });
            };
            let mut cur = &parsed;
            for seg in path.split('.') {
                if seg.is_empty() {
                    continue;
                }
                match cur {
                    JsonValue::Object(map) => {
                        if let Some(next) = map.get(seg) {
                            cur = next;
                        } else {
                            return Ok(Value {
                                kind: ValueKind::Str(String::new()),
                                taint: agg_taint,
                            });
                        }
                    }
                    JsonValue::Array(arr) => {
                        if let Ok(i) = seg.parse::<usize>() {
                            if let Some(next) = arr.get(i) {
                                cur = next;
                            } else {
                                return Ok(Value {
                                    kind: ValueKind::Str(String::new()),
                                    taint: agg_taint,
                                });
                            }
                        } else {
                            return Ok(Value {
                                kind: ValueKind::Str(String::new()),
                                taint: agg_taint,
                            });
                        }
                    }
                    _ => {
                        return Ok(Value {
                            kind: ValueKind::Str(String::new()),
                            taint: agg_taint,
                        });
                    }
                }
            }
            let out = match cur {
                JsonValue::String(s) => s.clone(),
                JsonValue::Null => String::new(),
                other => other.to_string(),
            };
            ValueKind::Str(out)
        }
        StdOp::JsonObj => {
            if !args.len().is_multiple_of(2) {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'json-obj' requires even number of (key, val) args",
                ));
            }
            let mut map = JsonMap::new();
            for pair in args.chunks(2) {
                let ValueKind::Str(k) = &pair[0].kind else {
                    return Err(err("E_TYPE_MISMATCH", "std 'json-obj' key must be Str"));
                };
                let jv = match &pair[1].kind {
                    ValueKind::Str(s) => JsonValue::String(s.clone()),
                    ValueKind::Int(n) => JsonValue::Number((*n).into()),
                    ValueKind::Bool(b) => JsonValue::Bool(*b),
                    _ => {
                        return Err(err(
                            "E_TYPE_MISMATCH",
                            "std 'json-obj' value must be Str, Int, or Bool",
                        ))
                    }
                };
                map.insert(k.clone(), jv);
            }
            let serialized = serde_json::to_string(&JsonValue::Object(map))
                .map_err(|e| err("E_JSON_ERROR", format!("Failed to encode JSON: {e}")))?;
            ValueKind::Str(serialized)
        }
        StdOp::JsonEscape => {
            let ValueKind::Str(s) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'json-escape' expects Str"));
            };
            let quoted = serde_json::to_string(s)
                .map_err(|e| err("E_JSON_ERROR", format!("Failed to escape JSON string: {e}")))?;
            ValueKind::Str(quoted)
        }
        StdOp::JsonArrayLen => {
            let ValueKind::Str(raw) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'json-array-len' expects Str"));
            };
            let len = serde_json::from_str::<JsonValue>(raw)
                .ok()
                .and_then(|v| v.as_array().map(|a| a.len() as i64))
                .unwrap_or(0);
            ValueKind::Int(len)
        }
        StdOp::JsonArrayGet => {
            let (ValueKind::Str(raw), ValueKind::Int(idx)) = (&args[0].kind, &args[1].kind) else {
                return Err(err(
                    "E_TYPE_MISMATCH",
                    "std 'json-array-get' expects (Str, Int)",
                ));
            };
            let out = if *idx < 0 {
                String::new()
            } else {
                serde_json::from_str::<JsonValue>(raw)
                    .ok()
                    .and_then(|v| {
                        v.as_array()
                            .and_then(|a| a.get(*idx as usize))
                            .map(|el| match el {
                                JsonValue::String(s) => s.clone(),
                                other => other.to_string(),
                            })
                    })
                    .unwrap_or_default()
            };
            ValueKind::Str(out)
        }
        StdOp::Blake3 => {
            let ValueKind::Str(s) = &args[0].kind else {
                return Err(err("E_TYPE_MISMATCH", "std 'blake3' expects Str"));
            };
            ValueKind::Str(blake3::hash(s.as_bytes()).to_hex().to_string())
        }
    };

    Ok(Value {
        kind,
        taint: agg_taint,
    })
}

/// Executes an allowlisted Linux executable directly via `execve` (no shell interpolation).
pub fn exec_linux_proc(
    allowed_bins: &[String],
    bin: &str,
    args: &[String],
) -> Result<String, RuntimeError> {
    if !allowed_bins.iter().any(|b| b == bin) {
        return Err(err(
            "E_CAP_SCOPE_VIOLATION",
            format!("Binary '{bin}' denied by ProcCap(bins={allowed_bins:?})"),
        ));
    }
    let output = Command::new(bin).args(args).output().map_err(|e| {
        err(
            "E_PROC_ERROR",
            format!("Failed to execute '{bin}': {e}"),
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(err(
            "E_PROC_EXIT",
            format!(
                "Command '{bin}' exited with status {}: {}",
                output.status,
                stderr.trim()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn open_sqlite(db_path: &str) -> Result<Connection, RuntimeError> {
    if db_path == ":memory:" {
        Connection::open_in_memory()
    } else {
        if let Some(parent) = Path::new(db_path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        Connection::open(db_path)
    }
    .map_err(|e| err("E_SQL_ERROR", format!("Failed to open SQLite '{db_path}': {e}")))
}

fn verify_sql_tables(sql: &str, allowed_tables: &[String], db: &str) -> Result<(), RuntimeError> {
    let tables = extract_sql_tables(sql).map_err(|m| err("E_CAP_SCOPE_VIOLATION", m))?;
    for tbl in tables {
        if !allowed_tables.iter().any(|t| t.eq_ignore_ascii_case(&tbl)) {
            return Err(err(
                "E_CAP_SCOPE_VIOLATION",
                format!("SQL table '{tbl}' denied by SqlCap(db=\"{db}\", tables={allowed_tables:?})"),
            ));
        }
    }
    Ok(())
}

/// Executes a parameterized SQLite write statement (`CREATE/INSERT/UPDATE/DELETE`).
pub fn exec_sqlite_write(
    db_path: &str,
    allowed_tables: &[String],
    sql: &str,
    params: &[String],
) -> Result<i64, RuntimeError> {
    verify_sql_tables(sql, allowed_tables, db_path)?;
    let conn = open_sqlite(db_path)?;
    let rows = conn
        .execute(sql, params_from_iter(params.iter()))
        .map_err(|e| err("E_SQL_ERROR", format!("SQLite exec error: {e}")))?;
    Ok(rows as i64)
}

/// Executes a parameterized SQLite query and returns a JSON array of row objects.
pub fn exec_sqlite_query(
    db_path: &str,
    allowed_tables: &[String],
    sql: &str,
    params: &[String],
) -> Result<String, RuntimeError> {
    verify_sql_tables(sql, allowed_tables, db_path)?;
    let conn = open_sqlite(db_path)?;
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| err("E_SQL_ERROR", format!("SQLite prepare error: {e}")))?;
    let col_names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut rows = stmt
        .query(params_from_iter(params.iter()))
        .map_err(|e| err("E_SQL_ERROR", format!("SQLite query error: {e}")))?;

    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| err("E_SQL_ERROR", format!("SQLite row fetch error: {e}")))?
    {
        let mut obj = JsonMap::new();
        for (i, col) in col_names.iter().enumerate() {
            let val = match row.get_ref(i) {
                Ok(ValueRef::Null) => JsonValue::Null,
                Ok(ValueRef::Integer(n)) => JsonValue::Number(n.into()),
                Ok(ValueRef::Real(f)) => serde_json::Number::from_f64(f)
                    .map(JsonValue::Number)
                    .unwrap_or(JsonValue::Null),
                Ok(ValueRef::Text(b)) => JsonValue::String(String::from_utf8_lossy(b).to_string()),
                Ok(ValueRef::Blob(b)) => JsonValue::String(format!("blob:{}bytes", b.len())),
                Err(_) => JsonValue::Null,
            };
            obj.insert(col.clone(), val);
        }
        out.push(JsonValue::Object(obj));
    }

    serde_json::to_string(&JsonValue::Array(out))
        .map_err(|e| err("E_JSON_ERROR", format!("Failed to encode SQLite rows as JSON: {e}")))
}

/// Performs a live HTTP GET request via `ureq` (timeout 15s).
pub fn exec_live_http_get(url: &str) -> Result<String, RuntimeError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| err("E_NET_ERROR", format!("HTTP GET '{url}' failed: {e}")))?;
    resp.into_string()
        .map_err(|e| err("E_NET_ERROR", format!("Failed to read HTTP GET body: {e}")))
}

/// Performs a live HTTP POST request via `ureq` (timeout 15s).
pub fn exec_live_http_post(url: &str, body: &str) -> Result<String, RuntimeError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();
    let resp = agent
        .post(url)
        .set("Content-Type", "application/json")
        .send_string(body)
        .map_err(|e| err("E_NET_ERROR", format!("HTTP POST '{url}' failed: {e}")))?;
    resp.into_string()
        .map_err(|e| err("E_NET_ERROR", format!("Failed to read HTTP POST body: {e}")))
}
