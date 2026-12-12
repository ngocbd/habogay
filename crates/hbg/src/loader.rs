use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::{FnDecl, Module, SchemaDecl};
use crate::parser::parse_module;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for LoadError {}

/// Built-in Habogay standard library modules embedded directly into the `hbg` binary.
/// Allows `(import "std/math.hbg")`, `(import "std/tui.hbg")`, `(import "std/gui.hbg")`, etc.
/// from any working directory or standalone compiled executable.
pub fn embedded_std_module(spec: &str) -> Option<&'static str> {
    match spec {
        "std/math.hbg" | "std/math" => Some(include_str!("../../../std/math.hbg")),
        "std/strings.hbg" | "std/strings" => Some(include_str!("../../../std/strings.hbg")),
        "std/json.hbg" | "std/json" => Some(include_str!("../../../std/json.hbg")),
        "std/http.hbg" | "std/http" => Some(include_str!("../../../std/http.hbg")),
        "std/tui.hbg" | "std/tui" => Some(include_str!("../../../std/tui.hbg")),
        "std/gui.hbg" | "std/gui" => Some(include_str!("../../../std/gui.hbg")),
        _ => None,
    }
}

/// Loads a Habogay module from disk and recursively resolves `(import "...")` declarations
/// (both relative file imports and embedded `"std/..."` library imports) into a single
/// self-contained, content-addressable `Module`.
pub fn load_module_from_file(path: &Path) -> Result<Module, LoadError> {
    let canonical = fs::canonicalize(path).map_err(|e| LoadError {
        code: "E_IO_ERROR".into(),
        message: format!("Failed to locate '{}': {e}", path.display()),
    })?;

    let mut visited = BTreeSet::new();
    let mut active_stack = Vec::new();
    let mut merged_schemas: BTreeMap<String, SchemaDecl> = BTreeMap::new();
    let mut merged_functions: BTreeMap<String, FnDecl> = BTreeMap::new();
    let mut ordered_schemas: Vec<SchemaDecl> = Vec::new();
    let mut ordered_functions: Vec<FnDecl> = Vec::new();

    let root_name = load_file_recursive(
        &canonical,
        true,
        &mut visited,
        &mut active_stack,
        &mut merged_schemas,
        &mut merged_functions,
        &mut ordered_schemas,
        &mut ordered_functions,
    )?;

    Ok(Module {
        name: root_name,
        imports: Vec::new(),
        schemas: ordered_schemas,
        functions: ordered_functions,
    })
}

/// Parses a Habogay module from an in-memory string and resolves any `"std/..."` imports.
pub fn load_module_from_str(src: &str) -> Result<Module, LoadError> {
    let root = parse_module(src).map_err(|e| LoadError {
        code: "E_PARSE_ERROR".into(),
        message: e.to_string(),
    })?;

    let mut visited = BTreeSet::new();
    let mut merged_schemas: BTreeMap<String, SchemaDecl> = BTreeMap::new();
    let mut merged_functions: BTreeMap<String, FnDecl> = BTreeMap::new();
    let mut ordered_schemas: Vec<SchemaDecl> = Vec::new();
    let mut ordered_functions: Vec<FnDecl> = Vec::new();

    for imp in &root.imports {
        let Some(std_src) = embedded_std_module(imp) else {
            return Err(LoadError {
                code: "E_IMPORT_NOT_FOUND".into(),
                message: format!("In-memory module can only import embedded 'std/*' modules, got '{imp}'"),
            });
        };
        load_embedded_std(
            imp,
            std_src,
            &mut visited,
            &mut merged_schemas,
            &mut merged_functions,
            &mut ordered_schemas,
            &mut ordered_functions,
        )?;
    }

    merge_module_decls(
        root.schemas,
        root.functions,
        true,
        "<memory>",
        &mut merged_schemas,
        &mut merged_functions,
        &mut ordered_schemas,
        &mut ordered_functions,
    )?;

    Ok(Module {
        name: root.name,
        imports: Vec::new(),
        schemas: ordered_schemas,
        functions: ordered_functions,
    })
}

fn load_embedded_std(
    spec: &str,
    src: &str,
    visited: &mut BTreeSet<String>,
    merged_schemas: &mut BTreeMap<String, SchemaDecl>,
    merged_functions: &mut BTreeMap<String, FnDecl>,
    ordered_schemas: &mut Vec<SchemaDecl>,
    ordered_functions: &mut Vec<FnDecl>,
) -> Result<(), LoadError> {
    let key = format!("std::{spec}");
    if visited.contains(&key) {
        return Ok(());
    }
    visited.insert(key);
    let module = parse_module(src).map_err(|e| LoadError {
        code: "E_PARSE_ERROR".into(),
        message: format!("In embedded std module '{spec}': {e}"),
    })?;
    for imp in &module.imports {
        if let Some(sub_src) = embedded_std_module(imp) {
            load_embedded_std(
                imp,
                sub_src,
                visited,
                merged_schemas,
                merged_functions,
                ordered_schemas,
                ordered_functions,
            )?;
        }
    }
    merge_module_decls(
        module.schemas,
        module.functions,
        false,
        spec,
        merged_schemas,
        merged_functions,
        ordered_schemas,
        ordered_functions,
    )
}

#[allow(clippy::too_many_arguments)]
fn load_file_recursive(
    path: &Path,
    is_root: bool,
    visited: &mut BTreeSet<String>,
    active_stack: &mut Vec<PathBuf>,
    merged_schemas: &mut BTreeMap<String, SchemaDecl>,
    merged_functions: &mut BTreeMap<String, FnDecl>,
    ordered_schemas: &mut Vec<SchemaDecl>,
    ordered_functions: &mut Vec<FnDecl>,
) -> Result<String, LoadError> {
    let key = path.display().to_string();
    if active_stack.iter().any(|p| p == path) {
        return Err(LoadError {
            code: "E_IMPORT_CYCLE".into(),
            message: format!("Circular module import detected involving '{}'", path.display()),
        });
    }
    if visited.contains(&key) {
        return Ok(String::new());
    }

    let src = fs::read_to_string(path).map_err(|e| LoadError {
        code: "E_IO_ERROR".into(),
        message: format!("Failed to read '{}': {e}", path.display()),
    })?;
    let module = parse_module(&src).map_err(|e| LoadError {
        code: "E_PARSE_ERROR".into(),
        message: format!("In '{}': {e}", path.display()),
    })?;

    active_stack.push(path.to_path_buf());
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));

    for import_rel in &module.imports {
        if let Some(std_src) = embedded_std_module(import_rel) {
            load_embedded_std(
                import_rel,
                std_src,
                visited,
                merged_schemas,
                merged_functions,
                ordered_schemas,
                ordered_functions,
            )?;
            continue;
        }
        let import_path = base_dir.join(import_rel);
        let canonical_imp = fs::canonicalize(&import_path).map_err(|e| LoadError {
            code: "E_IMPORT_NOT_FOUND".into(),
            message: format!(
                "Cannot resolve import '{}' from '{}': {e}",
                import_rel,
                path.display()
            ),
        })?;
        load_file_recursive(
            &canonical_imp,
            false,
            visited,
            active_stack,
            merged_schemas,
            merged_functions,
            ordered_schemas,
            ordered_functions,
        )?;
    }

    active_stack.pop();
    visited.insert(key);

    merge_module_decls(
        module.schemas,
        module.functions,
        is_root,
        &path.display().to_string(),
        merged_schemas,
        merged_functions,
        ordered_schemas,
        ordered_functions,
    )?;

    Ok(module.name)
}

#[allow(clippy::too_many_arguments)]
fn merge_module_decls(
    schemas: Vec<SchemaDecl>,
    functions: Vec<FnDecl>,
    is_root: bool,
    source_label: &str,
    merged_schemas: &mut BTreeMap<String, SchemaDecl>,
    merged_functions: &mut BTreeMap<String, FnDecl>,
    ordered_schemas: &mut Vec<SchemaDecl>,
    ordered_functions: &mut Vec<FnDecl>,
) -> Result<(), LoadError> {
    for schema in schemas {
        if let Some(existing) = merged_schemas.get(&schema.name) {
            if existing != &schema {
                return Err(LoadError {
                    code: "E_DUPLICATE_SCHEMA".into(),
                    message: format!(
                        "Conflicting schema '{}' imported from '{source_label}'",
                        schema.name
                    ),
                });
            }
        } else {
            merged_schemas.insert(schema.name.clone(), schema.clone());
            ordered_schemas.push(schema);
        }
    }

    for func in functions {
        if !is_root && func.name == "main" {
            continue;
        }
        if merged_functions.contains_key(&func.name) {
            return Err(LoadError {
                code: "E_DUPLICATE_FUNCTION".into(),
                message: format!(
                    "Duplicate function '{}' defined in '{source_label}'",
                    func.name
                ),
            });
        }
        merged_functions.insert(func.name.clone(), func.clone());
        ordered_functions.push(func);
    }
    Ok(())
}
