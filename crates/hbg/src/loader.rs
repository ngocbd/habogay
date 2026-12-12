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

/// Loads a Habogay module from disk and recursively resolves `(import "...")` declarations
/// into a single self-contained, content-addressable `Module`.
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

    let root_name = load_recursive(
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

#[allow(clippy::too_many_arguments)]
fn load_recursive(
    path: &Path,
    is_root: bool,
    visited: &mut BTreeSet<PathBuf>,
    active_stack: &mut Vec<PathBuf>,
    merged_schemas: &mut BTreeMap<String, SchemaDecl>,
    merged_functions: &mut BTreeMap<String, FnDecl>,
    ordered_schemas: &mut Vec<SchemaDecl>,
    ordered_functions: &mut Vec<FnDecl>,
) -> Result<String, LoadError> {
    if active_stack.iter().any(|p| p == path) {
        return Err(LoadError {
            code: "E_IMPORT_CYCLE".into(),
            message: format!("Circular module import detected involving '{}'", path.display()),
        });
    }
    if visited.contains(path) {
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
        let import_path = base_dir.join(import_rel);
        let canonical_imp = fs::canonicalize(&import_path).map_err(|e| LoadError {
            code: "E_IMPORT_NOT_FOUND".into(),
            message: format!(
                "Cannot resolve import '{}' from '{}': {e}",
                import_rel,
                path.display()
            ),
        })?;
        load_recursive(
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
    visited.insert(path.to_path_buf());

    for schema in module.schemas {
        if let Some(existing) = merged_schemas.get(&schema.name) {
            if existing != &schema {
                return Err(LoadError {
                    code: "E_DUPLICATE_SCHEMA".into(),
                    message: format!(
                        "Conflicting schema '{}' imported from '{}'",
                        schema.name,
                        path.display()
                    ),
                });
            }
        } else {
            merged_schemas.insert(schema.name.clone(), schema.clone());
            ordered_schemas.push(schema);
        }
    }

    for func in module.functions {
        // Imported library modules do not override the entrypoint module's `main`.
        if !is_root && func.name == "main" {
            continue;
        }
        if merged_functions.contains_key(&func.name) {
            return Err(LoadError {
                code: "E_DUPLICATE_FUNCTION".into(),
                message: format!(
                    "Duplicate function '{}' defined in '{}'",
                    func.name,
                    path.display()
                ),
            });
        }
        merged_functions.insert(func.name.clone(), func.clone());
        ordered_functions.push(func);
    }

    Ok(module.name)
}
