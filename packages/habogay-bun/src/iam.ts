import {
  Cap,
  type CapSpec,
  type EffLabel,
  renderCapSpec,
  type SchemaDef,
} from "./builder.ts";

/**
 * Backend-authoritative IAM identity for employee `A` / personal agent `A1`.
 * Always constructed by your BunJS server from verified JWT / RBAC / DB records —
 * NEVER supplied by an LLM or untrusted client.
 */
export interface IamPrincipal {
  userId: string;
  department: string;
  clearance: string;
  /** Authorized tools on the global `atlas` MCP server for this principal. */
  atlasTools?: string[];
  /** Authorized local workspace directory for this principal's agent. */
  workspaceDir?: string;
  /** Maximum LLM token budget per workflow run. */
  llmMaxTokens?: number;
  /** Approval channel (e.g. department owner Slack channel / ID). */
  ownerApprovalChannel?: string;
  /** Optional emergency break-glass authorization. */
  breakGlass?: {
    scope: string;
    auditChannel: string;
    maxUses: number;
  };
  /** Optional extra capabilities granted by corporate RBAC. */
  extraCaps?: Record<string, CapSpec>;
}

export interface AuthoritativeAuthority {
  caps: Record<string, CapSpec>;
  allowedEffs: EffLabel[];
}

/**
 * Derives baseline Habogay capabilities (`YY`) and allowed effects directly
 * from a verified corporate IAM principal.
 */
export function authorityFromIamPrincipal(
  principal: IamPrincipal,
): AuthoritativeAuthority {
  const caps: Record<string, CapSpec> = {};
  const effs = new Set<EffLabel>();

  if (principal.atlasTools && principal.atlasTools.length > 0) {
    caps.atlas = Cap.mcp("atlas", principal.atlasTools, principal.clearance);
    effs.add("Mcp");
  }
  if (principal.workspaceDir) {
    caps["dept-fs"] = Cap.fs(principal.workspaceDir, "rw");
    effs.add("Fs");
  }
  if (principal.llmMaxTokens && principal.llmMaxTokens > 0) {
    caps.llm = Cap.llm(principal.llmMaxTokens);
    effs.add("Infer");
  }
  if (principal.ownerApprovalChannel) {
    caps.approval = Cap.approval(principal.ownerApprovalChannel);
    effs.add("HumanApproval");
  }
  if (principal.breakGlass && principal.breakGlass.maxUses > 0) {
    caps.bg = Cap.breakGlass(
      principal.breakGlass.scope,
      principal.breakGlass.auditChannel,
      principal.breakGlass.maxUses,
    );
    effs.add("BreakGlass");
  }
  if (principal.extraCaps) {
    for (const [name, spec] of Object.entries(principal.extraCaps)) {
      caps[name] = spec;
      if (spec.kind === "NetCap") effs.add("Net");
      if (spec.kind === "FsCap") effs.add("Fs");
      if (spec.kind === "LlmCap") effs.add("Infer");
      if (spec.kind === "ClockCap") effs.add("Clock");
      if (spec.kind === "ApprovalCap") effs.add("HumanApproval");
      if (spec.kind === "McpCap") effs.add("Mcp");
      if (spec.kind === "BreakGlassCap") effs.add("BreakGlass");
    }
  }

  return {
    caps,
    allowedEffs: Array.from(effs).sort(),
  };
}

export interface InjectCapabilitiesOptions {
  /** Authoritative capabilities & effects derived from backend IAM/RBAC. */
  authority: AuthoritativeAuthority;
  /** Module name (used when wrapping a body-only plan). */
  moduleName?: string;
  /** Optional schemas to attach when wrapping a body-only plan. */
  schemas?: SchemaDef[];
  /** Return type when wrapping a body-only plan (defaults to `Str@Trusted`). */
  retType?: string;
}

/**
 * Replaces a balanced top-level S-expression form `(head ...)` inside `(fn main ...)`
 * with an authoritative replacement, ignoring comments and string literals.
 */
function replaceBalancedSection(
  source: string,
  sectionHead: string,
  replacement: string,
): { replaced: boolean; output: string } {
  const len = source.length;
  let i = 0;
  let inStr = false;
  let inComment = false;

  while (i < len) {
    const ch = source[i];
    if (inComment) {
      if (ch === "\n") inComment = false;
      i++;
      continue;
    }
    if (inStr) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') inStr = false;
      i++;
      continue;
    }
    if (ch === ";") {
      inComment = true;
      i++;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      i++;
      continue;
    }

    if (ch === "(") {
      let j = i + 1;
      while (j < len && /\s/.test(source[j])) j++;
      const headStart = j;
      while (j < len && !/[\s()";]/.test(source[j])) j++;
      const head = source.slice(headStart, j);

      if (head === sectionHead) {
        // Scan until the matching closing ')'
        let depth = 1;
        let k = j;
        let str = false;
        let cmt = false;
        while (k < len && depth > 0) {
          const c = source[k];
          if (cmt) {
            if (c === "\n") cmt = false;
            k++;
            continue;
          }
          if (str) {
            if (c === "\\") {
              k += 2;
              continue;
            }
            if (c === '"') str = false;
            k++;
            continue;
          }
          if (c === ";") {
            cmt = true;
          } else if (c === '"') {
            str = true;
          } else if (c === "(") {
            depth++;
          } else if (c === ")") {
            depth--;
          }
          k++;
        }
        if (depth !== 0) {
          throw new Error(
            `Malformed S-expression: unclosed '(${sectionHead} ...)'`,
          );
        }
        return {
          replaced: true,
          output: source.slice(0, i) + replacement + source.slice(k),
        };
      }
    }
    i++;
  }
  return { replaced: false, output: source };
}

function formatCapsSection(caps: Record<string, CapSpec>): string {
  const entries = Object.entries(caps);
  if (entries.length === 0) return "(caps)";
  const lines = entries
    .map(([name, spec]) => `      (${name} ${renderCapSpec(spec)})`)
    .join("\n");
  return `(caps\n${lines})`;
}

function formatEffSection(effs: EffLabel[]): string {
  const unique = Array.from(new Set(effs)).sort();
  return unique.length > 0 ? `(eff ${unique.join(" ")})` : "(eff)";
}

/**
 * Enforces backend authority over an untrusted/LLM-generated `.hbg` plan:
 *
 * - If `untrustedPlan` is a full `(module ...)` (e.g., generated by an LLM),
 *   any `(caps ...)` and `(eff ...)` declared by the LLM are **stripped and
 *   forcibly overwritten** with `options.authority` from corporate IAM.
 * - If `untrustedPlan` is a bare body expression (e.g., from `builder.buildBody()`),
 *   wraps it in a complete `(module ...)` with `options.authority`.
 *
 * Passing the resulting source to `hbg.checkSource(...)` guarantees that any
 * prompt-injected capability escalation or unauthorized MCP tool call is
 * rejected statically before execution.
 */
export function injectCapabilities(
  untrustedPlan: string,
  options: InjectCapabilitiesOptions,
): string {
  const trimmed = untrustedPlan.trim();
  const capsBlock = formatCapsSection(options.authority.caps);
  const effBlock = formatEffSection(options.authority.allowedEffs);

  // Detect whether input is already a full `(module ...)` form (ignoring leading comments)
  const withoutLeadingComments = trimmed
    .split("\n")
    .filter((line) => !line.trimStart().startsWith(";"))
    .join("\n")
    .trimStart();

  if (withoutLeadingComments.startsWith("(module")) {
    const step1 = replaceBalancedSection(trimmed, "caps", capsBlock);
    if (!step1.replaced) {
      throw new Error(
        "Untrusted module is missing a `(caps ...)` section to overwrite",
      );
    }
    const step2 = replaceBalancedSection(step1.output, "eff", effBlock);
    if (!step2.replaced) {
      throw new Error(
        "Untrusted module is missing an `(eff ...)` section to overwrite",
      );
    }
    return step2.output;
  }

  // Body-only plan: wrap into an authoritative module envelope
  const modName = options.moduleName ?? "injected_workflow";
  const retType = options.retType ?? "Str@Trusted";
  const schemaBlocks = (options.schemas ?? [])
    .map((s) => {
      const fields = Object.entries(s.fields)
        .map(([fname, fty]) => `    (field ${fname} ${fty})`)
        .join("\n");
      return `  (schema ${s.name}\n${fields})`;
    })
    .join("\n\n");

  const parts = [`(module ${modName}`];
  if (schemaBlocks.length > 0) parts.push(schemaBlocks);
  parts.push(
    `  (fn main\n    (params)\n    ${capsBlock}\n    ${effBlock}\n    (ret ${retType})\n    ${trimmed}))`,
  );
  return parts.join("\n\n") + "\n";
}
