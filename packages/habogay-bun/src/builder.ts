export type EffLabel =
  | "Net"
  | "Fs"
  | "Clock"
  | "HumanApproval"
  | "Infer"
  | "Mcp"
  | "BreakGlass";

export type SanitizerPolicy =
  | "strict-text"
  | "alnum-ident"
  | "approval-token"
  | "path-segment";

export type SchemaFieldType = "Str" | "Int" | "Bool" | "Unit";

export type FsMode = "r" | "w" | "rw";

export type CapSpec =
  | { kind: "NetCap"; host: string; methods: string[] }
  | { kind: "FsCap"; dir: string; mode: FsMode }
  | { kind: "LlmCap"; maxTokens: number }
  | { kind: "ClockCap" }
  | { kind: "ApprovalCap"; channel: string }
  | { kind: "McpCap"; server: string; tools: string[]; clearance: string }
  | {
      kind: "BreakGlassCap";
      scope: string;
      auditChannel: string;
      maxUses: number;
    };

/** Helper constructors for strongly-typed Habogay capabilities in TypeScript. */
export const Cap = {
  net(host: string, methods: string[]): CapSpec {
    return { kind: "NetCap", host, methods };
  },
  fs(dir: string, mode: FsMode = "rw"): CapSpec {
    return { kind: "FsCap", dir, mode };
  },
  llm(maxTokens: number): CapSpec {
    return { kind: "LlmCap", maxTokens };
  },
  clock(): CapSpec {
    return { kind: "ClockCap" };
  },
  approval(channel: string): CapSpec {
    return { kind: "ApprovalCap", channel };
  },
  mcp(server: string, tools: string[], clearance: string): CapSpec {
    return { kind: "McpCap", server, tools, clearance };
  },
  breakGlass(scope: string, auditChannel: string, maxUses = 1): CapSpec {
    return { kind: "BreakGlassCap", scope, auditChannel, maxUses };
  },
};

/** Escapes a TypeScript string into a valid `.hbg` string literal. */
export function escapeHbgString(value: string): string {
  const escaped = value
    .replaceAll("\\", "\\\\")
    .replaceAll('"', '\\"')
    .replaceAll("\n", "\\n")
    .replaceAll("\r", "\\r")
    .replaceAll("\t", "\\t");
  return `"${escaped}"`;
}

/** Represents a raw `.hbg` expression fragment. */
export interface HbgExpr {
  readonly code: string;
}

/** Expression helpers for `WorkflowBuilder`. */
export const Expr = {
  str(value: string): HbgExpr {
    return { code: escapeHbgString(value) };
  },
  int(value: number): HbgExpr {
    return { code: String(Math.trunc(value)) };
  },
  bool(value: boolean): HbgExpr {
    return { code: value ? "true" : "false" };
  },
  unit(): HbgExpr {
    return { code: "unit" };
  },
  ref(varName: string): HbgExpr {
    return { code: varName };
  },
  raw(code: string): HbgExpr {
    return { code };
  },
  binop(op: string, lhs: HbgExpr, rhs: HbgExpr): HbgExpr {
    return { code: `(binop ${op} ${lhs.code} ${rhs.code})` };
  },
  ifElse(cond: HbgExpr, thenBranch: HbgExpr, elseBranch: HbgExpr): HbgExpr {
    return { code: `(if ${cond.code} ${thenBranch.code} ${elseBranch.code})` };
  },
};

export function renderCapSpec(cap: CapSpec): string {
  switch (cap.kind) {
    case "NetCap": {
      const methods = cap.methods.map(escapeHbgString).join(" ");
      return `(NetCap :host ${escapeHbgString(cap.host)} :methods (${methods}))`;
    }
    case "FsCap":
      return `(FsCap :dir ${escapeHbgString(cap.dir)} :mode ${escapeHbgString(cap.mode)})`;
    case "LlmCap":
      return `(LlmCap :max-tokens ${Math.trunc(cap.maxTokens)})`;
    case "ClockCap":
      return "(ClockCap)";
    case "ApprovalCap":
      return `(ApprovalCap :channel ${escapeHbgString(cap.channel)})`;
    case "McpCap": {
      const tools = cap.tools.map(escapeHbgString).join(" ");
      return `(McpCap :server ${escapeHbgString(cap.server)} :tools (${tools}) :clearance ${escapeHbgString(cap.clearance)})`;
    }
    case "BreakGlassCap":
      return `(BreakGlassCap :scope ${escapeHbgString(cap.scope)} :audit-channel ${escapeHbgString(cap.auditChannel)} :max-uses ${Math.trunc(cap.maxUses)})`;
  }
}

export interface SchemaDef {
  name: string;
  fields: Record<string, SchemaFieldType>;
}

/**
 * Type-safe TypeScript fluent builder that compiles enterprise agent workflows
 * into canonical `.hbg` S-expressions for `hbg check` and `hbg run`.
 */
export class WorkflowBuilder {
  private readonly moduleName: string;
  private readonly schemas: SchemaDef[] = [];
  private readonly caps: Array<[string, CapSpec]> = [];
  private readonly effs = new Set<EffLabel>();
  private readonly bindings: Array<[string, string]> = [];
  private retType = "Unit@Trusted";
  private retExpr: HbgExpr = Expr.unit();

  constructor(moduleName: string) {
    this.moduleName = moduleName;
  }

  /** Declares a structured schema (typically used as the target of `Infer<Schema>`). */
  schema(name: string, fields: Record<string, SchemaFieldType>): this {
    this.schemas.push({ name, fields });
    return this;
  }

  /** Binds a capability parameter on `main`. */
  cap(varName: string, spec: CapSpec): this {
    this.caps.push([varName, spec]);
    return this;
  }

  /** Explicitly declares an effect label in `(eff ...)`. */
  effect(eff: EffLabel): this {
    this.effs.add(eff);
    return this;
  }

  /** Calls an MCP server tool (e.g., Atlas) — returns `Str@Untrusted`. */
  stepMcpCall(
    outVar: string,
    mcpCapVar: string,
    tool: string,
    payload: HbgExpr | string,
  ): this {
    this.effs.add("Mcp");
    const payloadCode =
      typeof payload === "string" ? escapeHbgString(payload) : payload.code;
    this.bindings.push([
      outVar,
      `(perform Mcp mcp-call ${mcpCapVar} ${escapeHbgString(tool)} ${payloadCode})`,
    ]);
    return this;
  }

  /** Invokes neuro-symbolic `Infer<Schema>` — returns `Schema@Untrusted`. */
  stepInfer(
    outVar: string,
    llmCapVar: string,
    schemaName: string,
    prompt: HbgExpr | string,
    input: HbgExpr | string,
  ): this {
    this.effs.add("Infer");
    const promptCode =
      typeof prompt === "string" ? escapeHbgString(prompt) : prompt.code;
    const inputCode =
      typeof input === "string" ? escapeHbgString(input) : input.code;
    this.bindings.push([
      outVar,
      `(perform Infer infer ${llmCapVar} ${schemaName} ${promptCode} ${inputCode})`,
    ]);
    return this;
  }

  /** Projects a field from a schema record value. */
  stepGet(outVar: string, recordVar: string, field: string): this {
    this.bindings.push([outVar, `(get ${recordVar} ${field})`]);
    return this;
  }

  /** Declassifies an `Untrusted` value through an audited `Sanitizer` policy. */
  stepSanitize(
    outVar: string,
    policy: SanitizerPolicy,
    expr: HbgExpr | string,
  ): this {
    const exprCode = typeof expr === "string" ? expr : expr.code;
    this.bindings.push([
      outVar,
      `(sanitize :policy ${escapeHbgString(policy)} ${exprCode})`,
    ]);
    return this;
  }

  /** Statically attenuates (narrows) an existing capability token. */
  stepAttenuate(outCapVar: string, parentCapVar: string, target: CapSpec): this {
    this.bindings.push([
      outCapVar,
      `(attenuate ${parentCapVar} ${renderCapSpec(target)})`,
    ]);
    return this;
  }

  /** Writes trusted data to an authorized `FsCap` path. */
  stepFsWrite(
    outVar: string,
    fsCapVar: string,
    path: HbgExpr | string,
    data: HbgExpr | string,
  ): this {
    this.effs.add("Fs");
    const pathCode = typeof path === "string" ? escapeHbgString(path) : path.code;
    const dataCode = typeof data === "string" ? data : data.code;
    this.bindings.push([
      outVar,
      `(perform Fs fs-write ${fsCapVar} ${pathCode} ${dataCode})`,
    ]);
    return this;
  }

  /** Reads from an authorized `FsCap` path — returns `Str@Untrusted`. */
  stepFsRead(outVar: string, fsCapVar: string, path: HbgExpr | string): this {
    this.effs.add("Fs");
    const pathCode = typeof path === "string" ? escapeHbgString(path) : path.code;
    this.bindings.push([outVar, `(perform Fs fs-read ${fsCapVar} ${pathCode})`]);
    return this;
  }

  /** Performs HTTP GET under `NetCap` — returns `Str@Untrusted`. */
  stepNetGet(outVar: string, netCapVar: string, url: HbgExpr | string): this {
    this.effs.add("Net");
    const urlCode = typeof url === "string" ? escapeHbgString(url) : url.code;
    this.bindings.push([outVar, `(perform Net net-get ${netCapVar} ${urlCode})`]);
    return this;
  }

  /** Performs HTTP POST under `NetCap` (requires trusted URL & body). */
  stepNetPost(
    outVar: string,
    netCapVar: string,
    url: HbgExpr | string,
    body: HbgExpr | string,
  ): this {
    this.effs.add("Net");
    const urlCode = typeof url === "string" ? escapeHbgString(url) : url.code;
    const bodyCode = typeof body === "string" ? body : body.code;
    this.bindings.push([
      outVar,
      `(perform Net net-post ${netCapVar} ${urlCode} ${bodyCode})`,
    ]);
    return this;
  }

  /** Suspends execution for a free-text `HumanApproval` decision (`Str@Untrusted`). */
  stepRequestApproval(
    outVar: string,
    approvalCapVar: string,
    prompt: HbgExpr | string,
  ): this {
    this.effs.add("HumanApproval");
    const promptCode =
      typeof prompt === "string" ? escapeHbgString(prompt) : prompt.code;
    this.bindings.push([
      outVar,
      `(perform HumanApproval request-approval ${approvalCapVar} ${promptCode})`,
    ]);
    return this;
  }

  /**
   * Suspends execution and requests a Just-in-Time (JIT) one-shot capability grant
   * from the designated Owner. On `"approved"`, mints `requestedCap` as `outCapVar`.
   */
  stepRequestCapGrant(
    outCapVar: string,
    approvalCapVar: string,
    requestedCap: CapSpec,
    reason: HbgExpr | string,
  ): this {
    this.effs.add("HumanApproval");
    const reasonCode =
      typeof reason === "string" ? escapeHbgString(reason) : reason.code;
    this.bindings.push([
      outCapVar,
      `(perform HumanApproval request-cap-grant ${approvalCapVar} ${renderCapSpec(requestedCap)} ${reasonCode})`,
    ]);
    return this;
  }

  /** Executes an audited emergency `BreakGlass` bypass (decrements `max-uses`). */
  stepBreakGlass(
    outVar: string,
    bgCapVar: string,
    scope: string,
    reason: HbgExpr | string,
    summary: HbgExpr | string,
  ): this {
    this.effs.add("BreakGlass");
    const reasonCode =
      typeof reason === "string" ? escapeHbgString(reason) : reason.code;
    const summaryCode =
      typeof summary === "string" ? escapeHbgString(summary) : summary.code;
    this.bindings.push([
      outVar,
      `(perform BreakGlass break-glass ${bgCapVar} ${escapeHbgString(scope)} ${reasonCode} ${summaryCode})`,
    ]);
    return this;
  }

  /** Binds an arbitrary `.hbg` S-expression to `outVar`. */
  stepRaw(outVar: string, expr: HbgExpr | string): this {
    const code = typeof expr === "string" ? expr : expr.code;
    this.bindings.push([outVar, code]);
    return this;
  }

  /** Sets the return type and final result expression of `main`. */
  returns(retType: string, expr: HbgExpr): this {
    this.retType = retType;
    this.retExpr = expr;
    return this;
  }

  /** Renders only the body S-expression (for use with `injectCapabilities`). */
  buildBody(): string {
    if (this.bindings.length === 0) {
      return this.retExpr.code;
    }
    const renderedBindings = this.bindings
      .map(([name, rhs]) => `      (${name} ${rhs})`)
      .join("\n");
    return `(let (\n${renderedBindings}\n    )\n      ${this.retExpr.code})`;
  }

  /** Returns the declared schemas on this builder. */
  getSchemas(): SchemaDef[] {
    return [...this.schemas];
  }

  /** Returns the declared return type. */
  getReturnType(): string {
    return this.retType;
  }

  /** Compiles the full `.hbg` module source string. */
  build(): string {
    const schemaBlocks = this.schemas
      .map((s) => {
        const fields = Object.entries(s.fields)
          .map(([fname, fty]) => `    (field ${fname} ${fty})`)
          .join("\n");
        return `  (schema ${s.name}\n${fields})`;
      })
      .join("\n\n");

    const capLines = this.caps
      .map(([name, spec]) => `      (${name} ${renderCapSpec(spec)})`)
      .join("\n");

    const effList = Array.from(this.effs).sort().join(" ");
    const capsSection =
      capLines.length > 0 ? `(caps\n${capLines})` : "(caps)";
    const effSection = effList.length > 0 ? `(eff ${effList})` : "(eff)";

    const parts = [`(module ${this.moduleName}`];
    if (schemaBlocks.length > 0) {
      parts.push(schemaBlocks);
    }
    parts.push(
      `  (fn main\n    (params)\n    ${capsSection}\n    ${effSection}\n    (ret ${this.retType})\n    ${this.buildBody()}))`,
    );
    return parts.join("\n\n") + "\n";
  }
}

export function defineWorkflow(moduleName: string): WorkflowBuilder {
  return new WorkflowBuilder(moduleName);
}
