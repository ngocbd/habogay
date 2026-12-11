import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type {
  CheckpointRecord,
  CheckpointStore,
} from "./checkpoint_store.ts";

export {
  Cap,
  defineWorkflow,
  escapeHbgString,
  Expr,
  renderCapSpec,
  WorkflowBuilder,
  type CapSpec,
  type EffLabel,
  type FsMode,
  type HbgExpr,
  type SanitizerPolicy,
  type SchemaDef,
  type SchemaFieldType,
} from "./builder.ts";

export {
  authorityFromIamPrincipal,
  injectCapabilities,
  type AuthoritativeAuthority,
  type IamPrincipal,
  type InjectCapabilitiesOptions,
} from "./iam.ts";

export {
  InMemoryCheckpointStore,
  SqliteCheckpointStore,
  type CheckpointRecord,
  type CheckpointStatus,
  type CheckpointStore,
  type StoredSuspendedEffect,
} from "./checkpoint_store.ts";

export interface Diagnostic {
  code: string;
  function: string;
  message: string;
}

export interface CheckReport {
  ok: boolean;
  module?: string;
  diagnostics: Diagnostic[];
}

export interface HashReport {
  module_name: string;
  module_hash: string;
  schema_hashes: Record<string, string>;
  function_hashes: Record<string, string>;
}

export interface McpEffectRequest {
  id: number;
  kind: "mcp";
  server: string;
  tool: string;
  clearance: string;
  payload: string;
}

export interface InferFieldDecl {
  name: string;
  ty: unknown;
}

export interface InferEffectRequest {
  id: number;
  kind: "infer";
  schema: string;
  fields: InferFieldDecl[];
  prompt: string;
  input: string;
  max_tokens: number;
}

export interface BreakGlassAuditEvent {
  id: number;
  kind: "break_glass";
  scope: string;
  audit_channel: string;
  reason: string;
  summary: string;
  program_hash: string;
}

export interface InferResult {
  value: string | Record<string, unknown>;
  tokensUsed?: number;
}

/**
 * Host effect callbacks executed in your BunJS process while the Rust `hbg`
 * kernel enforces static OCap, Taint, and BLAKE3 CA-IR invariants.
 */
export interface HostHandlers {
  /** Routes `(perform Mcp mcp-call ...)` to your company's real MCP server (e.g. Atlas). */
  mcp?: (req: McpEffectRequest) => Promise<string> | string;
  /** Routes `(perform Infer infer ...)` to your company's real LLM provider (OpenAI/Gemini/vLLM). */
  infer?: (req: InferEffectRequest) => Promise<InferResult> | InferResult;
  /** Receives immutable compliance alerts whenever `(perform BreakGlass break-glass ...)` fires. */
  breakGlass?: (event: BreakGlassAuditEvent) => Promise<void> | void;
}

export interface RunOptions {
  checkpointPath?: string;
  handlers?: HostHandlers;
}

export interface RunWithStoreOptions {
  /** Pluggable Memory / SQLite / Postgres / Redis checkpoint store. */
  store: CheckpointStore;
  /** Optional custom checkpoint ID (defaults to `crypto.randomUUID()`). */
  checkpointId?: string;
  handlers?: HostHandlers;
}

export interface RunWithStoreResult {
  outcome: EvalOutcome;
  /** Non-null when `outcome.status === "suspended"` and persisted into `store`. */
  checkpointId?: string;
}

export interface CompletedOutcome {
  status: "completed";
  program_hash: string;
  value: { kind: unknown; taint: "Trusted" | "Untrusted" };
  trace: Array<Record<string, unknown>>;
}

export interface SuspendedOutcome {
  status: "suspended";
  program_hash: string;
  checkpoint_hash: string;
  checkpoint_path?: string;
  suspended_effect: {
    effect: string;
    op: string;
    channel: string;
    prompt: string;
    requested_cap?: Record<string, unknown>;
  };
  trace: Array<Record<string, unknown>>;
}

export interface ErrorOutcome {
  status: "error";
  code: string;
  message: string;
}

export type EvalOutcome = CompletedOutcome | SuspendedOutcome | ErrorOutcome;

export interface HabogayClientOptions {
  /** Explicit path to the compiled `hbg` binary. */
  binaryPath?: string;
}

function resolveDefaultBinary(): string {
  if (process.env.HBG_BIN && existsSync(process.env.HBG_BIN)) {
    return process.env.HBG_BIN;
  }
  const here = dirname(fileURLToPath(import.meta.url));
  const repoRoot = resolve(here, "../../..");
  const candidates = [
    join(repoRoot, "target/release/hbg"),
    join(repoRoot, "target/debug/hbg"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return "hbg";
}

export class HabogayClient {
  public readonly binaryPath: string;

  constructor(options: HabogayClientOptions = {}) {
    this.binaryPath = options.binaryPath ?? resolveDefaultBinary();
  }

  /** Statically checks a `.hbg` file (types, effect rows, OCap scopes/attenuation, taint lattice). */
  async checkFile(filePath: string): Promise<CheckReport> {
    const proc = Bun.spawn([this.binaryPath, "check", filePath], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const stdout = await new Response(proc.stdout).text();
    await proc.exited;
    return JSON.parse(stdout) as CheckReport;
  }

  /** Statically checks an in-memory `.hbg` source string (e.g., generated by an LLM agent). */
  async checkSource(source: string): Promise<CheckReport> {
    return this.withTempSource(source, (file) => this.checkFile(file));
  }

  /** Computes alpha-invariant BLAKE3-256 content hashes for a `.hbg` file. */
  async hashFile(filePath: string): Promise<HashReport> {
    const proc = Bun.spawn([this.binaryPath, "hash", filePath], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    if (exitCode !== 0) {
      throw new Error(`hbg hash failed (exit ${exitCode}): ${stderr || stdout}`);
    }
    return JSON.parse(stdout) as HashReport;
  }

  /** Computes alpha-invariant BLAKE3-256 content hashes for an in-memory `.hbg` source string. */
  async hashSource(source: string): Promise<HashReport> {
    return this.withTempSource(source, (file) => this.hashFile(file));
  }

  /**
   * Verifies and runs a `.hbg` file with optional live BunJS effect handlers
   * (`mcp` for Atlas, `infer` for LLM, `breakGlass` for Compliance webhooks).
   */
  async runFile(filePath: string, options: RunOptions = {}): Promise<EvalOutcome> {
    const args = [this.binaryPath, "run", filePath, "--host-bridge"];
    if (options.checkpointPath) {
      args.push("--checkpoint", options.checkpointPath);
    }
    return this.runWithBridge(args, options.handlers ?? {});
  }

  /** Verifies and runs an in-memory `.hbg` source string with live BunJS effect handlers. */
  async runSource(source: string, options: RunOptions = {}): Promise<EvalOutcome> {
    return this.withTempSource(source, (file) => this.runFile(file, options));
  }

  /**
   * Stateless execution for multi-replica BunJS servers:
   * runs `source` and, if suspended on `HumanApproval` / `request-cap-grant`,
   * persists the BLAKE3-sealed checkpoint JSON into `options.store` (Memory / SQLite / Postgres / Redis)
   * without leaving any local files behind.
   */
  async runWithStore(
    source: string,
    options: RunWithStoreOptions,
  ): Promise<RunWithStoreResult> {
    const dir = await mkdtemp(join(tmpdir(), "habogay-store-run-"));
    const srcFile = join(dir, "workflow.hbg");
    const ckptFile = join(dir, "checkpoint.json");
    try {
      await writeFile(srcFile, source, "utf8");
      const outcome = await this.runFile(srcFile, {
        checkpointPath: ckptFile,
        handlers: options.handlers,
      });

      if (outcome.status === "suspended") {
        const rawJson = await readFile(ckptFile, "utf8");
        const checkpointId = options.checkpointId ?? crypto.randomUUID();
        const now = new Date().toISOString();
        const record: CheckpointRecord = {
          id: checkpointId,
          checkpointHash: outcome.checkpoint_hash,
          programHash: outcome.program_hash,
          status: "pending",
          suspendedEffect: outcome.suspended_effect,
          rawJson,
          createdAt: now,
          updatedAt: now,
        };
        await options.store.save(record);
        return {
          outcome: {
            ...outcome,
            checkpoint_path: undefined,
          },
          checkpointId,
        };
      }

      return { outcome };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /**
   * Loads a BLAKE3-sealed checkpoint from `store` (Memory / SQLite / Postgres / Redis),
   * resumes it with `input` (`"approved"` / `"rejected"` / payload), enforces one-shot
   * resumption & tamper verification in Rust, and updates the record status in `store`.
   */
  async resumeFromStore(
    store: CheckpointStore,
    checkpointId: string,
    input: string,
    handlers: HostHandlers = {},
  ): Promise<EvalOutcome> {
    const record = await store.load(checkpointId);
    if (!record) {
      return {
        status: "error",
        code: "E_CHECKPOINT_NOT_FOUND",
        message: `Checkpoint '${checkpointId}' not found in store`,
      };
    }

    const dir = await mkdtemp(join(tmpdir(), "habogay-store-resume-"));
    const ckptFile = join(dir, "checkpoint.json");
    try {
      await writeFile(ckptFile, record.rawJson, "utf8");
      const outcome = await this.resume(ckptFile, input, handlers);

      const updatedRawJson = await readFile(ckptFile, "utf8");
      if (outcome.status === "completed") {
        await store.markStatus(checkpointId, "resumed", updatedRawJson);
      } else if (
        outcome.status === "error" &&
        outcome.code === "E_CAP_GRANT_DENIED"
      ) {
        await store.markStatus(checkpointId, "denied", updatedRawJson);
      }
      return outcome;
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /**
   * Resumes a suspended durable checkpoint (`HumanApproval` or JIT `request-cap-grant`).
   * Verifies the checkpoint's BLAKE3 integrity digest before rehydrating continuations.
   */
  async resume(
    checkpointPath: string,
    input: string,
    handlers: HostHandlers = {},
  ): Promise<EvalOutcome> {
    const args = [
      this.binaryPath,
      "resume",
      checkpointPath,
      "--input",
      input,
      "--host-bridge",
    ];
    return this.runWithBridge(args, handlers);
  }

  private async runWithBridge(
    args: string[],
    handlers: HostHandlers,
  ): Promise<EvalOutcome> {
    const proc = Bun.spawn(args, {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });

    const reader = proc.stdout.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let finalOutcome: EvalOutcome | null = null;

    const sendLine = (obj: unknown) => {
      proc.stdin.write(`${JSON.stringify(obj)}\n`);
      proc.stdin.flush();
    };

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let nlIdx = buffer.indexOf("\n");
        while (nlIdx !== -1) {
          const rawLine = buffer.slice(0, nlIdx).trim();
          buffer = buffer.slice(nlIdx + 1);
          nlIdx = buffer.indexOf("\n");

          if (!rawLine) continue;
          const msg = JSON.parse(rawLine) as Record<string, unknown>;

          if (msg.type === "effect_request") {
            const id = msg.id as number;
            const kind = msg.kind as string;
            try {
              if (kind === "mcp") {
                if (handlers.mcp) {
                  const res = await handlers.mcp(msg as unknown as McpEffectRequest);
                  sendLine({ type: "effect_response", id, ok: true, value: res });
                } else {
                  sendLine({ type: "effect_response", id, ok: true, fallback: true });
                }
              } else if (kind === "infer") {
                if (handlers.infer) {
                  const res = await handlers.infer(msg as unknown as InferEffectRequest);
                  sendLine({
                    type: "effect_response",
                    id,
                    ok: true,
                    value: res.value,
                    tokens_used: res.tokensUsed ?? 64,
                  });
                } else {
                  sendLine({ type: "effect_response", id, ok: true, fallback: true });
                }
              } else if (kind === "break_glass") {
                if (handlers.breakGlass) {
                  await handlers.breakGlass(msg as unknown as BreakGlassAuditEvent);
                }
                sendLine({ type: "effect_response", id, ok: true });
              } else {
                sendLine({
                  type: "effect_response",
                  id,
                  ok: false,
                  error: `Unsupported host effect kind '${kind}'`,
                });
              }
            } catch (err) {
              sendLine({
                type: "effect_response",
                id,
                ok: false,
                error: err instanceof Error ? err.message : String(err),
              });
            }
          } else if (msg.type === "result") {
            finalOutcome = msg.outcome as EvalOutcome;
          }
        }
      }
    } finally {
      proc.stdin.end();
    }

    const stderr = await new Response(proc.stderr).text();
    await proc.exited;

    if (!finalOutcome) {
      throw new Error(`hbg exited without returning a result. stderr: ${stderr}`);
    }
    return finalOutcome;
  }

  private async withTempSource<T>(
    source: string,
    fn: (filePath: string) => Promise<T>,
  ): Promise<T> {
    const dir = await mkdtemp(join(tmpdir(), "habogay-bun-"));
    const file = join(dir, "workflow.hbg");
    try {
      await writeFile(file, source, "utf8");
      return await fn(file);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
}
