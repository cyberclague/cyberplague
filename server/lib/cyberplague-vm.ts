import crypto from "node:crypto";
import { badRequest } from "./http-error";

/**
 * CyberPlague VM is a deliberately small stack machine. It has no access to Node,
 * imports, prototypes, timers or the filesystem; programs only transform the
 * JSON input they receive. The bytecode stays server-side and the client sees
 * only the result.
 */
export const VM_LIMITS = {
  maxInstructions: 256,
  maxStack: 64,
  maxSteps: 2000,
  maxInputBytes: 64 * 1024,
} as const;

export type CyberPlagueInstruction = [string, ...unknown[]];

export type CyberPlagueProgram = {
  version: 1;
  instructions: CyberPlagueInstruction[];
};

export type CyberPlagueVmResult = {
  result: unknown;
  steps: number;
  digest: string;
  durationMs: number;
};

const OPS = new Set([
  "push",
  "load",
  "dup",
  "swap",
  "drop",
  "eq",
  "neq",
  "gt",
  "gte",
  "lt",
  "lte",
  "and",
  "or",
  "not",
  "add",
  "sub",
  "mul",
  "div",
  "mod",
  "len",
  "sha256",
  "jump",
  "jump_if_false",
  "return",
]);

const BINARY = new Set(["eq", "neq", "gt", "gte", "lt", "lte", "and", "or", "add", "sub", "mul", "div", "mod"]);
const FORBIDDEN_PATHS = new Set(["__proto__", "constructor", "prototype"]);

function fail(message: string): never {
  throw badRequest(`CyberPlague VM: ${message}`);
}

export function validateCyberPlagueProgram(value: unknown): CyberPlagueProgram {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("program must be an object");
  const candidate = value as { version?: unknown; instructions?: unknown };
  if (candidate.version !== 1) fail("unsupported program version");
  if (!Array.isArray(candidate.instructions) || candidate.instructions.length === 0) {
    fail("instructions are required");
  }
  if (candidate.instructions.length > VM_LIMITS.maxInstructions) {
    fail(`at most ${VM_LIMITS.maxInstructions} instructions are allowed`);
  }
  const rawInstructions = candidate.instructions as unknown[];
  const instructions = rawInstructions.map((raw, index) => {
    if (!Array.isArray(raw) || typeof raw[0] !== "string") {
      fail(`instruction ${index} must be an array with an opcode`);
    }
    const op = raw[0];
    if (!OPS.has(op)) fail(`unknown opcode ${op} at ${index}`);
    if (op === "push" && raw.length !== 2) fail(`push at ${index} expects one value`);
    if (op === "load" && (raw.length !== 2 || typeof raw[1] !== "string")) {
      fail(`load at ${index} expects a path`);
    }
    if ((op === "jump" || op === "jump_if_false") && (!Number.isInteger(raw[1]) || (raw[1] as number) < 0)) {
      fail(`${op} at ${index} expects a target`);
    }
    if ((op === "jump" || op === "jump_if_false") && (raw[1] as number) >= rawInstructions.length) {
      fail(`${op} at ${index} targets outside the program`);
    }
    if (raw.length > 2) fail(`instruction ${index} has too many operands`);
    return [op, ...raw.slice(1)] as CyberPlagueInstruction;
  });
  return { version: 1, instructions };
}

export function programDigest(program: CyberPlagueProgram): string {
  return crypto.createHash("sha256").update(JSON.stringify(program)).digest("hex");
}

function readPath(input: unknown, path: string): unknown {
  let current = input;
  for (const segment of path.split(".")) {
    if (!segment || FORBIDDEN_PATHS.has(segment)) fail(`invalid path ${path}`);
    if (current === null || typeof current !== "object") return undefined;
    if (!Object.prototype.hasOwnProperty.call(current, segment)) return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function truthy(value: unknown): boolean {
  return Boolean(value);
}

function asNumber(value: unknown, op: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) fail(`${op} expects numbers`);
  return value;
}

export function executeCyberPlagueProgram(
  programInput: unknown,
  input: unknown,
  options: { maxSteps?: number } = {}
): CyberPlagueVmResult {
  const program = validateCyberPlagueProgram(programInput);
  let inputBytes = 0;
  try {
    inputBytes = Buffer.byteLength(JSON.stringify(input ?? null));
  } catch {
    fail("input must be JSON serializable");
  }
  if (inputBytes > VM_LIMITS.maxInputBytes) fail("input exceeds the size limit");

  const stack: unknown[] = [];
  const push = (value: unknown) => {
    if (stack.length >= VM_LIMITS.maxStack) fail("stack overflow");
    stack.push(value);
  };
  const pop = (): unknown => {
    if (stack.length === 0) fail("stack underflow");
    return stack.pop();
  };
  const maxSteps = Math.min(options.maxSteps ?? VM_LIMITS.maxSteps, VM_LIMITS.maxSteps);
  const started = process.hrtime.bigint();
  let pc = 0;
  let steps = 0;
  let result: unknown = null;

  while (pc < program.instructions.length) {
    if (steps >= maxSteps) fail("step limit exceeded");
    steps += 1;
    const [op, operand] = program.instructions[pc];
    pc += 1;

    if (op === "push") {
      push(operand);
      continue;
    }
    if (op === "load") {
      push(readPath(input, String(operand)));
      continue;
    }
    if (op === "dup") {
      const value = stack[stack.length - 1];
      if (value === undefined && stack.length === 0) fail("stack underflow");
      push(value);
      continue;
    }
    if (op === "swap") {
      if (stack.length < 2) fail("stack underflow");
      const last = stack.length - 1;
      [stack[last], stack[last - 1]] = [stack[last - 1], stack[last]];
      continue;
    }
    if (op === "drop") {
      pop();
      continue;
    }
    if (op === "not") {
      push(!truthy(pop()));
      continue;
    }
    if (op === "len") {
      const value = pop();
      if (typeof value === "string" || Array.isArray(value)) push(value.length);
      else if (value && typeof value === "object") push(Object.keys(value).length);
      else fail("len expects a string, array or object");
      continue;
    }
    if (op === "sha256") {
      const value = pop();
      if (typeof value !== "string") fail("sha256 expects a string");
      push(crypto.createHash("sha256").update(value).digest("hex"));
      continue;
    }
    if (BINARY.has(op)) {
      const right = pop();
      const left = pop();
      if (op === "eq") push(left === right);
      else if (op === "neq") push(left !== right);
      else if (op === "and") push(truthy(left) && truthy(right));
      else if (op === "or") push(truthy(left) || truthy(right));
      else if (op === "add") {
        if (typeof left === "string" || typeof right === "string") push(String(left) + String(right));
        else push(asNumber(left, op) + asNumber(right, op));
      } else if (op === "sub") push(asNumber(left, op) - asNumber(right, op));
      else if (op === "mul") push(asNumber(left, op) * asNumber(right, op));
      else if (op === "div") {
        const divisor = asNumber(right, op);
        if (divisor === 0) fail("division by zero");
        push(asNumber(left, op) / divisor);
      } else if (op === "mod") {
        const divisor = asNumber(right, op);
        if (divisor === 0) fail("division by zero");
        push(asNumber(left, op) % divisor);
      } else if (op === "gt") push(asNumber(left, op) > asNumber(right, op));
      else if (op === "gte") push(asNumber(left, op) >= asNumber(right, op));
      else if (op === "lt") push(asNumber(left, op) < asNumber(right, op));
      else if (op === "lte") push(asNumber(left, op) <= asNumber(right, op));
      continue;
    }
    if (op === "jump") {
      pc = operand as number;
      continue;
    }
    if (op === "jump_if_false") {
      if (!truthy(pop())) pc = operand as number;
      continue;
    }
    if (op === "return") {
      result = pop();
      break;
    }
    fail(`unhandled opcode ${op}`);
  }

  const durationMs = Number(process.hrtime.bigint() - started) / 1_000_000;
  return {
    result,
    steps,
    digest: programDigest(program),
    durationMs: Number(durationMs.toFixed(3)),
  };
}
