import crypto from "node:crypto";
import { badRequest } from "./http-error";

/**
 * Cyber Plague Patch VM v1.
 *
 * The VM is a deterministic interpreter for the app's own A/B parameter slot.
 * It has no pointers, no syscalls, no raw address operands and no way to reach
 * memory outside the slot. Every field access is bounded by the signed layout.
 */
export const PATCH_VM_SCHEMA = "cyberplague.vm.v1" as const;
export const PATCH_VM_VERSION = 1;
export const PATCH_VM_MAGIC = Buffer.from("CPVM");
export const PATCH_VM_HEADER_SIZE = 24;
export const PATCH_VM_MAX_CODE = 8192;
export const PATCH_VM_MAX_STEPS = 200_000;
export const PATCH_VM_REGISTERS = 16;

export type PatchVmField = { type: string };

export type NormalizedPatchProgram = {
  schema: typeof PATCH_VM_SCHEMA;
  version: 1;
  hash: string;
  code: string;
  entry: number;
  maxSteps: number;
};

const OP = {
  HALT: 0x00,
  NOP: 0x01,
  LOAD_I: 0x02,
  LOAD_F: 0x03,
  LOAD_FIELD: 0x04,
  STORE_FIELD: 0x05,
  MOV: 0x06,
  IADD: 0x07,
  ISUB: 0x08,
  IMUL: 0x09,
  IDIV: 0x0a,
  IMOD: 0x0b,
  IAND: 0x0c,
  IOR: 0x0d,
  IXOR: 0x0e,
  ISHL: 0x0f,
  ISHR: 0x10,
  FADD: 0x11,
  FSUB: 0x12,
  FMUL: 0x13,
  FDIV: 0x14,
  FMIN: 0x15,
  FMAX: 0x16,
  CLAMP_I: 0x17,
  CLAMP_F: 0x18,
  CMP_I: 0x19,
  CMP_F: 0x1a,
  JMP: 0x1b,
  JZ: 0x1c,
  JNZ: 0x1d,
  JLT: 0x1e,
  JGT: 0x1f,
  JEQ: 0x20,
  JNE: 0x21,
  I2F: 0x22,
  F2I: 0x23,
} as const;

const LENGTHS: Record<number, number> = {
  [OP.HALT]: 1,
  [OP.NOP]: 1,
  [OP.LOAD_I]: 10,
  [OP.LOAD_F]: 10,
  [OP.LOAD_FIELD]: 4,
  [OP.STORE_FIELD]: 4,
  [OP.MOV]: 3,
  [OP.IADD]: 4,
  [OP.ISUB]: 4,
  [OP.IMUL]: 4,
  [OP.IDIV]: 4,
  [OP.IMOD]: 4,
  [OP.IAND]: 4,
  [OP.IOR]: 4,
  [OP.IXOR]: 4,
  [OP.ISHL]: 4,
  [OP.ISHR]: 4,
  [OP.FADD]: 4,
  [OP.FSUB]: 4,
  [OP.FMUL]: 4,
  [OP.FDIV]: 4,
  [OP.FMIN]: 4,
  [OP.FMAX]: 4,
  [OP.CLAMP_I]: 4,
  [OP.CLAMP_F]: 4,
  [OP.CMP_I]: 3,
  [OP.CMP_F]: 3,
  [OP.JMP]: 5,
  [OP.JZ]: 5,
  [OP.JNZ]: 5,
  [OP.JLT]: 5,
  [OP.JGT]: 5,
  [OP.JEQ]: 5,
  [OP.JNE]: 5,
  [OP.I2F]: 3,
  [OP.F2I]: 3,
};

const JUMPS = new Set<number>([
  OP.JMP,
  OP.JZ,
  OP.JNZ,
  OP.JLT,
  OP.JGT,
  OP.JEQ,
  OP.JNE,
]);

const THREE_REG = new Set<number>([
  OP.IADD,
  OP.ISUB,
  OP.IMUL,
  OP.IDIV,
  OP.IMOD,
  OP.IAND,
  OP.IOR,
  OP.IXOR,
  OP.ISHL,
  OP.ISHR,
  OP.FADD,
  OP.FSUB,
  OP.FMUL,
  OP.FDIV,
  OP.FMIN,
  OP.FMAX,
  OP.CLAMP_I,
  OP.CLAMP_F,
]);

const TWO_REG = new Set<number>([OP.MOV, OP.CMP_I, OP.CMP_F, OP.I2F, OP.F2I]);

const SCALAR_TYPES = new Set(["f32", "f64", "i32", "u32", "i64", "u64", "bool"]);

export function patchProgramDigest(bytes: Buffer): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function patchVmOpcodeName(opcode: number): string {
  for (const [name, value] of Object.entries(OP)) {
    if (value === opcode) return name;
  }
  return `0x${opcode.toString(16).padStart(2, "0")}`;
}

function readU16(bytes: Buffer, offset: number): number {
  return bytes.readUInt16LE(offset);
}

function readI32(bytes: Buffer, offset: number): number {
  return bytes.readInt32LE(offset);
}

function readU32(bytes: Buffer, offset: number): number {
  return bytes.readUInt32LE(offset);
}

function decodeBase64Url(text: string): Buffer {
  if (text.length === 0 || !/^[A-Za-z0-9_-]+$/.test(text)) {
    throw badRequest("Patch VM code must be unpadded base64url");
  }
  return Buffer.from(text, "base64url");
}

function ensureRegister(register: number, pc: number): void {
  if (register >= PATCH_VM_REGISTERS) {
    throw badRequest(`Patch VM register out of range at pc=${pc}`);
  }
}

function ensureField(index: number, fields: PatchVmField[], pc: number): void {
  if (index >= fields.length) {
    throw badRequest(`Patch VM field index out of range at pc=${pc}`);
  }
  if (!SCALAR_TYPES.has(fields[index].type)) {
    throw badRequest(`Patch VM cannot access field type "${fields[index].type}" at pc=${pc}`);
  }
}

/**
 * Structural validation. It does not execute the program; it proves that every
 * instruction is well formed, every jump lands on an instruction boundary and
 * every field/register operand is inside the signed layout.
 */
export function validatePatchProgramBytes(
  bytes: Buffer,
  fields: PatchVmField[]
): { entry: number; maxSteps: number } {
  if (bytes.length < PATCH_VM_HEADER_SIZE + 1) {
    throw badRequest("Patch VM program is too short");
  }
  if (bytes.length > PATCH_VM_HEADER_SIZE + PATCH_VM_MAX_CODE) {
    throw badRequest(`Patch VM code exceeds ${PATCH_VM_MAX_CODE} bytes`);
  }
  if (!bytes.subarray(0, 4).equals(PATCH_VM_MAGIC)) {
    throw badRequest("Patch VM magic is invalid");
  }
  if (bytes[4] !== PATCH_VM_VERSION) throw badRequest("Patch VM version is unsupported");
  if (bytes[5] !== 0) throw badRequest("Patch VM flags must be zero");
  if (readU16(bytes, 6) !== PATCH_VM_HEADER_SIZE) {
    throw badRequest("Patch VM header size is invalid");
  }
  const codeSize = readU32(bytes, 8);
  const maxSteps = readU32(bytes, 12);
  const entry = readU32(bytes, 16);
  const reserved = readU32(bytes, 20);
  if (codeSize !== bytes.length - PATCH_VM_HEADER_SIZE) {
    throw badRequest("Patch VM code size does not match the program length");
  }
  if (maxSteps < 1 || maxSteps > PATCH_VM_MAX_STEPS) {
    throw badRequest(`Patch VM maxSteps must be between 1 and ${PATCH_VM_MAX_STEPS}`);
  }
  if (reserved !== 0) throw badRequest("Patch VM reserved header field must be zero");
  if (entry >= codeSize) throw badRequest("Patch VM entry point is outside the code");

  const code = bytes.subarray(PATCH_VM_HEADER_SIZE);
  const boundaries = new Set<number>();
  const jumps: Array<{ pc: number; target: number }> = [];
  let pc = 0;
  let hasHalt = false;
  while (pc < codeSize) {
    boundaries.add(pc);
    const opcode = code[pc];
    const length = LENGTHS[opcode];
    if (length === undefined) {
      throw badRequest(`Patch VM opcode ${patchVmOpcodeName(opcode)} is invalid at pc=${pc}`);
    }
    if (pc + length > codeSize) {
      throw badRequest(`Patch VM instruction at pc=${pc} is truncated`);
    }
    if (opcode === OP.HALT) hasHalt = true;
    if (opcode === OP.LOAD_I || opcode === OP.LOAD_F) {
      ensureRegister(code[pc + 1], pc);
    } else if (opcode === OP.LOAD_FIELD) {
      ensureRegister(code[pc + 1], pc);
      ensureField(readU16(code, pc + 2), fields, pc);
    } else if (opcode === OP.STORE_FIELD) {
      ensureField(readU16(code, pc + 1), fields, pc);
      ensureRegister(code[pc + 3], pc);
    } else if (TWO_REG.has(opcode)) {
      ensureRegister(code[pc + 1], pc);
      ensureRegister(code[pc + 2], pc);
    } else if (THREE_REG.has(opcode)) {
      ensureRegister(code[pc + 1], pc);
      ensureRegister(code[pc + 2], pc);
      ensureRegister(code[pc + 3], pc);
    } else if (JUMPS.has(opcode)) {
      const offset = readI32(code, pc + 1);
      const target = pc + length + offset;
      if (target < 0 || target >= codeSize) {
        throw badRequest(`Patch VM jump out of bounds at pc=${pc}`);
      }
      jumps.push({ pc, target });
    }
    pc += length;
  }
  if (pc !== codeSize) throw badRequest("Patch VM code does not end on an instruction boundary");
  if (!hasHalt) throw badRequest("Patch VM program has no HALT instruction");
  if (!boundaries.has(entry)) throw badRequest("Patch VM entry point is not an instruction boundary");
  for (const jump of jumps) {
    if (!boundaries.has(jump.target)) {
      throw badRequest(`Patch VM jump at pc=${jump.pc} targets the middle of an instruction`);
    }
  }
  return { entry, maxSteps };
}

export function normalizeRuntimeProgram(
  input: unknown,
  fields: PatchVmField[]
): NormalizedPatchProgram {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw badRequest("Runtime program must be an object");
  }
  const source = input as Record<string, unknown>;
  if (source.schema !== PATCH_VM_SCHEMA) {
    throw badRequest(`Runtime program requires schema "${PATCH_VM_SCHEMA}"`);
  }
  if (Number(source.version) !== PATCH_VM_VERSION) {
    throw badRequest("Runtime program version is unsupported");
  }
  const code = String(source.code ?? "");
  const hash = String(source.hash ?? "").toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(hash)) throw badRequest("Runtime program hash is invalid");
  const entry = Number(source.entry);
  const maxSteps = Number(source.maxSteps);
  if (!Number.isInteger(entry) || entry < 0 || entry >= PATCH_VM_MAX_CODE) {
    throw badRequest("Runtime program entry is invalid");
  }
  if (!Number.isInteger(maxSteps) || maxSteps < 1 || maxSteps > PATCH_VM_MAX_STEPS) {
    throw badRequest("Runtime program maxSteps is invalid");
  }
  const bytes = decodeBase64Url(code);
  const actualHash = patchProgramDigest(bytes);
  if (actualHash !== hash) throw badRequest("Runtime program hash does not match the code");
  const parsed = validatePatchProgramBytes(bytes, fields);
  if (parsed.entry !== entry || parsed.maxSteps !== maxSteps) {
    throw badRequest("Runtime program metadata does not match the header");
  }
  return {
    schema: PATCH_VM_SCHEMA,
    version: PATCH_VM_VERSION,
    hash: actualHash,
    code,
    entry,
    maxSteps,
  };
}

export const PATCH_VM_OPCODES = OP;
export const PATCH_VM_INSTRUCTION_LENGTHS = LENGTHS;
