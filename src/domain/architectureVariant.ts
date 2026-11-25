import { z } from "zod";

/**
 * How a family's reset vector table is laid out. Admission reads the table's
 * first two words with it when the caller omits entry_point. Each row of
 * ARCHITECTURE_VARIANTS names one; admission and Ghidra's limitations read
 * these facts from the row rather than from the family.
 */
export interface VectorTableLayout {
  /** Name used in refusals and limitations, such as "M-profile". */
  readonly name: string;
  readonly byteOrder: "little" | "big";
  /** Index (0 or 1) of the word that holds the reset handler's address. */
  readonly resetWord: 0 | 1;
  /** Index of the initial stack pointer word, recorded and not validated. */
  readonly stackPointerWord: 0 | 1;
  /** Minimum table alignment in bytes. */
  readonly alignment: number;
  /** Why the table has that alignment, appended to an alignment refusal. */
  readonly alignmentReason: string;
  /**
   * `thumb`: the reset word has bit 0 set to select Thumb state, which is
   * cleared to give the code address. `even`: the reset word is the code
   * address, and an instruction fetch from an odd address is an error.
   */
  readonly resetBit0: "thumb" | "even";
}

/**
 * ARM M-profile vector table: word 0 is the initial stack pointer and word 1
 * the Reset handler, with bit 0 set. VTOR.TBLOFF holds address bits 31:7
 * wherever VTOR exists (ARMv6-M with VTOR, ARMv7-M, ARMv8-M), so a table is at
 * least 128-byte aligned. Any less would admit a table named at its Reset slot,
 * which reads NMI as Reset.
 */
export const M_PROFILE_VECTOR_TABLE = {
  name: "M-profile",
  byteOrder: "little",
  resetWord: 1,
  stackPointerWord: 0,
  alignment: 128,
  alignmentReason: ", as VTOR requires",
  resetBit0: "thumb",
} as const satisfies VectorTableLayout;

/**
 * SuperH (SH-1, SH-2, SH-2E, SH-2A) exception vector table: vector 0 is the
 * power-on reset PC and vector 1 the power-on reset SP, both big-endian
 * longwords. Power-on reset fetches them from address 0, so the table is at
 * the base unless the caller names a copy; longword reads need 4-byte
 * alignment. Instructions are 16-bit, so the reset PC must be even.
 */
export const SUPERH_VECTOR_TABLE = {
  name: "SuperH",
  byteOrder: "big",
  resetWord: 0,
  stackPointerWord: 1,
  alignment: 4,
  alignmentReason: ", as longword vector reads require",
  resetBit0: "even",
} as const satisfies VectorTableLayout;

/**
 * Profile variants a caller may name for a headerless image. A raw dump does
 * not record its profile, so the caller states it; REA never infers it.
 *
 * Each row names its family, its vector-table layout, and the instruction set
 * its code runs in when the family has more than one. Admission's base
 * requirement and Reset derivation read the row's layout. Provider lanes map
 * each row to a decoder; provider language ids never enter this table. Tests,
 * schemas and docs derive from it.
 */
export const ARCHITECTURE_VARIANTS = {
  "armv6-m": {
    architecture: "arm",
    label: "ARMv6-M",
    isaMode: "thumb",
    vectorTable: M_PROFILE_VECTOR_TABLE,
  },
  "armv7-m": {
    architecture: "arm",
    label: "ARMv7-M",
    isaMode: "thumb",
    vectorTable: M_PROFILE_VECTOR_TABLE,
  },
  "armv7e-m": {
    architecture: "arm",
    label: "ARMv7E-M",
    isaMode: "thumb",
    vectorTable: M_PROFILE_VECTOR_TABLE,
  },
  "armv8-m.base": {
    architecture: "arm",
    label: "ARMv8-M Baseline",
    isaMode: "thumb",
    vectorTable: M_PROFILE_VECTOR_TABLE,
  },
  "armv8-m.main": {
    architecture: "arm",
    label: "ARMv8-M Mainline",
    isaMode: "thumb",
    vectorTable: M_PROFILE_VECTOR_TABLE,
  },
  "armv8.1-m.main": {
    architecture: "arm",
    label: "ARMv8.1-M Mainline",
    isaMode: "thumb",
    vectorTable: M_PROFILE_VECTOR_TABLE,
  },
  "sh-1": {
    architecture: "superh",
    label: "SH-1",
    vectorTable: SUPERH_VECTOR_TABLE,
  },
  "sh-2": {
    architecture: "superh",
    label: "SH-2",
    vectorTable: SUPERH_VECTOR_TABLE,
  },
  "sh-2e": {
    architecture: "superh",
    label: "SH-2E",
    vectorTable: SUPERH_VECTOR_TABLE,
  },
  "sh-2a": {
    architecture: "superh",
    label: "SH-2A",
    vectorTable: SUPERH_VECTOR_TABLE,
  },
} as const satisfies Record<
  string,
  {
    readonly architecture: "arm" | "superh";
    readonly label: string;
    readonly isaMode?: "thumb";
    readonly vectorTable: VectorTableLayout;
  }
>;

export type ArchitectureVariant = keyof typeof ARCHITECTURE_VARIANTS;

/** Variant names in table order. */
export const ARCHITECTURE_VARIANT_NAMES = Object.keys(
  ARCHITECTURE_VARIANTS,
) as [ArchitectureVariant, ...ArchitectureVariant[]];

/** Caller-named profile variant of a headerless image. */
export const architectureVariantSchema = z.enum(ARCHITECTURE_VARIANT_NAMES);

/** Variants whose family is ARM: the M profiles, with the M-profile vector table. */
export type ArmMProfileVariant = {
  [
    Name in ArchitectureVariant
  ]: (typeof ARCHITECTURE_VARIANTS)[Name]["architecture"] extends "arm"
    ? Name
    : never;
}[ArchitectureVariant];

/** ARM M-profile variant names in table order, for consumers that read M-profile tables only. */
export const ARM_M_PROFILE_VARIANT_NAMES = ARCHITECTURE_VARIANT_NAMES.filter(
  (name): name is ArmMProfileVariant =>
    ARCHITECTURE_VARIANTS[name].architecture === "arm",
) as [ArmMProfileVariant, ...ArmMProfileVariant[]];

type IsaModeOf<Row> = Row extends { readonly isaMode: infer Mode }
  ? Mode
  : never;

/** Instruction set selected for a variant's code, for families with more than one. */
export type RawEntryIsaMode = IsaModeOf<
  (typeof ARCHITECTURE_VARIANTS)[ArchitectureVariant]
>;

/** One variant row with its name; isaMode is absent for single-ISA families. */
export interface ArchitectureVariantRow {
  readonly name: ArchitectureVariant;
  readonly architecture: (typeof ARCHITECTURE_VARIANTS)[ArchitectureVariant]["architecture"];
  readonly label: string;
  readonly isaMode?: RawEntryIsaMode;
  readonly vectorTable: VectorTableLayout;
}

/** The table row for a caller-named variant, or undefined for any other value. */
export const architectureVariantRow = (
  name: unknown,
): ArchitectureVariantRow | undefined => {
  const parsed = architectureVariantSchema.safeParse(name);
  return parsed.success
    ? { name: parsed.data, ...ARCHITECTURE_VARIANTS[parsed.data] }
    : undefined;
};

/** Entry instruction sets the variant table selects. */
export const RAW_ENTRY_ISA_MODES = [
  "thumb",
] as const satisfies readonly RawEntryIsaMode[];

/** An entry's function in the program: a caller-named entry, or the Reset handler. */
export const RAW_ENTRY_ROLES = ["entry", "reset"] as const;

/** How admission chose an entry: provenance, not a property of the code. */
export const RAW_ENTRY_BASES = ["caller", "vector-table"] as const;
