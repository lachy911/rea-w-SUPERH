import {
  ARCHITECTURE_VARIANTS,
  type ArchitectureVariant,
  type RawEntryIsaMode,
} from "../domain/architectureVariant.js";
import type { RawBinaryLoad } from "../domain/binaryTargetTypes.js";
import {
  isLegacyRawLoad,
  type RawBinaryAdmission,
} from "../domain/rawBinary.js";

/** Bound Ghidra language for a caller-supplied raw-binary architecture. */
export interface GhidraRawBinaryLanguage {
  readonly languageId: string;
  readonly compilerSpecId: "default" | "gcc";
  readonly defaultAddressSpace: "ram" | "RAM" | "CODE";
}

/**
 * Ghidra decoder for each caller-named variant. `ARM:LE:32:Cortex` (the ARMv7
 * decoder with Thumb as the default state) has no ARMv8-M encodings such as
 * the MSPLIM and PSPLIM system registers, so v8-M and v8.1-M variants use
 * `ARM:LE:32:v8-m`, which Ghidra 12.2's `ARM.ldefs` also lists for
 * `armv8.1-m.main`. Both languages share `ARMCortex.pspec`.
 *
 * Ghidra's SuperH module declares `SuperH:BE:32:SH-1`, `SH-2` and `SH-2A`.
 * Only SH-2A defines the FPU instructions, so SH-2E (SH-2 with a
 * single-precision FPU, as in SH7055/SH7058 engine controllers) uses the
 * SH-2A decoder.
 */
export const GHIDRA_VARIANT_LANGUAGES = {
  "armv6-m": "ARM:LE:32:Cortex",
  "armv7-m": "ARM:LE:32:Cortex",
  "armv7e-m": "ARM:LE:32:Cortex",
  "armv8-m.base": "ARM:LE:32:v8-m",
  "armv8-m.main": "ARM:LE:32:v8-m",
  "armv8.1-m.main": "ARM:LE:32:v8-m",
  "sh-1": "SuperH:BE:32:SH-1",
  "sh-2": "SuperH:BE:32:SH-2",
  "sh-2e": "SuperH:BE:32:SH-2A",
  "sh-2a": "SuperH:BE:32:SH-2A",
} as const satisfies Record<ArchitectureVariant, string>;

/**
 * Observed with Ghidra 12.1.4 and 12.2 on the verifier's Cortex-M55 image: WLS and LE
 * decode with LLVM's mnemonics, but WLS branched 2 bytes short, LE branched 4
 * bytes past the loop start, and LE had no fall-through, so the code after the
 * loop was not disassembled.
 */
const GHIDRA_LOW_OVERHEAD_LOOPS =
  "Ghidra 12.2 decodes the ARMv8.1-M low-overhead-loop branches WLS and LE, but their targets can be wrong and LE has no fall-through, so code after such a loop may be left undisassembled.";

/**
 * Limitations of each variant's Ghidra decoder, whatever container holds the
 * code; every lane that loads a variant reports them. A new variant states
 * its own, even when there are none.
 */
export const GHIDRA_VARIANT_LIMITATIONS = {
  "armv6-m": [],
  "armv7-m": [],
  "armv7e-m": [],
  "armv8-m.base": [],
  "armv8-m.main": [],
  "armv8.1-m.main": [GHIDRA_LOW_OVERHEAD_LOOPS],
  "sh-1": [],
  "sh-2": [
    "Ghidra's SH-2 decoder has no FPU instructions; SH-2E code that uses the FPU needs architecture_variant sh-2e.",
  ],
  "sh-2e": [
    "SH-2E is decoded with Ghidra's SH-2A language, the only SuperH language with FPU instructions. It also decodes SH-2A-only instructions and double-precision FPU forms, which an SH-2E does not execute.",
  ],
  "sh-2a": [],
} as const satisfies Record<ArchitectureVariant, readonly string[]>;

/**
 * Ghidra context register and value that select each entry instruction set,
 * and the versioned profile commitment that the entry is seeded with them.
 */
export const GHIDRA_RAW_ENTRY_CONTEXT = {
  thumb: {
    register: "TMode",
    value: "0x1",
    commitment: "thumb-tmode-1-before-analysis",
  },
} as const satisfies Record<
  RawEntryIsaMode,
  {
    readonly register: string;
    readonly value: string;
    readonly commitment: string;
  }
>;

/**
 * Profile `code_pointer_seeding` value for SuperH raw loads. SH firmware
 * dispatches many tasks through tables of 32-bit code pointers that Ghidra's
 * auto-analysis does not follow. Before analysis, the bridge seeds a function
 * at each aligned in-image longword that is even, at least 0x100, and points
 * at a standard SH prologue (`sts.l pr,@-r15` or `mov.l rM,@-r15`) that
 * disassembles. Change the version when that rule changes.
 */
export const GHIDRA_SH_CODE_POINTER_SEEDING = "sh-prologue-pointers-v1";

/** The code-pointer seeding a raw load commits, or undefined for none. */
export const ghidraRawCodePointerSeeding = (
  architecture: RawBinaryAdmission["architecture"],
): typeof GHIDRA_SH_CODE_POINTER_SEEDING | undefined =>
  architecture === "superh" ? GHIDRA_SH_CODE_POINTER_SEEDING : undefined;

/** Limitation that results of a seeded load carry. */
export const GHIDRA_SH_CODE_POINTER_SEEDING_LIMITATION =
  "Before analysis, functions were seeded at in-image code pointers (aligned, even longwords of at least 0x100) whose targets begin with sts.l pr,@-r15 or mov.l rM,@-r15. This heuristic can miss tasks with other prologues, and a data longword that happens to point at such a word becomes a function.";

/** Profile `processor_labels` value: the import does not apply the language's labels. */
export const GHIDRA_PROCESSOR_LABELS_NOT_APPLIED = "not-applied";

/**
 * Profile commitment that a variant load is imported without the language's
 * default labels. `ARMCortex.pspec` names the vector table at `ram:0x0`-`0x40`
 * and marks every handler slot an entry, reserved slots included; at a base of
 * 0 those labels would fall inside the image and over the code after the table.
 * Admission reads the vector table itself. Undefined keeps the language default.
 * `superh.pspec` declares no default labels, so the policy changes nothing for
 * SuperH variants; it is committed for every variant so one rule owns it.
 */
export const ghidraVariantProcessorLabels = (
  variant: ArchitectureVariant | undefined,
): typeof GHIDRA_PROCESSOR_LABELS_NOT_APPLIED | undefined =>
  variant === undefined ? undefined : GHIDRA_PROCESSOR_LABELS_NOT_APPLIED;

/**
 * Map caller-visible CPU families to generic Ghidra languages with a
 * supported generic compiler specification. These are analysis conventions,
 * not evidence of the target's original compiler. Each family has one fixed
 * byte order: m68k, 8051 and superh are big-endian and the others are little-endian. A
 * caller-named variant selects its own decoder instead of the generic one;
 * big-endian ARM and unnamed processor variants are out of scope.
 */
export const ghidraRawBinaryLanguage = (
  architecture: RawBinaryAdmission["architecture"],
  variant?: ArchitectureVariant,
): GhidraRawBinaryLanguage => {
  if (variant !== undefined)
    return {
      languageId: GHIDRA_VARIANT_LANGUAGES[variant],
      compilerSpecId: "default",
      defaultAddressSpace: "ram",
    };
  switch (architecture) {
    case "6502":
      return {
        languageId: "6502:LE:16:default",
        compilerSpecId: "default",
        defaultAddressSpace: "RAM",
      };
    case "8051":
      // Classic MCS-51 with a 16-bit CODE space. Banked images are opened one
      // 64 KiB bank at a time; bank-switch trampolines are not followed.
      return {
        languageId: "8051:BE:16:default",
        compilerSpecId: "default",
        defaultAddressSpace: "CODE",
      };
    case "m68k":
      // Ghidra's default 68000 language decodes the 68040 superset; no
      // MC68000-only variant is declared in the 68000 processor module.
      return {
        languageId: "68000:BE:32:default",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
    case "superh":
      // Without a variant, SH-2: the subset that SH-2E and SH-2A extend.
      return {
        languageId: "SuperH:BE:32:SH-2",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
    case "x86":
      return {
        languageId: "x86:LE:32:default",
        compilerSpecId: "gcc",
        defaultAddressSpace: "ram",
      };
    case "x86_64":
      return {
        languageId: "x86:LE:64:default",
        compilerSpecId: "gcc",
        defaultAddressSpace: "ram",
      };
    case "arm":
      return {
        languageId: "ARM:LE:32:v7",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
    case "arm64":
      return {
        languageId: "AARCH64:LE:64:v8A",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
  }
};

const GENERIC_RAW_LANGUAGES =
  "Little-endian generic Ghidra languages are used for x86, x86_64, arm, arm64, and NMOS 6502; m68k uses the big-endian 68000 default language, which decodes the 68040 superset; 8051 uses the big-endian 16-bit MCS-51 default language with CODE as its default space; superh uses big-endian SH-2. Big-endian ARM, the 65C02 and 65816, separate 68020, 68030, CPU32 or ColdFire languages, and the 80251, 80390, MX51 and CIP-51 variants are not offered. ARM M-profile and SuperH SH-1, SH-2E and SH-2A code needs architecture_variant.";

/** Limitations that every result from a raw-binary session carries. */
export const ghidraRawBinaryLimitations = (
  load: RawBinaryLoad,
  language: GhidraRawBinaryLanguage,
  architecture: RawBinaryAdmission["architecture"],
): string[] => [
  ...ghidraRawLoadLimitations(load, language),
  ...(ghidraRawCodePointerSeeding(architecture) !== undefined
    ? [GHIDRA_SH_CODE_POINTER_SEEDING_LIMITATION]
    : []),
];

const ghidraRawLoadLimitations = (
  load: RawBinaryLoad,
  language: GhidraRawBinaryLanguage,
): string[] =>
  isLegacyRawLoad(load)
    ? [
        "Headerless raw-binary analysis uses the caller-supplied architecture and entry address; file offset 0 is mapped at that address. Headers are not discovered from file bytes.",
        GENERIC_RAW_LANGUAGES,
        "Static analysis does not emulate reset vectors, memory-mapped I/O, or firmware boot sequences.",
      ]
    : [
        `Headerless raw-binary analysis maps file offset 0 at ${load.baseAddress} and seeds the entry ${load.entryPoint}. Headers are not discovered from file bytes.`,
        load.architectureVariant === undefined
          ? GENERIC_RAW_LANGUAGES
          : ARCHITECTURE_VARIANTS[load.architectureVariant].architecture ===
              "arm"
            ? `The caller-named ${load.architectureVariant} variant is decoded with ${language.languageId} in Thumb state. The decoder does not refuse instructions that this profile lacks, and floating-point and TrustZone state are not modeled.`
            : `The caller-named ${load.architectureVariant} variant is decoded with ${language.languageId}. The decoder does not refuse instructions that this profile lacks, and on-chip peripherals, cache and FPU state are not modeled.`,
        ...(load.architectureVariant === undefined
          ? []
          : GHIDRA_VARIANT_LIMITATIONS[load.architectureVariant]),
        ...(load.entrySource.kind === "vector-table"
          ? [
              `The entry is the Reset vector ${load.entrySource.resetVector} read from the vector table at ${load.entrySource.address}${
                load.entryIsaMode === "thumb" ? ", with bit 0 cleared" : ""
              }. The initial stack pointer ${load.entrySource.initialStackPointer} is recorded and not validated.`,
            ]
          : []),
        "Only the file is mapped. SRAM, peripheral and system blocks are not created; Ghidra's processor-defined vector labels are not applied, so vectors other than Reset are neither labels nor entries; and reset, memory-mapped I/O, and boot sequences are not emulated.",
      ];
