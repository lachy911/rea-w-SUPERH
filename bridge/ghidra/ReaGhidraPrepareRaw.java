import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import java.math.BigInteger;
import java.util.TreeSet;

/** Seed the caller-supplied raw-binary entry before default auto-analysis. */
public final class ReaGhidraPrepareRaw extends GhidraScript {
    /** Committed by the analysis profile as code_pointer_seeding; see GhidraRawBinaryLanguage.ts. */
    private static final String SH_PROLOGUE_POINTERS = "sh-prologue-pointers-v1";

    @Override
    public void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length != 5) {
            throw new IllegalArgumentException(
                "Raw binary preparation requires the committed language, load base, entry, entry context and code-pointer seeding"
            );
        }
        String expectedLanguage = arguments[0];
        String baseHex = arguments[1];
        String entryHex = arguments[2];
        String entryContext = arguments[3];
        String codePointerSeeding = arguments[4];
        if (!codePointerSeeding.equals("none") && !codePointerSeeding.equals(SH_PROLOGUE_POINTERS)) {
            throw new IllegalArgumentException("Raw binary code-pointer seeding must be none or " + SH_PROLOGUE_POINTERS);
        }
        if (!currentProgram.getLanguageID().getIdAsString().equals(expectedLanguage) ||
            !currentProgram.getExecutableFormat().equals("Raw Binary")) {
            throw new IllegalArgumentException(
                "Raw binary preparation requires the committed language and BinaryLoader import"
            );
        }
        Address base = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(baseHex);
        Address entry = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(entryHex);
        MemoryBlock block = base == null ? null : currentProgram.getMemory().getBlock(base);
        boolean fileStart = false;
        if (block != null) {
            // Processor-defined zero page/stack blocks can precede the imported file.
            for (MemoryBlockSourceInfo source : block.getSourceInfos()) {
                if (source.getFileBytes().isPresent() && source.getFileBytesOffset() == 0 &&
                    base.equals(source.getMinAddress())) {
                    fileStart = true;
                    break;
                }
            }
        }
        if (!fileStart) {
            throw new IllegalArgumentException(
                "Raw binary import must map file offset 0 at the committed load base"
            );
        }
        if (entry == null || !block.contains(entry)) {
            throw new IllegalArgumentException("Raw binary entry must lie inside the source-backed load block");
        }
        if (!entryContext.equals("language-default")) {
            // The committed language selects this context; refuse to analyze if it does not.
            String[] assignment = entryContext.split("=", 2);
            if (assignment.length != 2 || !assignment[1].startsWith("0x")) {
                throw new IllegalArgumentException("Raw binary entry context must be language-default or REGISTER=0xVALUE");
            }
            Register register = currentProgram.getRegister(assignment[0]);
            BigInteger expected = new BigInteger(assignment[1].substring(2), 16);
            if (register == null ||
                !expected.equals(currentProgram.getProgramContext().getValue(register, entry, false))) {
                throw new IllegalStateException("Raw binary entry context " + entryContext + " is not in effect at the entry");
            }
        }
        addEntryPoint(entry);
        // Named as Ghidra's loaders name a program entry, whatever its role. The
        // load image reports the role; a handler name such as Reset_Handler
        // would claim a symbol the image does not carry.
        if (!disassemble(entry) || createFunction(entry, "entry") == null) {
            throw new IllegalStateException("Raw binary entry cannot be decoded as a function");
        }
        if (codePointerSeeding.equals(SH_PROLOGUE_POINTERS)) {
            seedSuperHPointerTargets();
        }
        currentProgram.getOptions(Program.PROGRAM_INFO).setBoolean("REA raw binary prepared", true);
    }

    /**
     * Seed functions reached only through tables of 32-bit code pointers. Each
     * aligned longword in an initialized block that is even, at least 0x100, and
     * points inside the program at sts.l pr,@-r15 (0x4F22) or mov.l rM,@-r15
     * (0x2Fn6) becomes a function when it disassembles. Functions are created,
     * not entry points, so the committed entry stays the only external entry.
     */
    private void seedSuperHPointerTargets() throws Exception {
        Memory memory = currentProgram.getMemory();
        TreeSet<Long> targets = new TreeSet<>();
        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isInitialized()) {
                continue;
            }
            Address start = block.getStart();
            long end = block.getEnd().getOffset();
            for (long at = (start.getOffset() + 3L) & ~3L; at + 3L <= end; at += 4L) {
                long value = memory.getInt(start.getNewAddress(at)) & 0xFFFFFFFFL;
                if ((value & 1L) != 0L || value < 0x100L) {
                    continue;
                }
                Address target = start.getNewAddress(value);
                MemoryBlock targetBlock = memory.getBlock(target);
                if (targetBlock == null || !targetBlock.isInitialized() ||
                    !memory.contains(target.add(1L))) {
                    continue;
                }
                int word = memory.getShort(target) & 0xFFFF;
                if (word == 0x4F22 || (word & 0xFF0F) == 0x2F06) {
                    targets.add(value);
                }
            }
        }
        int seeded = 0;
        Address base = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0L);
        for (long value : targets) {
            Address target = base.getNewAddress(value);
            if (getFunctionContaining(target) != null || !disassemble(target)) {
                continue;
            }
            if (createFunction(target, null) != null) {
                seeded++;
            }
        }
        println("REA SuperH code-pointer seeding: candidates=" + targets.size() + " seeded=" + seeded);
    }
}
