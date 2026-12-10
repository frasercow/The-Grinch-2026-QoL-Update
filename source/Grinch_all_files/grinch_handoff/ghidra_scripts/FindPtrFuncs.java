import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.listing.*;
import java.util.*;

public class FindPtrFuncs extends GhidraScript {
    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long tLo = 0x401000L, tHi = 0x401000L + 0x7C21BL;
        Set<Long> targets = new TreeSet<>();
        for (MemoryBlock b : mem.getBlocks()) {
            if (b.isExecute() || !b.isInitialized()) continue;
            Address a = b.getStart();
            long end = b.getEnd().getOffset() - 3;
            for (long o = a.getOffset(); o <= end; o += 4) {
                int v = mem.getInt(sp.getAddress(o));
                long u = v & 0xffffffffL;
                if (u >= tLo && u < tHi) targets.add(u);
            }
        }
        println("candidate code pointers in data: " + targets.size());
        int created = 0, already = 0, failed = 0;
        for (long t : targets) {
            Address ta = sp.getAddress(t);
            if (fm.getFunctionAt(ta) != null) { already++; continue; }
            // skip if inside an existing function body (jump table targets / labels)
            Function in = fm.getFunctionContaining(ta);
            if (in != null) continue;
            disassemble(ta);
            Function f = createFunction(ta, null);
            if (f != null) created++; else failed++;
        }
        println("PTR: created=" + created + " already=" + already + " failed=" + failed);
        // second: prologue scan in undefined/uncovered .text
        int c2 = 0;
        Address cur = sp.getAddress(tLo);
        long stop = tHi;
        for (long o = tLo; o < stop - 3; o++) {
            Address a = sp.getAddress(o);
            if (fm.getFunctionContaining(a) != null) continue;
            if (!currentProgram.getListing().isUndefined(a, a)) continue;
            int b0 = mem.getByte(a) & 0xff, b1 = mem.getByte(a.add(1)) & 0xff, b2 = mem.getByte(a.add(2)) & 0xff;
            if (b0 == 0x55 && b1 == 0x8B && b2 == 0xEC) {
                disassemble(a);
                if (createFunction(a, null) != null) c2++;
            }
        }
        println("PROLOGUE: created=" + c2);
        println("TOTAL FUNCS: " + fm.getFunctionCount());
    }
}
