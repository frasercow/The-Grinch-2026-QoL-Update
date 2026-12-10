import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class FindImmFuncs extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long tLo = 0x401000L, tHi = 0x401000L + 0x7C21BL;
        int total = 0;
        for (int pass = 0; pass < 6; pass++) {
            Set<Long> targets = new TreeSet<>();
            InstructionIterator it = currentProgram.getListing().getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                for (int i = 0; i < ins.getNumOperands(); i++) {
                    for (Object o : ins.getOpObjects(i)) {
                        if (o instanceof Scalar) {
                            long v = ((Scalar) o).getUnsignedValue();
                            if (v >= tLo && v < tHi) targets.add(v);
                        }
                    }
                }
            }
            int created = 0;
            for (long t : targets) {
                Address ta = sp.getAddress(t);
                if (fm.getFunctionAt(ta) != null) continue;
                if (fm.getFunctionContaining(ta) != null) continue;
                if (currentProgram.getListing().getInstructionAt(ta) != null) {
                    // inside straight-line code but not in a function: make one
                }
                disassemble(ta);
                if (createFunction(ta, null) != null) created++;
            }
            println("IMM pass " + pass + ": candidates=" + targets.size() + " created=" + created);
            total += created;
            if (created == 0) break;
        }
        println("IMM total created=" + total + " funcs now=" + fm.getFunctionCount());
    }
}
