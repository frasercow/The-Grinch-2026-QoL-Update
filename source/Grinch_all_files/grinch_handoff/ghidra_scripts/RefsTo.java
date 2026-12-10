import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class RefsTo extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String a : getScriptArgs()) {
            long v = Long.parseLong(a.replace("0x",""), 16);
            for (int d = 0; d < 4; d++) {
                Address addr = toAddr(v + d);
                for (Reference r : getReferencesTo(addr)) {
                    Function f = getFunctionContaining(r.getFromAddress());
                    Instruction ins = getInstructionAt(r.getFromAddress());
                    println("REF " + String.format("0x%x", v) + "+" + d + " <- " + r.getFromAddress() + " in "
                        + (f == null ? "?" : f.getName()) + " " + r.getReferenceType()
                        + "  | " + (ins == null ? "" : ins.toString()));
                }
            }
        }
    }
}
