import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.Set;

public class ExportDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        PrintWriter all = new PrintWriter(new FileWriter(out + "/decompiled.c"));
        PrintWriter idx = new PrintWriter(new FileWriter(out + "/functions.tsv"));
        idx.println("addr\tname\tbytes\tn_callers\tn_callees\tstatus");
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        int n = 0, bad = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            n++;
            long size = f.getBody().getNumAddresses();
            Set<Function> callers = f.getCallingFunctions(monitor);
            Set<Function> callees = f.getCalledFunctions(monitor);
            String status = "ok";
            String code;
            try {
                DecompileResults r = ifc.decompileFunction(f, 60, monitor);
                if (r.decompileCompleted() && r.getDecompiledFunction() != null) {
                    code = r.getDecompiledFunction().getC();
                } else {
                    status = "fail";
                    code = "// decompile failed: " + r.getErrorMessage() + "\n";
                    bad++;
                }
            } catch (Exception e) {
                status = "exception";
                code = "// exception: " + e + "\n";
                bad++;
            }
            all.println("// ===== " + f.getEntryPoint() + "  " + f.getName() + "  (" + size + " bytes, "
                    + callers.size() + " callers, " + callees.size() + " callees) =====");
            all.println(code);
            idx.println(f.getEntryPoint() + "\t" + f.getName() + "\t" + size + "\t" + callers.size() + "\t"
                    + callees.size() + "\t" + status);
        }
        all.close();
        idx.close();
        println("EXPORT DONE: " + n + " functions, " + bad + " failed");
    }
}
