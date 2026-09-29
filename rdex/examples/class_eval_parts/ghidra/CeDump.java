// CLASS-EVAL post-script: write what Ghidra recovered, in RVAs, for
// class_eval's scorer. Run, one binary at a time, with Ghidra 12.1.2:
//   analyzeHeadless <proj dir> <proj name> -import <binary> -overwrite
//     -scriptPath rdex/examples/class_eval_parts/ghidra -preScript CeNoPdb.java
//     -postScript RecoverClassesFromRTTIScript.java
//     -postScript CeDump.java <out dir>/<config>.tsv -deleteProject
// with the binary imported from a directory holding no PDB; then
//   cargo xtask class-eval --witness rdex/tests/class_witness --ghidra <out dir>
// scores it with rdex's scorer. One line per record:
//   vtable <rva> <class path> <slot rva,...>
//   base <class path> <base class path>
// The vftables are Ghidra's `vftable*` labels and any label spelled
// `??_7...` or `` `vftable' ``, their class the label's
// parent namespace, their slots the pointers of the data defined there.
// The bases are the fields named `super_<X>` / `<X>` of type struct X in
// the class structures RecoverClassesFromRTTIScript writes under
// /ClassDataTypes (read back as they are; nothing is inferred here).
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.*;
import java.io.PrintWriter;
import java.util.*;

public class CeDump extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        PrintWriter out = new PrintWriter(args[0], "UTF-8");
        long base = currentProgram.getImageBase().getOffset();
        int ptr = currentProgram.getDefaultPointerSize();
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        while (it.hasNext()) {
            Symbol s = it.next();
            String name = s.getName();
            // Ghidra's own RTTI labels (`vftable`, `vftable_for_X`,
            // `vftable_meta_ptr`), and a vftable named by a symbol it read:
            // an export `??_7...` or its demangled `` `vftable' ``.
            if (!(name.startsWith("vftable") || name.startsWith("??_7") || name.contains("vftable'"))) {
                continue;
            }
            Address a = s.getAddress();
            String ns = s.getParentNamespace().getName(true);
            StringBuilder slots = new StringBuilder();
            Data d = getDataAt(a);
            if (d != null) {
                int n = d.getLength() / ptr;
                for (int i = 0; i < n; i++) {
                    long v = ptr == 8 ? getLong(a.add(i * 8L)) : (getInt(a.add(i * 4L)) & 0xffffffffL);
                    if (i > 0) slots.append(',');
                    slots.append(Long.toHexString(v - base));
                }
            }
            out.println("vtable\t" + Long.toHexString(a.getOffset() - base) + "\t" + ns + "\t" + slots + "\t" + s.getName());
        }
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Category root = dtm.getCategory(new CategoryPath("/ClassDataTypes"));
        if (root != null) {
            dumpCategory(root, out);
        }
        out.close();
    }

    private void dumpCategory(Category c, PrintWriter out) {
        for (DataType t : c.getDataTypes()) {
            if (!(t instanceof Structure)) continue;
            Structure st = (Structure) t;
            String cls = c.getCategoryPath().getPath().replace("/ClassDataTypes/", "").replace("/", "::");
            if (!st.getName().equals(c.getName())) continue;
            for (DataTypeComponent comp : st.getDefinedComponents()) {
                DataType ct = comp.getDataType();
                if (ct instanceof Structure && ct.getCategoryPath().getPath().startsWith("/ClassDataTypes/")) {
                    String basePath = ct.getCategoryPath().getPath().replace("/ClassDataTypes/", "").replace("/", "::");
                    out.println("base\t" + cls + "\t" + basePath + "\t" + comp.getOffset() + "\t" + comp.getFieldName());
                }
            }
        }
        for (Category sub : c.getCategories()) {
            dumpCategory(sub, out);
        }
    }
}
