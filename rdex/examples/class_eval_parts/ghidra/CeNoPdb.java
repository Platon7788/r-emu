// CLASS-EVAL pre-script: turn off every PDB analyzer, so Ghidra's class
// recovery is measured from the binary alone, as rdex's is.
import ghidra.app.script.GhidraScript;
import java.util.Map;

public class CeNoPdb extends GhidraScript {
    @Override
    public void run() throws Exception {
        Map<String, String> options = getCurrentAnalysisOptionsAndValues(currentProgram);
        for (Map.Entry<String, String> e : options.entrySet()) {
            String key = e.getKey();
            if (key.toLowerCase().contains("pdb") && !key.contains(".")
                    && ("true".equals(e.getValue()) || "false".equals(e.getValue()))) {
                setAnalysisOption(currentProgram, key, "false");
                println("CE: disabled " + key);
            }
        }
    }
}
