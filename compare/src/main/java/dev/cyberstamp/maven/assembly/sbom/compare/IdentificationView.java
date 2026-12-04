package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/**
 * Lists changes in how components were identified.
 */
public class IdentificationView implements View {

    public static final String INCLUDE_CONFIDENCE = "includeConfidence";

    @Override
    public String id() {
        return "identification";
    }

    @Override
    public String title() {
        return "Identification";
    }

    @Override
    public ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options) {
        boolean includeConfidence = options.flag(INCLUDE_CONFIDENCE, false);
        List<List<String>> changed = new ArrayList<>();
        for (Pair p : matching.pairs()) {
            if (p.kind() == PairKind.REIDENTIFIED || differs(p.before(), p.after(), includeConfidence)) {
                changed.add(List.of(View.display(p.after()), cell(p.before()), cell(p.after())));
            }
        }
        return ViewResult.of(id(), title(), changed.size() + " changed",
                List.of(new Table("Changed", List.of("Component", "Before", "After"), changed)));
    }

    private static boolean differs(Entry b, Entry a, boolean includeConfidence) {
        if (!b.packageKey().equals(a.packageKey())) {
            return true;
        }
        Identity bi = b.identity();
        Identity ai = a.identity();
        if (bi == null || ai == null) {
            return bi != ai;
        }
        if (!new TreeSet<>(bi.techniques()).equals(new TreeSet<>(ai.techniques()))) {
            return true;
        }
        return includeConfidence && bi.confidence() != ai.confidence();
    }

    private static String cell(Entry e) {
        Identity id = e.identity();
        boolean noPurl = e.purl() == null || e.purl().isEmpty();
        if (id == null && noPurl) {
            return View.MISSING;
        }
        String purl = noPurl ? View.MISSING : e.purl();
        if (id == null) {
            return purl + " · " + View.MISSING + " · " + View.MISSING;
        }
        return purl + " · " + String.join("+", id.techniques()) + " · " + id.confidence();
    }
}
