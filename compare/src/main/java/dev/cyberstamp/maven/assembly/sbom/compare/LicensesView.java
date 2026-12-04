package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Lists license changes of matched components and new components without a license.
 */
public class LicensesView implements View {

    public static final String NORMALIZE_EXPRESSIONS = "normalizeExpressions";

    @Override
    public String id() {
        return "licenses";
    }

    @Override
    public String title() {
        return "Licenses";
    }

    @Override
    public ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options) {
        boolean normalize = options.flag(NORMALIZE_EXPRESSIONS, true);
        List<List<String>> changed = new ArrayList<>();
        for (Pair p : matching.pairs()) {
            Set<String> b = tokens(p.before(), normalize);
            Set<String> a = tokens(p.after(), normalize);
            if (b.equals(a)) {
                continue;
            }
            String change = b.isEmpty() ? "gained" : a.isEmpty() ? "lost" : "changed";
            changed.add(List.of(View.display(p.after()), cell(p.before()), cell(p.after()), change));
        }
        Set<List<String>> unlicensed = new LinkedHashSet<>();
        for (Entry e : View.inventoryAdded(matching, false)) {
            if (e.licenses().isEmpty()) {
                unlicensed.add(List.of(View.display(e)));
            }
        }
        List<String> parts = new ArrayList<>();
        if (!changed.isEmpty()) {
            parts.add(changed.size() + " changed");
        }
        if (!unlicensed.isEmpty()) {
            parts.add(unlicensed.size() + " new without a license");
        }
        return ViewResult.of(id(), title(), String.join(", ", parts),
                List.of(new Table("Changed", List.of("Component", "Before", "After", "Change"), changed),
                        new Table("New components without a license", List.of("Component"),
                                List.copyOf(unlicensed))));
    }

    private static String cell(Entry e) {
        return e.licenses().isEmpty() ? View.MISSING : String.join(", ", new TreeSet<>(e.licenses()));
    }

    private static Set<String> tokens(Entry e, boolean normalize) {
        if (!normalize) {
            return e.licenses();
        }
        Set<String> result = new TreeSet<>();
        for (String expr : e.licenses()) {
            for (String t : expr.split("\\(|\\)|\\s+(?:OR|AND|WITH)\\s+")) {
                String token = t.trim();
                if (!token.isEmpty()) {
                    result.add(token);
                }
            }
        }
        return result;
    }
}
