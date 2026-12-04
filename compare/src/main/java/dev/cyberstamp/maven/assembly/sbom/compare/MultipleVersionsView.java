package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Shows components present in more than one version within a single SBOM.
 */
public class MultipleVersionsView implements View {

    /** The entries of one component that appear in more than one version on one side. */
    private record Case(String display, Set<String> versions, List<String> cells) {
    }

    @Override
    public String id() {
        return "multiple-versions";
    }

    @Override
    public String title() {
        return "Multiple versions";
    }

    @Override
    public ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options) {
        Map<String, Case> b = cases(before);
        Map<String, Case> a = cases(after);
        Set<String> keys = new TreeSet<>(b.keySet());
        keys.addAll(a.keySet());
        List<List<String>> rows = new ArrayList<>();
        int added = 0;
        int resolved = 0;
        int changed = 0;
        int unchanged = 0;
        for (String key : keys) {
            Case cb = b.get(key);
            Case ca = a.get(key);
            String status;
            if (cb == null) {
                status = "new";
                added++;
            } else if (ca == null) {
                status = "resolved";
                resolved++;
            } else if (cb.versions().equals(ca.versions())) {
                status = "unchanged";
                unchanged++;
            } else {
                status = "changed";
                changed++;
            }
            rows.add(List.of((ca != null ? ca : cb).display(), cell(cb), cell(ca), status));
        }
        String summary = added + " new, " + resolved + " resolved, " + changed + " changed, " + unchanged
                + " unchanged";
        return ViewResult.of(id(), title(), summary, List.of(new Table("Components in more than one version",
                List.of("Component", "Before", "After", "Status"), rows)));
    }

    private static String cell(Case c) {
        return c == null ? MISSING : String.join("; ", c.cells());
    }

    private static Map<String, Case> cases(Snapshot s) {
        Map<String, List<Entry>> groups = new TreeMap<>();
        for (Entry e : s.entries()) {
            if (!e.isFile()) {
                groups.computeIfAbsent(e.nameKey(), k -> new ArrayList<>()).add(e);
            }
        }
        Map<String, Case> result = new TreeMap<>();
        groups.forEach((key, entries) -> {
            Set<String> versions = new TreeSet<>();
            List<String> cells = new TreeSet<String>(entries.stream()
                    .map(e -> View.versionOf(e) + " at " + LocationsView.position(e)).toList()).stream().toList();
            entries.forEach(e -> versions.add(View.versionOf(e)));
            if (versions.size() > 1) {
                result.put(key, new Case(View.display(entries.get(0)), versions, cells));
            }
        });
        return result;
    }
}
