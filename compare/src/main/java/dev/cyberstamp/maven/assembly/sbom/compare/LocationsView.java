package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Shows components whose locations or nesting changed.
 */
public class LocationsView implements View {

    @Override
    public String id() {
        return "locations";
    }

    @Override
    public String title() {
        return "Locations";
    }

    /** The nesting path labels joined with {@code  › }, then the sorted locations joined with {@code , }. */
    public static String position(Entry e) {
        List<String> parts = new ArrayList<>(e.nestingPath());
        String locations = String.join(", ", new TreeSet<>(e.locations()));
        if (!locations.isEmpty() || !parts.isEmpty()) {
            parts.add(locations.isEmpty() ? MISSING : locations);
        }
        return parts.isEmpty() ? MISSING : String.join(" › ", parts);
    }

    @Override
    public ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options) {
        Map<String, Pair> bumped = new HashMap<>();
        for (Pair p : matching.pairs()) {
            if (p.kind() == PairKind.VERSION_CHANGED) {
                bumped.put(p.before().label(), p);
            }
        }
        List<List<String>> moved = new ArrayList<>();
        for (Pair p : matching.pairs()) {
            Entry b = p.before();
            Entry a = p.after();
            // versions appear in file names and nesting labels: a version bump alone is not a move
            Map<String, String> versions = new LinkedHashMap<>();
            putVersionChange(versions, b, a);
            for (String label : b.nestingPath()) {
                Pair ancestor = bumped.get(label);
                if (ancestor != null) {
                    putVersionChange(versions, ancestor.before(), ancestor.after());
                }
            }
            Set<String> locations = b.locations().stream().map(l -> replace(l, versions)).collect(Collectors.toSet());
            List<String> nesting = b.nestingPath().stream().map(l -> replace(l, versions)).toList();
            if (!locations.equals(a.locations()) || !nesting.equals(a.nestingPath())) {
                moved.add(List.of(View.display(a), position(b), position(a)));
            }
        }
        List<List<String>> added = new ArrayList<>();
        for (Entry e : matching.added()) {
            if (matching.presentBefore(e)) {
                added.add(List.of(View.display(e), position(e)));
            }
        }
        List<List<String>> removed = new ArrayList<>();
        for (Entry e : matching.removed()) {
            if (matching.presentAfter(e)) {
                removed.add(List.of(View.display(e), position(e)));
            }
        }
        List<Table> tables = List.of(
                new Table("Moved or re-located", List.of("Component", "Before", "After"), moved),
                new Table("Positions added", List.of("Component", "Position"), added),
                new Table("Positions removed", List.of("Component", "Position"), removed));
        List<String> parts = new ArrayList<>();
        if (!moved.isEmpty()) {
            parts.add(moved.size() + " moved");
        }
        if (!added.isEmpty()) {
            parts.add(added.size() + " positions added");
        }
        if (!removed.isEmpty()) {
            parts.add(removed.size() + " positions removed");
        }
        return ViewResult.of(id(), title(), String.join(", ", parts), tables);
    }

    private static void putVersionChange(Map<String, String> versions, Entry before, Entry after) {
        String b = before.version();
        String a = after.version();
        if (b != null && !b.isEmpty() && a != null && !b.equals(a)) {
            versions.putIfAbsent(b, a);
        }
    }

    private static String replace(String s, Map<String, String> versions) {
        String result = s;
        for (Map.Entry<String, String> v : versions.entrySet()) {
            result = result.replace(v.getKey(), v.getValue());
        }
        return result;
    }
}
