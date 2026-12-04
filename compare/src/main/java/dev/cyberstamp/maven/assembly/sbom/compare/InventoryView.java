package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Lists added, removed and changed components and files.
 */
public class InventoryView implements View {

    public static final String INCLUDE_FILES = "includeFiles";

    @Override
    public String id() {
        return "inventory";
    }

    @Override
    public String title() {
        return "Inventory";
    }

    @Override
    public ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options) {
        boolean includeFiles = options.flag(INCLUDE_FILES, true);
        // one row per package and version, however many positions it was added or removed at
        Set<List<String>> added = new LinkedHashSet<>();
        for (Entry e : View.inventoryAdded(matching, includeFiles)) {
            added.add(List.of(typeOf(e), View.display(e), View.versionOf(e)));
        }
        Set<List<String>> removed = new LinkedHashSet<>();
        for (Entry e : matching.removed()) {
            if ((includeFiles || !e.isFile()) && !matching.presentAfter(e)) {
                removed.add(List.of(typeOf(e), View.display(e), View.versionOf(e)));
            }
        }
        List<List<String>> versions = new ArrayList<>();
        List<List<String>> reidentified = new ArrayList<>();
        List<List<String>> changedFiles = new ArrayList<>();
        for (Pair p : matching.pairs()) {
            switch (p.kind()) {
                case VERSION_CHANGED -> versions.add(List.of(typeOf(p.after()), View.display(p.after()),
                        View.versionOf(p.before()), View.versionOf(p.after())));
                case REIDENTIFIED -> {
                    if (includeFiles || !(p.before().isFile() && p.after().isFile())) {
                        reidentified.add(List.of(location(p), describe(p.before()), describe(p.after())));
                    }
                }
                case FILE -> {
                    if (includeFiles) {
                        changedFiles.add(List.of(location(p)));
                    }
                }
                default -> {
                }
            }
        }
        List<Table> tables = List.of(
                new Table("Added", List.of("Type", "Component", "Version"), List.copyOf(added)),
                new Table("Removed", List.of("Type", "Component", "Version"), List.copyOf(removed)),
                new Table("Version changes", List.of("Type", "Component", "Before", "After"), versions),
                new Table("Re-identified", List.of("Location", "Before", "After"), reidentified),
                new Table("Changed files", List.of("Location"), changedFiles));
        List<String> parts = new ArrayList<>();
        part(parts, added.size(), "added");
        part(parts, removed.size(), "removed");
        part(parts, versions.size(), "version changes");
        part(parts, reidentified.size(), "re-identified");
        part(parts, changedFiles.size(), "files changed");
        return ViewResult.of(id(), title(), String.join(", ", parts), tables);
    }

    private static void part(List<String> parts, int n, String what) {
        if (n > 0) {
            parts.add(n + " " + what);
        }
    }

    private static String typeOf(Entry e) {
        return e.isFile() ? "file" : e.type();
    }

    private static String location(Pair p) {
        Entry e = p.after().locations().isEmpty() ? p.before() : p.after();
        return e.locations().isEmpty() ? View.display(e) : new TreeSet<>(e.locations()).first();
    }

    private static String describe(Entry e) {
        if (e.isFile()) {
            return "file " + e.name();
        }
        String what = e.purl() != null && !e.purl().isEmpty() ? e.purl() : e.name() + "@" + e.version();
        return typeOf(e) + " " + what;
    }
}
