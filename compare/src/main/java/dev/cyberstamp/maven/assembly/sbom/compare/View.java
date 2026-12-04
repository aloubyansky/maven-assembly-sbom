package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;
import java.util.TreeSet;

/**
 * A way of presenting the differences between two snapshots.
 */
public interface View {

    /** The identifier used to select the view. */
    String id();

    /** The heading of the view in reports. */
    String title();

    ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options);

    /** The text shown for a missing value. */
    String MISSING = "—";

    /**
     * The display cell of a component: {@code namespace:name} (or {@code name}) with {@code ?qualifiers} appended
     * when present; files display their first sorted location.
     */
    static String display(Entry e) {
        if (e.isFile() && !e.locations().isEmpty()) {
            return new TreeSet<>(e.locations()).first();
        }
        StringBuilder sb = new StringBuilder();
        if (e.namespace() != null && !e.namespace().isEmpty()) {
            sb.append(e.namespace()).append(':');
        }
        sb.append(e.name());
        if (e.qualifiers() != null && !e.qualifiers().isEmpty()) {
            sb.append('?').append(e.qualifiers());
        }
        return sb.toString();
    }

    /** The version of an entry, or {@link #MISSING}. */
    static String versionOf(Entry e) {
        return e.version() == null || e.version().isEmpty() ? MISSING : e.version();
    }

    /**
     * The added entries that are new to the inventory: not present before under the same package and version.
     */
    static List<Entry> inventoryAdded(Matching matching, boolean includeFiles) {
        return matching.added().stream().filter(e -> (includeFiles || !e.isFile()) && !matching.presentBefore(e))
                .toList();
    }
}
