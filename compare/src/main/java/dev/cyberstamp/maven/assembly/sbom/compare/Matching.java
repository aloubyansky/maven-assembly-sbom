package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;
import java.util.Objects;

/**
 * The result of matching two snapshots.
 *
 * @param pairs matched entries, in the order of the before snapshot
 * @param added entries only in the after snapshot
 * @param removed entries only in the before snapshot
 */
public record Matching(List<Pair> pairs, List<Entry> added, List<Entry> removed) {

    public Matching {
        pairs = List.copyOf(pairs);
        added = List.copyOf(added);
        removed = List.copyOf(removed);
    }

    /**
     * Whether some entry on the before side has the same package and version as {@code e}. Always {@code false}
     * for files: their package key is only their name, so presence would hide new files sharing a name.
     */
    public boolean presentBefore(Entry e) {
        if (e.isFile()) {
            return false;
        }
        return pairs.stream().anyMatch(p -> same(p.before(), e)) || removed.stream().anyMatch(r -> same(r, e));
    }

    /** Whether some entry on the after side has the same package and version as {@code e}; see {@link #presentBefore}. */
    public boolean presentAfter(Entry e) {
        if (e.isFile()) {
            return false;
        }
        return pairs.stream().anyMatch(p -> same(p.after(), e)) || added.stream().anyMatch(r -> same(r, e));
    }

    private static boolean same(Entry a, Entry b) {
        return a.packageKey().equals(b.packageKey()) && Objects.equals(a.version(), b.version());
    }
}
