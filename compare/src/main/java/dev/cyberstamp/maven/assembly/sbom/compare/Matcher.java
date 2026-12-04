package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiPredicate;

/**
 * Pairs the components of two snapshots.
 */
public final class Matcher {

    private final List<Entry> before;
    private final List<Entry> after;
    private final boolean[] usedBefore;
    private final boolean[] usedAfter;
    private final List<int[]> found = new ArrayList<>();
    private final List<PairKind> kinds = new ArrayList<>();

    private Matcher(Snapshot b, Snapshot a) {
        before = b.entries();
        after = a.entries();
        usedBefore = new boolean[before.size()];
        usedAfter = new boolean[after.size()];
    }

    public static Matching match(Snapshot before, Snapshot after) {
        return new Matcher(before, after).run();
    }

    private Matching run() {
        // prefer pairs whose locations intersect so that a reorder never looks like a move
        pass(PairKind.EXACT, (b, a) -> samePackageVersion(b, a) && b.nestingPath().equals(a.nestingPath())
                && intersect(b, a));
        pass(PairKind.EXACT, (b, a) -> samePackageVersion(b, a) && b.nestingPath().equals(a.nestingPath()));
        movedPass();
        versionPass();
        // a package re-identified at the same location (e.g. relocated); locations shared with an enclosing
        // component do not count, so that siblings nested in one container are not cross-paired
        packagePass();
        pass(PairKind.REIDENTIFIED, (b, a) -> b.isFile() != a.isFile() && intersect(b, a));
        // an unchanged file at the same position is EXACT, so identical snapshots pair exactly
        pass(PairKind.EXACT, (b, a) -> b.isFile() && a.isFile() && Objects.equals(b.purl(), a.purl())
                && b.hashes().equals(a.hashes()) && b.nestingPath().equals(a.nestingPath())
                && (b.locations().isEmpty() && a.locations().isEmpty() ? b.name().equals(a.name()) : intersect(b, a)));
        pass(PairKind.FILE, (b, a) -> b.isFile() && a.isFile()
                && (b.locations().isEmpty() && a.locations().isEmpty()
                        ? b.name().equals(a.name()) && b.nestingPath().equals(a.nestingPath())
                        : intersect(b, a)));

        Integer[] order = new Integer[found.size()];
        for (int i = 0; i < order.length; i++) {
            order[i] = i;
        }
        List<Integer> sorted = new ArrayList<>(List.of(order));
        sorted.sort((x, y) -> Integer.compare(found.get(x)[0], found.get(y)[0]));
        List<Pair> pairs = new ArrayList<>();
        for (int i : sorted) {
            int[] f = found.get(i);
            pairs.add(new Pair(kinds.get(i), before.get(f[0]), after.get(f[1])));
        }
        List<Entry> added = new ArrayList<>();
        for (int j = 0; j < after.size(); j++) {
            if (!usedAfter[j]) {
                added.add(after.get(j));
            }
        }
        List<Entry> removed = new ArrayList<>();
        for (int i = 0; i < before.size(); i++) {
            if (!usedBefore[i]) {
                removed.add(before.get(i));
            }
        }
        return new Matching(pairs, added, removed);
    }

    private void link(PairKind kind, int i, int j) {
        usedBefore[i] = true;
        usedAfter[j] = true;
        found.add(new int[] { i, j });
        kinds.add(kind);
    }

    /** Pairs each unused before entry with the first unused after entry satisfying the predicate. */
    private void pass(PairKind kind, BiPredicate<Entry, Entry> test) {
        for (int i = 0; i < before.size(); i++) {
            if (usedBefore[i]) {
                continue;
            }
            for (int j = 0; j < after.size(); j++) {
                if (!usedAfter[j] && test.test(before.get(i), after.get(j))) {
                    link(kind, i, j);
                    break;
                }
            }
        }
    }

    private void movedPass() {
        // prefer pairs whose locations intersect, then pair what is left in order
        pass(PairKind.MOVED, (b, a) -> samePackageVersion(b, a) && intersect(b, a));
        pass(PairKind.MOVED, Matcher::samePackageVersion);
    }

    private void versionPass() {
        Map<String, List<Integer>> bs = leftovers(before, usedBefore);
        Map<String, List<Integer>> as = leftovers(after, usedAfter);
        for (Map.Entry<String, List<Integer>> e : bs.entrySet()) {
            List<Integer> a = as.getOrDefault(e.getKey(), Collections.emptyList());
            if (e.getValue().size() == 1 && a.size() == 1) {
                link(PairKind.VERSION_CHANGED, e.getValue().get(0), a.get(0));
            }
        }
    }

    private void packagePass() {
        for (int i = 0; i < before.size(); i++) {
            Entry b = before.get(i);
            if (usedBefore[i] || b.isFile()) {
                continue;
            }
            Set<String> own = b.ownLocations();
            for (int j = 0; j < after.size(); j++) {
                Entry a = after.get(j);
                if (!usedAfter[j] && !a.isFile() && !Collections.disjoint(own, a.ownLocations())) {
                    // the same package that could not be paired by version alone is a version change
                    link(b.packageKey().equals(a.packageKey()) ? PairKind.VERSION_CHANGED : PairKind.REIDENTIFIED,
                            i, j);
                    break;
                }
            }
        }
    }

    private static Map<String, List<Integer>> leftovers(List<Entry> entries, boolean[] used) {
        Map<String, List<Integer>> m = new LinkedHashMap<>();
        for (int i = 0; i < entries.size(); i++) {
            if (!used[i] && !entries.get(i).isFile()) {
                m.computeIfAbsent(entries.get(i).packageKey(), k -> new ArrayList<>()).add(i);
            }
        }
        return m;
    }

    private static boolean samePackageVersion(Entry b, Entry a) {
        // files only take part in the REIDENTIFIED and FILE passes
        return !b.isFile() && !a.isFile() && b.packageKey().equals(a.packageKey())
                && Objects.equals(b.version(), a.version());
    }

    private static boolean intersect(Entry b, Entry a) {
        return !Collections.disjoint(b.locations(), a.locations());
    }
}
