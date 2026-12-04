package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Shows dependency edges that were added or removed, ignoring version changes of paired components.
 */
public class DependenciesView implements View {

    @Override
    public String id() {
        return "dependencies";
    }

    @Override
    public String title() {
        return "Dependencies";
    }

    @Override
    public ViewResult compare(Snapshot before, Snapshot after, Matching matching, ViewOptions options) {
        // after labels are mapped to the labels of their before pairs, so that version changes keep edges equal
        Map<String, String> relabel = new HashMap<>();
        for (Pair p : matching.pairs()) {
            relabel.put(p.after().label(), p.before().label());
        }
        if (before.subjectLabel() != null && after.subjectLabel() != null) {
            relabel.put(after.subjectLabel(), before.subjectLabel());
        }
        Set<Edge> relabelled = new HashSet<>();
        List<Edge> addedEdges = new ArrayList<>();
        for (Edge e : after.edges()) {
            Edge r = new Edge(relabel.getOrDefault(e.from(), e.from()), relabel.getOrDefault(e.to(), e.to()));
            relabelled.add(r);
            if (!before.edges().contains(r)) {
                addedEdges.add(e);
            }
        }
        List<Edge> removedEdges = before.edges().stream().filter(e -> !relabelled.contains(e)).toList();
        // added edges are shown with after labels, removed ones with before labels
        List<List<String>> added = rows(addedEdges);
        List<List<String>> removed = rows(removedEdges);
        List<String> parts = new ArrayList<>();
        if (!added.isEmpty()) {
            parts.add(added.size() + " edges added");
        }
        if (!removed.isEmpty()) {
            parts.add(removed.size() + " edges removed");
        }
        return ViewResult.of(id(), title(), String.join(", ", parts),
                List.of(new Table("Edges added", List.of("From", "To"), added),
                        new Table("Edges removed", List.of("From", "To"), removed)));
    }

    private static List<List<String>> rows(List<Edge> edges) {
        return edges.stream().sorted(Comparator.comparing(Edge::from).thenComparing(Edge::to))
                .map(e -> List.of(e.from(), e.to())).toList();
    }
}
