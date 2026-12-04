package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.ArrayList;
import java.util.List;

/**
 * Runs views over two snapshots.
 */
public final class Comparison {

    private Comparison() {
    }

    public static Report run(Snapshot before, Snapshot after, Profile profile, List<String> viewOverride) {
        List<String> ids = viewOverride == null || viewOverride.isEmpty() ? profile.viewIds() : viewOverride;
        Matching matching = Matcher.match(before, after);
        List<ViewResult> results = new ArrayList<>();
        for (String id : ids) {
            View view = Views.byId(id);
            results.add(view.compare(before, after, matching, profile.options().getOrDefault(id, ViewOptions.none())));
        }
        return new Report("SBOM comparison", List.of(InputInfo.of("before", before), InputInfo.of("after", after)),
                profile.name(), results);
    }
}
