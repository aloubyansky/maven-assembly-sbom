package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bare;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.junit.jupiter.api.Test;

import dev.cyberstamp.maven.assembly.sbom.BomReader;

class ComparisonTest {

    private static final Path GOLDEN = Path.of("src/test/resources/golden/assembly-golden.cdx.json");

    @Test
    void defaultProfileRunsFiveViewsInOrder() throws IOException {
        Snapshot s = SnapshotReader.read(GOLDEN, "golden");
        Report r = Comparison.run(s, s, Profiles.get("default"), null);
        assertEquals("SBOM comparison", r.title());
        assertEquals("default", r.profile());
        assertEquals(List.of("inventory", "multiple-versions", "licenses", "identification", "locations"),
                r.results().stream().map(ViewResult::id).toList());
    }

    @Test
    void viewOverrideReplacesSelection() throws IOException {
        Snapshot s = SnapshotReader.read(GOLDEN, "golden");
        Report r = Comparison.run(s, s, Profiles.get("default"), List.of("licenses"));
        assertEquals(1, r.results().size());
        assertEquals("licenses", r.results().get(0).id());
    }

    @Test
    void noiseOnlyDifferencesYieldNoChanges() throws IOException {
        Snapshot before = SnapshotReader.read(GOLDEN, "golden");
        Bom noisy = BomReader.readBom(GOLDEN);
        noisy.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        noisy.getMetadata().setTimestamp(new java.util.Date(0));
        noisy.getMetadata().getToolChoice().getComponents().forEach(c -> c.setVersion("999"));
        Map<String, String> renames = new HashMap<>();
        if (noisy.getComponents() != null) {
            noisy.setComponents(noise(noisy.getComponents(), renames));
        }
        if (noisy.getMetadata().getComponent() != null) {
            rename(noisy.getMetadata().getComponent(), renames);
        }
        if (noisy.getDependencies() != null) {
            List<Dependency> deps = new ArrayList<>();
            for (Dependency d : noisy.getDependencies()) {
                Dependency nd = new Dependency(renames.getOrDefault(d.getRef(), d.getRef()));
                if (d.getDependencies() != null) {
                    for (Dependency x : d.getDependencies()) {
                        nd.addDependency(new Dependency(renames.getOrDefault(x.getRef(), x.getRef())));
                    }
                }
                deps.add(nd);
            }
            Collections.reverse(deps);
            noisy.setDependencies(deps);
        }
        Snapshot after = SnapshotReader.from(noisy, "noisy");
        Report r = Comparison.run(before, after, Profiles.get("generator-upgrade"), null);
        for (ViewResult v : r.results()) {
            assertEquals("no changes", v.summary(), v.id());
        }
    }

    private static List<Component> noise(List<Component> comps, Map<String, String> renames) {
        List<Component> out = new ArrayList<>(comps);
        Collections.reverse(out);
        for (Component c : out) {
            rename(c, renames);
            if (c.getComponents() != null) {
                c.setComponents(noise(c.getComponents(), renames));
            }
        }
        return out;
    }

    private static void rename(Component c, Map<String, String> renames) {
        if (c.getBomRef() != null) {
            String n = "renamed-" + renames.size();
            renames.put(c.getBomRef(), n);
            c.setBomRef(n);
        }
    }

    @Test
    void bareSbomComparesWithoutErrors() {
        Snapshot b = SnapshotReader.from(bom().component(bare("a", "1")).component(bare("b", "1")).build(), "b");
        Snapshot a = SnapshotReader.from(bom().component(bare("a", "2")).component(bare("c", "1")).build(), "a");
        Report r = Comparison.run(b, a, Profiles.get("generator-upgrade"), null);
        assertEquals(6, r.results().size());
    }

    @Test
    void typeJarQualifierYieldsNoChanges() throws IOException {
        Snapshot before = SnapshotReader.read(GOLDEN, "golden");
        String json = Files.readString(GOLDEN);
        String typed = java.util.regex.Pattern.compile("(\"purl\" : \"pkg:maven/[^\"?]+)\"").matcher(json)
                .replaceAll("$1?type=jar\"");
        org.junit.jupiter.api.Assertions.assertNotEquals(json, typed);
        Snapshot after = SnapshotReader.read(typed.getBytes(StandardCharsets.UTF_8), "typed");
        Report r = Comparison.run(before, after, Profiles.get("generator-upgrade"), null);
        for (ViewResult v : r.results()) {
            assertEquals("no changes", v.summary(), v.id());
        }
    }
}
