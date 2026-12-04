package dev.cyberstamp.maven.assembly.sbom.compare;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Resolves SBOM inputs: SBOM files, or distributions with an embedded SBOM.
 */
public final class Inputs {

    private static final List<String> NAMES = List.of("bom.cdx.json", "bom.cdx.xml");

    private Inputs() {
    }

    public static Optional<String> embeddedSbomPath(Distribution d) {
        List<String> prefixes = d.singleTopDirectory().map(t -> List.of("", t + "/")).orElse(List.of(""));
        for (String prefix : prefixes) {
            for (String name : NAMES) {
                if (d.files().contains(prefix + name)) {
                    return Optional.of(prefix + name);
                }
            }
        }
        return Optional.empty();
    }

    public static Snapshot loadSnapshot(Path path, String source) throws IOException {
        String lower = path.getFileName() == null ? "" : path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (Files.isRegularFile(path) && (lower.endsWith(".json") || lower.endsWith(".xml"))) {
            return SnapshotReader.read(path, source);
        }
        try (Distribution d = Distribution.open(path)) {
            String sbom = embeddedSbomPath(d)
                    .orElseThrow(() -> new IOException("No embedded SBOM found in " + source + "; pass the SBOM explicitly"));
            try (InputStream in = d.open(sbom)) {
                return SnapshotReader.read(in.readAllBytes(), source);
            }
        }
    }
}
