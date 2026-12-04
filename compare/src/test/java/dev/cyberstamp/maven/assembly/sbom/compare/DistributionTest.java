package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.GZIPOutputStream;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DistributionTest {

    private static final Map<String, String> TREE = Map.of("demo-1.0/lib/a.jar", "A", "demo-1.0/README", "R");

    @TempDir
    Path tmp;

    @Test
    void sameFilesForDirectoryZipAndTarGz() throws IOException {
        Path dir = DistFixtures.dir(Files.createDirectory(tmp.resolve("d")), TREE);
        Path zip = DistFixtures.zip(tmp.resolve("d.zip"), TREE);
        Path tgz = DistFixtures.tarGz(tmp.resolve("d.tar.gz"), TREE);
        for (Path p : new Path[] { dir, zip, tgz }) {
            try (Distribution d = Distribution.open(p)) {
                assertEquals(Set.of("demo-1.0/lib/a.jar", "demo-1.0/README"), d.files(), p.toString());
                assertEquals(Optional.of("demo-1.0"), d.singleTopDirectory());
                assertEquals("A", new String(d.open("demo-1.0/lib/a.jar").readAllBytes(), StandardCharsets.UTF_8));
            }
        }
    }

    @Test
    void noSingleTopDirectory() throws IOException {
        Path zip = DistFixtures.zip(tmp.resolve("x.zip"), Map.of("README", "R", "lib/a.jar", "A"));
        try (Distribution d = Distribution.open(zip)) {
            assertTrue(d.singleTopDirectory().isEmpty());
        }
    }

    @Test
    void unknownExtensionThrows() throws IOException {
        Path p = Files.writeString(tmp.resolve("x.rar"), "x");
        IOException e = assertThrows(IOException.class, () -> Distribution.open(p));
        assertTrue(e.getMessage().contains("x.rar"));
    }

    @Test
    void tarLongPathListed() throws IOException {
        String path = "demo/" + "d".repeat(70) + "/" + "f".repeat(70) + ".txt";
        assertTrue(path.length() > 100);
        Path tgz = DistFixtures.tarGz(tmp.resolve("long.tar.gz"), Map.of(path, "x"));
        try (Distribution d = Distribution.open(tgz)) {
            assertEquals(Set.of(path), d.files());
        }
    }

    private static Set<String> sbomTempDirs() throws IOException {
        try (Stream<Path> s = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
            return s.map(p -> p.getFileName().toString()).filter(n -> n.startsWith("sbom-dist-"))
                    .collect(Collectors.toSet());
        }
    }

    @Test
    void tarTempDirRemovedOnCloseAndCloseIsIdempotent() throws IOException {
        Path tgz = DistFixtures.tarGz(tmp.resolve("d.tar.gz"), TREE);
        Set<String> before = sbomTempDirs();
        Distribution d = Distribution.open(tgz);
        Set<String> during = new HashSet<>(sbomTempDirs());
        during.removeAll(before);
        assertEquals(1, during.size());
        d.close();
        d.close();
        assertTrue(!sbomTempDirs().contains(during.iterator().next()));
    }

    @Test
    void corruptZipThrowsIoExceptionNamingPath() throws IOException {
        byte[] junk = new byte[2048];
        new Random(1).nextBytes(junk);
        Path zip = Files.write(tmp.resolve("bad.zip"), junk);
        IOException e = assertThrows(IOException.class, () -> Distribution.open(zip));
        assertTrue(e.getMessage().contains("bad.zip"));
    }

    @Test
    void tarTraversalAndSymlinkEntriesAreHarmless() throws IOException {
        Path tgz = tmp.resolve("evil.tar.gz");
        try (TarArchiveOutputStream t = new TarArchiveOutputStream(new GZIPOutputStream(Files.newOutputStream(tgz)))) {
            byte[] b = "evil".getBytes(StandardCharsets.UTF_8);
            TarArchiveEntry e = new TarArchiveEntry("../sbom-evil-test.txt");
            e.setSize(b.length);
            t.putArchiveEntry(e);
            t.write(b);
            t.closeArchiveEntry();
            TarArchiveEntry link = new TarArchiveEntry("link", TarArchiveEntry.LF_SYMLINK);
            link.setLinkName("/etc/passwd");
            t.putArchiveEntry(link);
            t.closeArchiveEntry();
        }
        Path tmpRoot = Path.of(System.getProperty("java.io.tmpdir"));
        try (Distribution d = Distribution.open(tgz)) {
            assertTrue(!d.files().contains("link"));
            assertTrue(!Files.exists(tmpRoot.resolve("sbom-evil-test.txt")));
        }
        assertTrue(!Files.exists(tmpRoot.resolve("sbom-evil-test.txt")));
    }
}
