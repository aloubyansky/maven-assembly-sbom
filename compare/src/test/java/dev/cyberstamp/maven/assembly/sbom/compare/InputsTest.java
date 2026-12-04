package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class InputsTest {

    @TempDir
    Path tmp;

    @Test
    void loadsEmbeddedFromArchiveUnderBaseDir() throws IOException {
        String json = new String(TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1")).json());
        Path zip = DistFixtures.zip(tmp.resolve("demo.zip"), Map.of("demo-1.0/bom.cdx.json", json, "demo-1.0/x", "x"));
        try (Distribution d = Distribution.open(zip)) {
            assertEquals(Optional.of("demo-1.0/bom.cdx.json"), Inputs.embeddedSbomPath(d));
        }
        Snapshot s = Inputs.loadSnapshot(zip, "demo.zip");
        assertEquals("demo.zip", s.source());
        assertEquals(1, s.entries().size());
    }

    @Test
    void loadsSbomFileDirectly() throws IOException {
        Path f = tmp.resolve("b.json");
        Files.write(f, TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1")).json());
        assertEquals(1, Inputs.loadSnapshot(f, "b.json").entries().size());
    }

    @Test
    void missingEmbeddedSbomMessage() throws IOException {
        Path zip = DistFixtures.zip(tmp.resolve("demo.zip"), Map.of("a", "x"));
        IOException e = assertThrows(IOException.class, () -> Inputs.loadSnapshot(zip, "demo.zip"));
        assertTrue(e.getMessage().contains("demo.zip"));
        assertTrue(e.getMessage().contains("pass the SBOM explicitly"));
    }
}
