package dev.cyberstamp.maven.assembly.sbom;

import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.bom;
import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.inject;
import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.write;
import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.zip;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.apache.maven.plugin.MojoExecutionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuditMojoTest {

    @TempDir
    Path tempDir;

    @Test
    void auditsEmbeddedSbom() throws Exception {
        Path dist = zip(tempDir.resolve("dist.zip"), "app-1.0/bom.cdx.json", bom("1.0"), "app-1.0/extra.txt", "x");
        AuditMojo mojo = new AuditMojo();
        inject(mojo, "distribution", dist.toString(), "outputDirectory", tempDir.resolve("out").toFile());
        mojo.execute();

        String md = Files.readString(tempDir.resolve("out/report.md"));
        assertTrue(md.contains("# SBOM audit"), md);
        assertTrue(md.contains("| sbom | " + dist + "!/app-1.0/bom.cdx.json |"), md);
        assertTrue(Files.exists(tempDir.resolve("out/report.json")));
    }

    @Test
    void explicitSbomNamedInInputs() throws Exception {
        Path dist = zip(tempDir.resolve("dist.zip"), "app-1.0/extra.txt", "x");
        Path sbom = write(tempDir, "bom.cdx.json", bom("1.0"));
        AuditMojo mojo = new AuditMojo();
        inject(mojo, "distribution", dist.toString(), "sbom", sbom.toString(), "outputDirectory",
                tempDir.resolve("out").toFile());
        mojo.execute();

        String md = Files.readString(tempDir.resolve("out/report.md"));
        assertTrue(md.contains("| sbom | " + sbom + " |"), md);
    }

    @Test
    void archiveWithoutSbomFailsNamingParameter() throws Exception {
        Path dist = zip(tempDir.resolve("dist.zip"), "app-1.0/readme.txt", "x");
        AuditMojo mojo = new AuditMojo();
        inject(mojo, "distribution", dist.toString(), "outputDirectory", tempDir.resolve("out").toFile());

        MojoExecutionException e = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(e.getMessage().contains("pass the SBOM explicitly"), e.getMessage());
        assertTrue(e.getMessage().contains("(parameter sbom / -Dsbom.file)"), e.getMessage());
    }
}
