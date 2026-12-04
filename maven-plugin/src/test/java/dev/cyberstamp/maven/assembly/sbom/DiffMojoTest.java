package dev.cyberstamp.maven.assembly.sbom;

import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.bom;
import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.inject;
import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.write;
import static dev.cyberstamp.maven.assembly.sbom.MojoTestSupport.zip;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.apache.maven.plugin.MojoExecutionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

class DiffMojoTest {

    @TempDir
    Path tempDir;

    private DiffMojo mojo(String profile, String views, Object... extra) throws Exception {
        Path before = write(tempDir, "before.cdx.json", bom("1.0"));
        Path after = write(tempDir, "after.cdx.json", bom("2.0"));
        DiffMojo mojo = new DiffMojo();
        Object[] fields = new Object[] { "before", before.toString(), "after", after.toString(), "profile", profile,
                "views", views, "outputDirectory", tempDir.resolve("out").toFile() };
        inject(mojo, fields);
        inject(mojo, extra);
        return mojo;
    }

    @Test
    void writesMarkdownAndJson() throws Exception {
        mojo("default", null).execute();

        String md = Files.readString(tempDir.resolve("out/report.md"));
        assertTrue(md.contains("## Inventory"), md);
        assertTrue(md.contains("| library |"), md);
        JsonNode json = new ObjectMapper().readTree(tempDir.resolve("out/report.json").toFile());
        assertTrue(json.has("results"));
    }

    @Test
    void viewsParameterOverridesProfile() throws Exception {
        mojo("default", "licenses").execute();

        String md = Files.readString(tempDir.resolve("out/report.md"));
        assertTrue(md.contains("## Licenses"), md);
        assertFalse(md.contains("## Inventory"), md);
    }

    @Test
    void unknownProfileFails() throws Exception {
        MojoExecutionException e = assertThrows(MojoExecutionException.class, () -> mojo("nope", null).execute());
        assertTrue(e.getMessage().contains("nope"), e.getMessage());
        assertTrue(e.getMessage().contains("generator-upgrade"), e.getMessage());
    }

    @Test
    void unknownViewFailsBeforeInputsAreResolved() throws Exception {
        MojoExecutionException e = assertThrows(MojoExecutionException.class,
                () -> mojo("default", "inventory,nope", "before", "no/such/before.json").execute());
        assertTrue(e.getMessage().contains("Unknown view 'nope'"), e.getMessage());
    }

    @Test
    void afterDistributionAppendsAudit() throws Exception {
        Path dist = zip(tempDir.resolve("dist.zip"), "bom.cdx.json", bom("2.0"), "extra.txt", "x");
        mojo("default", null, "afterDistribution", dist.toString()).execute();

        String md = Files.readString(tempDir.resolve("out/report.md"));
        assertTrue(md.contains("## Audit (after)"), md);
    }
}
