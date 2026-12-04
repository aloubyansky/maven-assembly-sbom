package dev.cyberstamp.maven.assembly.sbom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.apache.maven.plugin.MojoExecutionException;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

class InputResolverTest {

    @TempDir
    Path tempDir;

    private final RepositorySystem repoSystem = mock(RepositorySystem.class);
    private final RepositorySystemSession session = mock(RepositorySystemSession.class);
    private final InputResolver resolver = new InputResolver(repoSystem, session, List.of());

    @Test
    void existingPathReturned() throws Exception {
        Path file = Files.writeString(tempDir.resolve("bom.cdx.json"), "{}");
        assertEquals(file, resolver.resolve(file.toString()));
        assertEquals(tempDir, resolver.resolve(tempDir.toString()));
    }

    @Test
    void coordinatesResolved() throws Exception {
        File resolved = Files.writeString(tempDir.resolve("a-1-dist.zip"), "x").toFile();
        ArtifactResult result = new ArtifactResult(new ArtifactRequest());
        result.setArtifact(new DefaultArtifact("g", "a", "dist", "zip", "1").setFile(resolved));
        when(repoSystem.resolveArtifact(any(), any(ArtifactRequest.class))).thenReturn(result);

        assertEquals(resolved.toPath(), resolver.resolve("g:a:1:zip:dist"));

        ArgumentCaptor<ArtifactRequest> captor = ArgumentCaptor.forClass(ArtifactRequest.class);
        verify(repoSystem).resolveArtifact(any(), captor.capture());
        Artifact requested = captor.getValue().getArtifact();
        assertEquals("zip", requested.getExtension());
        assertEquals("dist", requested.getClassifier());
        assertEquals("g", requested.getGroupId());
        assertEquals("1", requested.getVersion());
    }

    @Test
    void garbageRejected() {
        MojoExecutionException e = assertThrows(MojoExecutionException.class,
                () -> resolver.resolve("no/such/file.json"));
        assertTrue(e.getMessage().contains("no/such/file.json"));
        assertTrue(e.getMessage().contains("Maven coordinates"));
        assertTrue(e.getMessage().contains("groupId:artifactId:version[:extension[:classifier]]"), e.getMessage());
    }
}
