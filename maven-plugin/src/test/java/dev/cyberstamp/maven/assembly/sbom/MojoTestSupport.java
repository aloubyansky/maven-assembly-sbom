package dev.cyberstamp.maven.assembly.sbom;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.apache.maven.execution.MavenSession;
import org.apache.maven.project.MavenProject;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.RepositorySystemSession;

final class MojoTestSupport {

    private MojoTestSupport() {
    }

    static String bom(String version) {
        return """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                 "components":[{"type":"library","bom-ref":"a","group":"org.acme","name":"lib","version":"%s",
                   "purl":"pkg:maven/org.acme/lib@%s"}]}
                """.formatted(version, version);
    }

    static Path write(Path dir, String name, String content) throws IOException {
        return Files.writeString(dir.resolve(name), content, StandardCharsets.UTF_8);
    }

    static Path zip(Path file, String... nameAndContent) throws IOException {
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(file))) {
            for (int i = 0; i < nameAndContent.length; i += 2) {
                out.putNextEntry(new ZipEntry(nameAndContent[i]));
                out.write(nameAndContent[i + 1].getBytes(StandardCharsets.UTF_8));
                out.closeEntry();
            }
        }
        return file;
    }

    /** Sets the mojo's injected collaborators (as the Maven container would) and the given fields. */
    static void inject(Object mojo, Object... nameAndValue) throws Exception {
        MavenProject project = mock(MavenProject.class);
        when(project.getRemoteProjectRepositories()).thenReturn(List.of());
        MavenSession session = mock(MavenSession.class);
        when(session.getRepositorySession()).thenReturn(mock(RepositorySystemSession.class));
        set(mojo, "project", project);
        set(mojo, "session", session);
        set(mojo, "repoSystem", mock(RepositorySystem.class));
        for (int i = 0; i < nameAndValue.length; i += 2) {
            set(mojo, (String) nameAndValue[i], nameAndValue[i + 1]);
        }
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }
}
