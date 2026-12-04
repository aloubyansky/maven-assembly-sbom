package dev.cyberstamp.maven.assembly.sbom;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.apache.maven.plugin.MojoExecutionException;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResolutionException;

/**
 * Resolves an input specification to a local path: an existing file or
 * directory, or Maven coordinates
 * ({@code groupId:artifactId:version[:extension[:classifier]]}, the extension
 * defaulting to {@code jar}) resolved from the repositories.
 */
class InputResolver {

    private final RepositorySystem repoSystem;
    private final RepositorySystemSession session;
    private final List<RemoteRepository> repositories;

    InputResolver(RepositorySystem repoSystem, RepositorySystemSession session,
            List<RemoteRepository> repositories) {
        this.repoSystem = repoSystem;
        this.session = session;
        this.repositories = repositories;
    }

    Path resolve(String spec) throws MojoExecutionException {
        Path path = toPath(spec);
        if (path != null && Files.exists(path)) {
            return path;
        }
        if (!isCoordinates(spec)) {
            throw new MojoExecutionException("'" + spec
                    + "' is neither an existing file nor Maven coordinates (groupId:artifactId:version[:extension[:classifier]])");
        }
        String[] p = spec.split(":", -1);
        String extension = p.length > 3 ? p[3] : "jar";
        String classifier = p.length > 4 ? p[4] : "";
        Artifact artifact = new DefaultArtifact(p[0], p[1], classifier, extension, p[2]);
        try {
            Artifact resolved = repoSystem
                    .resolveArtifact(session, new ArtifactRequest(artifact, repositories, null)).getArtifact();
            if (resolved == null || resolved.getFile() == null) {
                throw new MojoExecutionException("Could not resolve " + spec);
            }
            return resolved.getFile().toPath();
        } catch (ArtifactResolutionException e) {
            throw new MojoExecutionException("Could not resolve " + spec + ": " + e.getMessage(), e);
        }
    }

    private static Path toPath(String spec) {
        try {
            return Paths.get(spec);
        } catch (InvalidPathException e) {
            return null;
        }
    }

    private static boolean isCoordinates(String spec) {
        if (spec.indexOf('/') >= 0 || spec.indexOf('\\') >= 0) {
            return false;
        }
        String[] p = spec.split(":", -1);
        if (p.length < 3 || p.length > 5) {
            return false;
        }
        for (int i = 0; i < 3; i++) {
            if (p[i].isBlank()) {
                return false;
            }
        }
        return true;
    }
}
