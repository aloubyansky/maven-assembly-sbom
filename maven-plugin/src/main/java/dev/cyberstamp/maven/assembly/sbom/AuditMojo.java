package dev.cyberstamp.maven.assembly.sbom;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;

import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugins.annotations.Component;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.project.MavenProject;
import org.eclipse.aether.RepositorySystem;

import dev.cyberstamp.maven.assembly.sbom.compare.AuditResult;
import dev.cyberstamp.maven.assembly.sbom.compare.Auditor;
import dev.cyberstamp.maven.assembly.sbom.compare.Distribution;
import dev.cyberstamp.maven.assembly.sbom.compare.InputInfo;
import dev.cyberstamp.maven.assembly.sbom.compare.Inputs;
import dev.cyberstamp.maven.assembly.sbom.compare.Report;
import dev.cyberstamp.maven.assembly.sbom.compare.Snapshot;
import dev.cyberstamp.maven.assembly.sbom.compare.SnapshotReader;

/**
 * Audits a distribution (archive, directory or Maven coordinates) against an
 * SBOM: locations missing from the distribution, hash mismatches and files the
 * SBOM does not record. Writes {@code report.md} and {@code report.json}.
 */
@Mojo(name = "audit", requiresProject = false, threadSafe = true)
public class AuditMojo extends AbstractMojo {

    @Parameter(defaultValue = "${project}", readonly = true)
    private MavenProject project;

    @Parameter(defaultValue = "${session}", readonly = true)
    private MavenSession session;

    @Component
    private RepositorySystem repoSystem;

    /**
     * The distribution to audit: an archive, a directory, or Maven coordinates
     * {@code groupId:artifactId:version[:extension[:classifier]]}.
     */
    @Parameter(property = "sbom.distribution", required = true)
    private String distribution;

    /**
     * The SBOM to audit against: a file or Maven coordinates
     * {@code groupId:artifactId:version[:extension[:classifier]]}. Defaults to
     * the SBOM embedded in the distribution.
     */
    @Parameter(property = "sbom.file")
    private String sbom;

    /** Where {@code report.md} and {@code report.json} are written. */
    @Parameter(property = "sbom.outputDirectory", defaultValue = "${project.build.directory}/sbom-compare")
    private File outputDirectory;

    @Override
    public void execute() throws MojoExecutionException {
        InputResolver resolver = new InputResolver(repoSystem, session.getRepositorySession(),
                project.getRemoteProjectRepositories());
        Path distributionPath = resolver.resolve(distribution);
        try (Distribution dist = Distribution.open(distributionPath)) {
            String embedded = Inputs.embeddedSbomPath(dist).orElse(null);
            Snapshot snapshot;
            if (sbom != null && !sbom.isBlank()) {
                snapshot = Inputs.loadSnapshot(resolver.resolve(sbom), sbom);
            } else if (embedded != null) {
                try (InputStream in = dist.open(embedded)) {
                    snapshot = SnapshotReader.read(in.readAllBytes(), distribution + "!/" + embedded);
                }
            } else {
                throw new MojoExecutionException("No embedded SBOM found in " + distribution
                        + "; pass the SBOM explicitly (parameter sbom / -Dsbom.file)");
            }
            AuditResult result = Auditor.audit(snapshot, dist, embedded);
            Report report = Auditor.report("distribution", result, InputInfo.of("sbom", snapshot));
            ReportWriter.write(report, outputDirectory, getLog());
        } catch (IOException | IllegalArgumentException e) {
            throw new MojoExecutionException(e.getMessage(), e);
        }
    }
}
