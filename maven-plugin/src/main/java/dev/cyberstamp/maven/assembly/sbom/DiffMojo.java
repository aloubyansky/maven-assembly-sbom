package dev.cyberstamp.maven.assembly.sbom;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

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
import dev.cyberstamp.maven.assembly.sbom.compare.Comparison;
import dev.cyberstamp.maven.assembly.sbom.compare.Distribution;
import dev.cyberstamp.maven.assembly.sbom.compare.Inputs;
import dev.cyberstamp.maven.assembly.sbom.compare.Profile;
import dev.cyberstamp.maven.assembly.sbom.compare.Profiles;
import dev.cyberstamp.maven.assembly.sbom.compare.Report;
import dev.cyberstamp.maven.assembly.sbom.compare.Snapshot;
import dev.cyberstamp.maven.assembly.sbom.compare.ViewResult;
import dev.cyberstamp.maven.assembly.sbom.compare.Views;

/**
 * Compares two SBOMs (files, distributions with an embedded SBOM, or Maven
 * coordinates) and writes {@code report.md} and {@code report.json}.
 * Optionally audits a distribution of either side against its SBOM.
 */
@Mojo(name = "diff", requiresProject = false, threadSafe = true)
public class DiffMojo extends AbstractMojo {

    @Parameter(defaultValue = "${project}", readonly = true)
    private MavenProject project;

    @Parameter(defaultValue = "${session}", readonly = true)
    private MavenSession session;

    @Component
    private RepositorySystem repoSystem;

    /**
     * The SBOM before: a file, a distribution, or Maven coordinates
     * {@code groupId:artifactId:version[:extension[:classifier]]}.
     */
    @Parameter(property = "sbom.before", required = true)
    private String before;

    /**
     * The SBOM after: a file, a distribution, or Maven coordinates
     * {@code groupId:artifactId:version[:extension[:classifier]]}.
     */
    @Parameter(property = "sbom.after", required = true)
    private String after;

    /**
     * The profile selecting views and their options: {@code default},
     * {@code licenses}, {@code inventory} or {@code generator-upgrade}.
     */
    @Parameter(property = "sbom.profile", defaultValue = "default")
    private String profile;

    /** Comma-separated view ids that override the profile's views. */
    @Parameter(property = "sbom.views")
    private String views;

    /**
     * A distribution to audit against the before SBOM: a directory, an archive, or
     * Maven coordinates {@code groupId:artifactId:version[:extension[:classifier]]}.
     */
    @Parameter(property = "sbom.beforeDistribution")
    private String beforeDistribution;

    /** A distribution to audit against the after SBOM; see {@code beforeDistribution}. */
    @Parameter(property = "sbom.afterDistribution")
    private String afterDistribution;

    /** Where {@code report.md} and {@code report.json} are written. */
    @Parameter(property = "sbom.outputDirectory", defaultValue = "${project.build.directory}/sbom-compare")
    private File outputDirectory;

    @Override
    public void execute() throws MojoExecutionException {
        Profile selected;
        List<String> viewOverride;
        try {
            // validate the selection before resolving or loading any input
            selected = Profiles.get(profile);
            viewOverride = views == null || views.isBlank() ? null
                    : Arrays.stream(views.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
            if (viewOverride != null) {
                viewOverride.forEach(Views::byId);
            }
        } catch (IllegalArgumentException e) {
            throw new MojoExecutionException(e.getMessage(), e);
        }
        InputResolver resolver = new InputResolver(repoSystem, session.getRepositorySession(),
                project.getRemoteProjectRepositories());
        try {

            Snapshot beforeSnapshot = Inputs.loadSnapshot(resolver.resolve(before), before);
            Snapshot afterSnapshot = Inputs.loadSnapshot(resolver.resolve(after), after);
            Report comparison = Comparison.run(beforeSnapshot, afterSnapshot, selected, viewOverride);

            List<ViewResult> results = new ArrayList<>(comparison.results());
            audit("before", beforeSnapshot, beforeDistribution, resolver, results);
            audit("after", afterSnapshot, afterDistribution, resolver, results);
            Report report = new Report(comparison.title(), comparison.inputs(), comparison.profile(), results);

            ReportWriter.write(report, outputDirectory, getLog());
        } catch (IOException | IllegalArgumentException e) {
            throw new MojoExecutionException(e.getMessage(), e);
        }
    }

    private void audit(String role, Snapshot snapshot, String distributionSpec, InputResolver resolver,
            List<ViewResult> results) throws IOException, MojoExecutionException {
        if (distributionSpec == null || distributionSpec.isBlank()) {
            return;
        }
        Path path = resolver.resolve(distributionSpec);
        try (Distribution distribution = Distribution.open(path)) {
            String sbomPath = Inputs.embeddedSbomPath(distribution).orElse(null);
            AuditResult audit = Auditor.audit(snapshot, distribution, sbomPath);
            results.add(audit.toViewResult(role));
        }
    }
}
