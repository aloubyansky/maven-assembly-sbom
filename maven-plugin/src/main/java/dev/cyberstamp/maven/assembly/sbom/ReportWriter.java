package dev.cyberstamp.maven.assembly.sbom;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.apache.maven.plugin.logging.Log;

import dev.cyberstamp.maven.assembly.sbom.compare.JsonRenderer;
import dev.cyberstamp.maven.assembly.sbom.compare.MarkdownRenderer;
import dev.cyberstamp.maven.assembly.sbom.compare.Report;
import dev.cyberstamp.maven.assembly.sbom.compare.ViewResult;

/**
 * Writes a report as {@code report.md} and {@code report.json}.
 */
final class ReportWriter {

    private ReportWriter() {
    }

    static void write(Report report, File outputDirectory, Log log) throws IOException {
        Path dir = outputDirectory.toPath();
        Files.createDirectories(dir);
        Path md = dir.resolve("report.md");
        Path json = dir.resolve("report.json");
        Files.writeString(md, MarkdownRenderer.render(report), StandardCharsets.UTF_8);
        Files.writeString(json, JsonRenderer.render(report), StandardCharsets.UTF_8);
        for (ViewResult r : report.results()) {
            log.info(r.title() + ": " + r.summary());
        }
        log.info("Markdown report: " + md);
        log.info("JSON report: " + json);
    }
}
