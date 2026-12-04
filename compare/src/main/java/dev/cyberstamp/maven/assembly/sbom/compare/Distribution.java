package dev.cyberstamp.maven.assembly.sbom.compare;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipError;
import java.util.zip.ZipFile;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;

/**
 * A distribution to audit: a directory or an archive, read as a set of regular files.
 */
public final class Distribution implements AutoCloseable {

    private final String source;
    private final Map<String, Opener> files = new TreeMap<>();
    private final ZipFile zip;
    private final Path tempDir;
    private boolean closed;

    private interface Opener {
        InputStream open() throws IOException;
    }

    private Distribution(String source, ZipFile zip, Path tempDir) {
        this.source = source;
        this.zip = zip;
        this.tempDir = tempDir;
    }

    public static Distribution open(Path path) throws IOException {
        String name = path.getFileName() == null ? path.toString() : path.getFileName().toString();
        String lower = name.toLowerCase(Locale.ROOT);
        if (Files.isDirectory(path)) {
            Distribution d = new Distribution(path.toString(), null, null);
            d.indexDirectory(path);
            return d;
        }
        if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")) {
            Distribution d;
            try {
                ZipFile zf = new ZipFile(path.toFile());
                d = new Distribution(path.toString(), zf, null);
                try {
                    d.indexZip();
                } catch (RuntimeException | ZipError e) {
                    closeSuppressed(d, e);
                    throw e;
                }
            } catch (ZipError | UncheckedIOException | IllegalArgumentException e) {
                throw new IOException("Failed to read archive " + path + ": " + e.getMessage(), e);
            } catch (IOException e) {
                throw new IOException("Failed to read archive " + path + ": " + e.getMessage(), e);
            }
            return d;
        }
        if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) {
            Path tmp = Files.createTempDirectory("sbom-dist-");
            Distribution d = new Distribution(path.toString(), null, tmp);
            try {
                d.indexTar(path);
            } catch (IOException | RuntimeException e) {
                closeSuppressed(d, e);
                throw e;
            }
            return d;
        }
        throw new IOException("Unsupported distribution (expected a directory, .zip, .jar, .war, .ear, .tar.gz or .tgz): "
                + path);
    }

    private void indexDirectory(Path root) throws IOException {
        try (Stream<Path> s = Files.walk(root)) {
            s.filter(Files::isRegularFile).forEach(p -> {
                StringBuilder sb = new StringBuilder();
                for (Path part : root.relativize(p)) {
                    if (sb.length() > 0) {
                        sb.append('/');
                    }
                    sb.append(part);
                }
                files.put(sb.toString(), () -> Files.newInputStream(p));
            });
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
    }

    private void indexZip() {
        zip.stream().filter(e -> !e.isDirectory()).forEach(e -> files.put(normalize(e.getName()), () -> zip.getInputStream(e)));
    }

    private void indexTar(Path archive) throws IOException {
        int n = 0;
        try (InputStream in = Files.newInputStream(archive);
                TarArchiveInputStream tar = new TarArchiveInputStream(new GZIPInputStream(in))) {
            TarArchiveEntry e;
            while ((e = tar.getNextEntry()) != null) {
                if (e.isDirectory() || e.isSymbolicLink() || e.isLink() || !e.isFile()) {
                    continue;
                }
                Path tmp = tempDir.resolve(Integer.toString(n++));
                Files.copy(tar, tmp);
                files.put(normalize(e.getName()), () -> Files.newInputStream(tmp));
            }
        }
    }

    private static String normalize(String name) {
        String n = name;
        while (n.startsWith("./")) {
            n = n.substring(2);
        }
        return n;
    }

    public String source() {
        return source;
    }

    /** Regular-file paths, {@code /}-separated, as stored. */
    public Set<String> files() {
        return Collections.unmodifiableSet(files.keySet());
    }

    public InputStream open(String path) throws IOException {
        Opener o = files.get(path);
        if (o == null) {
            throw new IOException("No such file in " + source + ": " + path);
        }
        return o.open();
    }

    /** The only top-level directory when every file is inside it. */
    public Optional<String> singleTopDirectory() {
        Set<String> tops = new TreeSet<>();
        for (String f : files.keySet()) {
            int slash = f.indexOf('/');
            if (slash <= 0) {
                return Optional.empty();
            }
            tops.add(f.substring(0, slash));
        }
        return tops.size() == 1 ? Optional.of(tops.iterator().next()) : Optional.empty();
    }

    private static void closeSuppressed(Distribution d, Throwable original) {
        try {
            d.close();
        } catch (IOException | RuntimeException e) {
            original.addSuppressed(e);
        }
    }

    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        IOException failure = null;
        if (zip != null) {
            try {
                zip.close();
            } catch (IOException e) {
                failure = e;
            }
        }
        if (tempDir != null && Files.exists(tempDir)) {
            List<Path> paths;
            try (Stream<Path> s = Files.walk(tempDir)) {
                paths = s.sorted(Comparator.reverseOrder()).toList();
            }
            for (Path p : paths) {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException e) {
                    if (failure == null) {
                        failure = e;
                    } else {
                        failure.addSuppressed(e);
                    }
                }
            }
        }
        if (failure != null) {
            throw failure;
        }
    }
}
