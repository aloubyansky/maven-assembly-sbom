package dev.cyberstamp.maven.assembly.sbom.compare;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Audits a distribution against the locations and hashes recorded in an SBOM.
 */
public final class Auditor {

    private static final Set<String> ALGORITHMS = Set.of("SHA-1", "SHA-256", "SHA-384", "SHA-512", "MD5");

    private Auditor() {
    }

    /**
     * @param sbomPathInDist the path of the SBOM within the distribution, or {@code null}
     */
    public static AuditResult audit(Snapshot sbom, Distribution dist, String sbomPathInDist) throws IOException {
        Set<String> files = dist.files();
        Set<String> allLocations = new TreeSet<>();
        for (Entry e : sbom.entries()) {
            allLocations.addAll(e.locations());
        }
        String prefix = choosePrefix(allLocations, dist);

        List<String> missing = new ArrayList<>();
        for (String loc : allLocations) {
            if (!exists(files, prefix, loc)) {
                missing.add(loc);
            }
        }

        int checked = 0;
        int notCheckable = 0;
        List<List<String>> mismatches = new ArrayList<>();
        Set<List<String>> seen = new HashSet<>();
        Map<String, String> computed = new HashMap<>();
        for (Entry e : sbom.entries()) {
            if (e.locations().isEmpty()) {
                notCheckable++;
                continue;
            }
            checked++;
            for (String loc : new TreeSet<>(e.locations())) {
                // a location shared with an enclosing component holds that component, and a directory has no hash
                if (e.ancestorLocations().contains(loc) || isDirectory(loc) || !files.contains(prefix + loc)) {
                    continue;
                }
                for (Map.Entry<String, String> h : e.hashes().entrySet()) {
                    String alg = h.getKey().toUpperCase(Locale.ROOT);
                    if (!ALGORITHMS.contains(alg)) {
                        continue;
                    }
                    String actual = computed.get(alg + "|" + loc);
                    if (actual == null) {
                        actual = hash(dist, prefix + loc, alg);
                        computed.put(alg + "|" + loc, actual);
                    }
                    if (!actual.equalsIgnoreCase(h.getValue()) && seen.add(List.of(loc, alg, h.getValue()))) {
                        mismatches.add(List.of(loc, alg, h.getValue(), actual));
                    }
                }
            }
        }

        List<String> directories = allLocations.stream().filter(Auditor::isDirectory).toList();
        Set<String> unrecorded = new TreeSet<>();
        for (String f : files) {
            if (!f.startsWith(prefix) || f.equals(sbomPathInDist)) {
                continue;
            }
            String rel = f.substring(prefix.length());
            if (!allLocations.contains(rel) && directories.stream().noneMatch(rel::startsWith)) {
                unrecorded.add(rel);
            }
        }
        return new AuditResult(dist.source(), checked, missing, mismatches, new ArrayList<>(unrecorded), notCheckable);
    }

    private static String choosePrefix(Set<String> locations, Distribution dist) {
        String top = dist.singleTopDirectory().map(t -> t + "/").orElse(null);
        if (top == null) {
            return "";
        }
        long plain = locations.stream().filter(l -> exists(dist.files(), "", l)).count();
        long prefixed = locations.stream().filter(l -> exists(dist.files(), top, l)).count();
        return prefixed > plain ? top : "";
    }

    /**
     * Whether a location denotes a directory (an unpacked archive): it ends with {@code /}, or is empty for the
     * root.
     */
    private static boolean isDirectory(String loc) {
        return loc.isEmpty() || loc.endsWith("/");
    }

    /** A file location exists as that file; a directory location exists when some file lies under it. */
    private static boolean exists(Set<String> files, String prefix, String loc) {
        if (!isDirectory(loc)) {
            return files.contains(prefix + loc);
        }
        String dir = prefix + loc;
        return files.stream().anyMatch(f -> f.startsWith(dir));
    }

    private static String hash(Distribution dist, String path, String alg) throws IOException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance(alg);
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        try (InputStream in = dist.open(path)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
        }
        return HexFormat.of().formatHex(md.digest());
    }

    /**
     * @param sbom describes the audited SBOM: role {@code sbom}, where it came from, its subject and tool
     */
    public static Report report(String role, AuditResult r, InputInfo sbom) {
        return new Report("SBOM audit", List.of(new InputInfo("distribution", r.distribution(), null, null), sbom),
                null, List.of(r.toViewResult(role)));
    }
}
