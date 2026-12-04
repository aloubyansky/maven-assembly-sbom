package dev.cyberstamp.maven.assembly.sbom.compare;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.License;
import org.cyclonedx.model.LicenseChoice;
import org.cyclonedx.model.component.evidence.Identity.Field;
import org.cyclonedx.model.component.evidence.Method;
import org.cyclonedx.model.component.evidence.Occurrence;

import dev.cyberstamp.maven.assembly.sbom.BomReader;
import dev.cyberstamp.maven.assembly.sbom.Purl;

/**
 * Reads any CycloneDX SBOM into a flat {@link Snapshot}.
 */
public final class SnapshotReader {

    private SnapshotReader() {
    }

    public static Snapshot read(Path file, String source) throws IOException {
        return read(Files.readAllBytes(file), source);
    }

    public static Snapshot read(byte[] content, String source) throws IOException {
        Bom bom;
        try (InputStream in = new ByteArrayInputStream(content)) {
            bom = BomReader.readBom(in);
        } catch (RuntimeException e) {
            throw new IOException("Cannot parse SBOM " + source + ": " + e.getMessage(), e);
        }
        if (bom == null) {
            throw new IOException("Cannot parse SBOM " + source);
        }
        return from(bom, source);
    }

    public static Snapshot from(Bom bom, String source) {
        List<Entry> entries = new ArrayList<>();
        Map<String, String> refToLabel = new HashMap<>();
        String subject = null;
        String subjectLabel = null;
        String tool = null;

        if (bom.getMetadata() != null) {
            Component mc = bom.getMetadata().getComponent();
            if (mc != null) {
                subject = mc.getPurl() != null && !mc.getPurl().isEmpty() ? mc.getPurl() : nameVersion(mc);
                Entry me = toEntry(mc, List.of(), Set.of());
                subjectLabel = me.label();
                if (mc.getBomRef() != null) {
                    refToLabel.put(mc.getBomRef(), me.label());
                }
            }
            tool = firstTool(bom);
        }
        if (bom.getComponents() != null) {
            for (Component c : bom.getComponents()) {
                flatten(c, List.of(), Set.of(), entries, refToLabel);
            }
        }

        Set<Edge> edges = new LinkedHashSet<>();
        if (bom.getDependencies() != null) {
            for (Dependency d : bom.getDependencies()) {
                String from = refToLabel.get(d.getRef());
                if (from == null || d.getDependencies() == null) {
                    continue;
                }
                for (Dependency t : d.getDependencies()) {
                    String to = refToLabel.get(t.getRef());
                    if (to != null) {
                        edges.add(new Edge(from, to));
                    }
                }
            }
        }
        return new Snapshot(source, subject, subjectLabel, tool, entries, edges);
    }

    private static String firstTool(Bom bom) {
        var info = bom.getMetadata().getToolChoice();
        if (info != null && info.getComponents() != null && !info.getComponents().isEmpty()) {
            return nameVersion(info.getComponents().get(0));
        }
        var legacy = bom.getMetadata().getTools();
        if (legacy != null && !legacy.isEmpty()) {
            return join(legacy.get(0).getName(), legacy.get(0).getVersion());
        }
        return null;
    }

    private static String nameVersion(Component c) {
        return join(c.getName(), c.getVersion());
    }

    private static String join(String name, String version) {
        String n = name == null ? "" : name;
        return version == null || version.isEmpty() ? n : n + " " + version;
    }

    private static void flatten(Component c, List<String> path, Set<String> ancestorLocations, List<Entry> out,
            Map<String, String> refToLabel) {
        Entry e = toEntry(c, path, ancestorLocations);
        out.add(e);
        if (c.getBomRef() != null) {
            refToLabel.put(c.getBomRef(), e.label());
        }
        if (c.getComponents() != null) {
            List<String> childPath = new ArrayList<>(path);
            childPath.add(e.label());
            Set<String> childAncestorLocations = new LinkedHashSet<>(ancestorLocations);
            childAncestorLocations.addAll(e.locations());
            for (Component child : c.getComponents()) {
                flatten(child, childPath, childAncestorLocations, out, refToLabel);
            }
        }
    }

    private static Entry toEntry(Component c, List<String> path, Set<String> ancestorLocations) {
        String purl = c.getPurl() != null && !c.getPurl().isEmpty() ? c.getPurl() : null;
        String purlType = "";
        String namespace = "";
        String name = c.getName() == null ? "" : c.getName();
        String version = c.getVersion();
        Map<String, String> qualifiers = new TreeMap<>();
        if (purl != null) {
            try {
                Purl p = Purl.parse(purl);
                purlType = p.getType();
                namespace = p.getNamespace() == null ? "" : p.getNamespace();
                name = p.getName();
                version = p.getVersion();
                qualifiers.putAll(p.getQualifiers());
            } catch (IllegalArgumentException ex) {
                purl = null;
            }
        }
        if (purl == null) {
            namespace = c.getGroup() == null ? "" : c.getGroup();
        }
        qualifiers.remove("checksum");
        if ("maven".equals(purlType) && "jar".equals(qualifiers.get("type"))) {
            // jar is the default type; some generators write it, others leave it out
            qualifiers.remove("type");
        }
        StringBuilder q = new StringBuilder();
        qualifiers.forEach((k, v) -> {
            if (q.length() > 0) {
                q.append('&');
            }
            q.append(k).append('=').append(v);
        });

        String type = c.getType() == null ? "library" : c.getType().getTypeName().toLowerCase(Locale.ROOT);
        return new Entry(purl, type, purlType, namespace, name, version, q.toString(), licenses(c), hashes(c),
                locations(c), identity(c), List.copyOf(path), Set.copyOf(ancestorLocations));
    }

    private static Set<String> licenses(Component c) {
        Set<String> result = new LinkedHashSet<>();
        LicenseChoice lc = c.getLicenses();
        if (lc == null) {
            return result;
        }
        if (lc.getLicenses() != null) {
            for (License l : lc.getLicenses()) {
                String s = l.getId() != null ? l.getId() : l.getName();
                if (s != null) {
                    result.add(s);
                }
            }
        }
        if (lc.getExpression() != null && lc.getExpression().getValue() != null) {
            result.add(lc.getExpression().getValue());
        }
        if (lc.getExpressionDetailed() != null && lc.getExpressionDetailed().getExpression() != null) {
            result.add(lc.getExpressionDetailed().getExpression());
        }
        return result;
    }

    private static Map<String, String> hashes(Component c) {
        Map<String, String> result = new LinkedHashMap<>();
        if (c.getHashes() != null) {
            for (Hash h : c.getHashes()) {
                if (h.getAlgorithm() != null && h.getValue() != null) {
                    result.put(h.getAlgorithm(), h.getValue().toLowerCase(Locale.ROOT));
                }
            }
        }
        return result;
    }

    private static Set<String> locations(Component c) {
        Set<String> result = new LinkedHashSet<>();
        Evidence ev = c.getEvidence();
        if (ev != null && ev.getOccurrences() != null) {
            for (Occurrence o : ev.getOccurrences()) {
                if (o.getLocation() != null) {
                    result.add(o.getLocation());
                }
            }
        }
        return result;
    }

    private static Identity identity(Component c) {
        Evidence ev = c.getEvidence();
        if (ev == null || ev.getIdentities() == null || ev.getIdentities().isEmpty()) {
            return null;
        }
        var id = ev.getIdentities().get(0);
        List<String> techniques = new ArrayList<>();
        if (id.getMethods() != null) {
            for (Method m : id.getMethods()) {
                if (m.getTechnique() != null) {
                    techniques.add(m.getTechnique().getTypeName());
                }
            }
        }
        Field field = id.getField();
        return new Identity(field == null ? null : field.getTypeName(),
                id.getConfidence() == null ? 0.0 : id.getConfidence(), List.copyOf(techniques));
    }
}
