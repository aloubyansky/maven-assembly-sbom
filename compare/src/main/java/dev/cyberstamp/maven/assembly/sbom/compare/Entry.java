package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import dev.cyberstamp.maven.assembly.sbom.Purl;

/**
 * A single component of an SBOM, flattened.
 *
 * @param ancestorLocations the locations of all enclosing components, along the whole nesting chain
 */
public record Entry(String purl, String type, String purlType, String namespace, String name, String version,
        String qualifiers, Set<String> licenses, Map<String, String> hashes, Set<String> locations,
        Identity identity, List<String> nestingPath, Set<String> ancestorLocations) {

    public Entry {
        licenses = Collections.unmodifiableSet(new LinkedHashSet<>(licenses));
        hashes = Collections.unmodifiableMap(new LinkedHashMap<>(hashes));
        locations = Collections.unmodifiableSet(new LinkedHashSet<>(locations));
        nestingPath = List.copyOf(nestingPath);
        ancestorLocations = Collections.unmodifiableSet(new LinkedHashSet<>(ancestorLocations));
    }

    /** The locations of this entry that are not also locations of an enclosing component. */
    public Set<String> ownLocations() {
        Set<String> own = new LinkedHashSet<>(locations);
        own.removeAll(ancestorLocations);
        return own;
    }

    /** Identifies the package regardless of version. */
    public String packageKey() {
        return nameKey() + "?" + qualifiers;
    }

    /** Identifies the package by type, namespace and name only. */
    public String nameKey() {
        return purlType + ":" + namespace + "/" + name;
    }

    /** Whether this entry is a plain file rather than a package. */
    public boolean isFile() {
        return "file".equals(type) || hasGenericChecksum();
    }

    private boolean hasGenericChecksum() {
        if (purl == null || !"generic".equals(purlType)) {
            return false;
        }
        try {
            return Purl.parse(purl).getQualifiers().containsKey("checksum");
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** A short human-readable identifier of this entry, used for edges and nesting paths. */
    public String label() {
        if (isFile()) {
            return "file:" + (locations.isEmpty() ? name : new TreeSet<>(locations).first());
        }
        if (purl != null && !purl.isEmpty()) {
            int q = purl.indexOf('?');
            return q < 0 ? purl : purl.substring(0, q);
        }
        return name + "@" + version;
    }
}
