package dev.cyberstamp.maven.assembly.sbom.compare;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.License;
import org.cyclonedx.model.LicenseChoice;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.component.evidence.Identity;
import org.cyclonedx.model.component.evidence.Method;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.model.license.Expression;
import org.cyclonedx.model.metadata.ToolInformation;

import dev.cyberstamp.maven.assembly.sbom.Purl;

/**
 * Fluent builders for small CycloneDX BOMs used in tests.
 */
public final class TestBoms {

    private TestBoms() {
    }

    public static BomBuilder bom() {
        return new BomBuilder();
    }

    /** A library component identified by a purl; its bom-ref defaults to the purl. */
    public static CompBuilder lib(String purl) {
        return new CompBuilder(Component.Type.LIBRARY).purl(purl).ref(purl);
    }

    /** A library component with no purl, only name and version. */
    public static CompBuilder bare(String name, String version) {
        CompBuilder b = new CompBuilder(Component.Type.LIBRARY);
        b.c.setName(name);
        b.c.setVersion(version);
        return b;
    }

    /** A file component at the given location; its bom-ref is {@code file:<location>}. */
    public static CompBuilder file(String location) {
        String name = location.substring(location.lastIndexOf('/') + 1);
        CompBuilder b = new CompBuilder(Component.Type.FILE).ref("file:" + location);
        b.c.setName(name);
        return b.location(location);
    }

    public static final class CompBuilder {
        private final Component c = new Component();
        private final List<Occurrence> occurrences = new ArrayList<>();
        private final List<Identity> identities = new ArrayList<>();
        private final List<CompBuilder> children = new ArrayList<>();
        private final LicenseChoice licenses = new LicenseChoice();

        private CompBuilder(Component.Type type) {
            c.setType(type);
        }

        /** Sets the purl and derives group, name and version from it. */
        public CompBuilder purl(String purl) {
            c.setPurl(purl);
            Purl p = Purl.parse(purl);
            c.setGroup(p.getNamespace());
            c.setName(p.getName());
            c.setVersion(p.getVersion());
            return this;
        }

        public CompBuilder type(Component.Type type) {
            c.setType(type);
            return this;
        }

        public CompBuilder ref(String bomRef) {
            c.setBomRef(bomRef);
            return this;
        }

        public CompBuilder version(String version) {
            c.setVersion(version);
            return this;
        }

        public CompBuilder license(String spdxId) {
            License l = new License();
            l.setId(spdxId);
            licenses.addLicense(l);
            return this;
        }

        public CompBuilder licenseName(String name) {
            License l = new License();
            l.setName(name);
            licenses.addLicense(l);
            return this;
        }

        public CompBuilder licenseExpr(String expression) {
            Expression e = new Expression();
            e.setValue(expression);
            licenses.setExpression(e);
            return this;
        }

        public CompBuilder hash(String alg, String hex) {
            c.addHash(new Hash(alg, hex));
            return this;
        }

        public CompBuilder location(String location) {
            Occurrence o = new Occurrence();
            o.setLocation(location);
            occurrences.add(o);
            return this;
        }

        public CompBuilder identity(Identity.Field field, double confidence, Method.Technique... techniques) {
            Identity id = new Identity();
            id.setField(field);
            id.setConfidence(confidence);
            List<Method> methods = new ArrayList<>();
            for (Method.Technique t : techniques) {
                Method m = new Method();
                m.setTechnique(t);
                m.setConfidence(confidence);
                methods.add(m);
            }
            id.setMethods(methods);
            identities.add(id);
            return this;
        }

        public CompBuilder child(CompBuilder child) {
            children.add(child);
            return this;
        }

        public Component build() {
            if (licenses.getLicenses() != null || licenses.getExpression() != null) {
                c.setLicenses(licenses);
            }
            if (!occurrences.isEmpty() || !identities.isEmpty()) {
                Evidence ev = new Evidence();
                if (!occurrences.isEmpty()) {
                    ev.setOccurrences(new ArrayList<>(occurrences));
                }
                if (!identities.isEmpty()) {
                    ev.setIdentities(new ArrayList<>(identities));
                }
                c.setEvidence(ev);
            }
            if (!children.isEmpty()) {
                List<Component> nested = new ArrayList<>();
                children.forEach(ch -> nested.add(ch.build()));
                c.setComponents(nested);
            }
            return c;
        }
    }

    public static final class BomBuilder {
        private final Bom bom = new Bom();
        private final Metadata metadata = new Metadata();
        private final List<Component> components = new ArrayList<>();
        private final List<Dependency> dependencies = new ArrayList<>();

        private BomBuilder() {
            bom.setMetadata(metadata);
        }

        /** Sets the metadata component (the described subject). */
        public BomBuilder subject(CompBuilder subject) {
            metadata.setComponent(subject.build());
            return this;
        }

        public BomBuilder tool(String name, String version) {
            Component t = new Component();
            t.setType(Component.Type.APPLICATION);
            t.setName(name);
            t.setVersion(version);
            ToolInformation info = metadata.getToolChoice() != null ? metadata.getToolChoice() : new ToolInformation();
            List<Component> list = new ArrayList<>();
            if (info.getComponents() != null) {
                list.addAll(info.getComponents());
            }
            list.add(t);
            info.setComponents(list);
            metadata.setToolChoice(info);
            return this;
        }

        public BomBuilder component(CompBuilder component) {
            components.add(component.build());
            return this;
        }

        /** Adds a dependency edge between two arbitrary bom-refs. */
        public BomBuilder dependsOn(String ref, String... dependsOn) {
            Dependency d = dependencies.stream().filter(x -> x.getRef().equals(ref)).findFirst().orElse(null);
            if (d == null) {
                d = new Dependency(ref);
                dependencies.add(d);
            }
            for (String to : dependsOn) {
                d.addDependency(new Dependency(to));
            }
            return this;
        }

        public Bom build() {
            if (!components.isEmpty()) {
                bom.setComponents(new ArrayList<>(components));
            }
            if (!dependencies.isEmpty()) {
                bom.setDependencies(new ArrayList<>(dependencies));
            }
            return bom;
        }

        /** The BOM serialized as CycloneDX 1.6 JSON. */
        public byte[] json() {
            try {
                return new BomJsonGenerator(build(), Version.VERSION_16).toJsonString()
                        .getBytes(StandardCharsets.UTF_8);
            } catch (GeneratorException e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
