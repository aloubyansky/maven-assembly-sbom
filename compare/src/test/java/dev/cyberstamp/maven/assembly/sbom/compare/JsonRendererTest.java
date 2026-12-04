package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

class JsonRendererTest {

    @Test
    void rendersStructure() throws Exception {
        Table t = new Table("Version changes", List.of("Kind", "Component"), List.of(List.of("library", "g:a")));
        Report r = new Report("SBOM comparison", List.of(new InputInfo("before", "a.json", "s", "t 1")), null,
                List.of(new ViewResult("inventory", "Inventory", "1 changes", List.of(t))));
        String json = JsonRenderer.render(r);
        JsonNode n = new ObjectMapper().readTree(json);
        assertEquals("SBOM comparison", n.get("title").asText());
        assertTrue(n.get("profile").isNull());
        assertEquals("a.json", n.get("inputs").get(0).get("source").asText());
        assertEquals("library", n.get("results").get(0).get("tables").get(0).get("rows").get(0).get(0).asText());
        assertTrue(json.contains("\n"));
    }
}
