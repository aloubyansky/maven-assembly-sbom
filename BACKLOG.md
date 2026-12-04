# Backlog

Known issues and follow-ups that are not fixed yet. Remove an entry once it is done.

## SBOM compare and audit (`compare` module, `diff` / `audit` goals)

### Should fix

- **False moves when versions overlap as text.** `LocationsView` hides
  path differences caused only by a version bump by replacing version
  strings in the before-side paths and nesting labels. The replacement is a
  plain substring match, applied one version at a time, and `putIfAbsent`
  keeps the first mapping per version. A nested dependency going from `1.0`
  to `1.1` inside `webapps/app-2.1.0.war` (bumped to `2.2.0`) rewrites the war's
  name to `app-2.1.1.war`, and the report shows a move that didn't happen. It
  can only add false move rows, never hide a real move. Fix: replace only
  whole version tokens (not next to `[0-9A-Za-z]` or `.` + digit), in a
  single pass with an alternation of all versions, longest first; better,
  apply each ancestor's version only to that ancestor's own label and path
  prefix. Add a regression test for the case above.
- **No size limit on tar.gz extraction.** `Distribution` extracts a tar.gz
  to a temp directory with no cap on total size, so a decompression bomb can
  fill the temp filesystem. `Inputs.loadSnapshot` also extracts the whole
  archive just to read the embedded SBOM, and reads that entry with no size
  limit. Add a cap before the CLI ships.
- **Weakened test assertions.**
  - `MultipleVersionsViewTest.newDuplicateFlagged` accepts `foo-shaded` as an
    alternative to `lib/foo-shaded.jar`.
  - `preExistingDuplicateUnchanged` checks only the status, not that both
    cells show the duplicate.
  - `DependenciesViewTest.edgeRemoved` checks only the heading, and the
    summary text with both added and removed edges is untested.

### Can wait

Matching and views:
- `Matcher` passes are O(n·m), and `Entry.isFile()` calls `Purl.parse` inside
  the loops. Index by `packageKey` and precompute `isFile` when SBOM sizes
  call for it.
- A file component with locations on one side and none on the other never
  pairs, so it shows as added plus removed.
- R8 (package re-identification by location) could cross-pair siblings
  nested under a container that has no location, if each carries the same
  location. No known generator writes this.
- `LocationsView` keys the bumped-version map by before label, so two
  version changes with the same before label overwrite each other.
- `MultipleVersionsView`: a missing version counts as a distinct version, and
  the displayed qualifiers depend on iteration order within a group.
- `DependenciesView`: when two paired entries share a label, the last one
  wins in the relabel map.
- `InventoryView`: a version-change row shows only the after side's
  component type.
- `ViewOptions.flag` treats any value other than `true` as false, with no
  error.

Rendering:
- `MarkdownRenderer` escapes `|` and `\n` in cells, but not `\r` or
  backslashes. Titles, headings and summaries are written unescaped. There is
  no test for the newline escape.

Audit and distributions:
- Directory distributions follow symlinks, unlike tar.gz (where links are
  skipped).
- The audit reads a file once per hash algorithm.
- Checking directory locations is O(locations × files).

Goals:
- Missing tests: `beforeDistribution` in `diff`, the explicit `sbom`
  parameter in `audit`, wrapping of engine exceptions, and failure to
  resolve Maven coordinates.

Tests:
- No dedicated test for the matcher's exact-pairing pass for unchanged
  files, including the case where neither side has a location.
- No test that `file` components are left out of the licenses view's
  "New components without a license" table.

### Follow-ups

- Invoker integration tests that build real distributions in two
  configurations and run `diff` and `audit` end to end, including
  resolving Maven coordinates and reading real archives.
- A standalone CLI (Quarkus, published as a Maven artifact and uploaded to
  the GitHub release) reusing the `compare` module.
