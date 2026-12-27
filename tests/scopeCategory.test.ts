import { test } from "node:test";
import * as assert from "node:assert/strict";

import { scopeCategoryEvidenceMatches } from "../extensions/loop-sec/sec.ts";
import type { TreeSnapshot } from "../extensions/loop-sec/types.ts";

test("category scope uses bounded capability slugs instead of substrings inside unrelated words", () => {
  const snapshot = { findings: [
    { id: "F-0001", category: "source-review", impact: "other" },
    { id: "F-0002", category: "profile", impact: "other" },
    { id: "F-0003", category: "rce", impact: "rce-arbitrary" },
    { id: "F-0004", category: "file-upload", impact: "file-write" },
  ], observations: [], surfaces: [] } as unknown as TreeSnapshot;
  assert.equal(scopeCategoryEvidenceMatches(snapshot, "F-0001", "command-exec"), false);
  assert.equal(scopeCategoryEvidenceMatches(snapshot, "F-0002", "file"), false);
  assert.equal(scopeCategoryEvidenceMatches(snapshot, "F-0003", "command-exec"), true);
  assert.equal(scopeCategoryEvidenceMatches(snapshot, "F-0004", "file"), true);
});
