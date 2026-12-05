package eu.sustenaut.auth;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;

/** The starter table the move reads, shared with preview-permission-sets.sh. */
class PermissionSetsTest {

    @Test
    void theStartersComeFromTheSharedFile() {
        assertArrayEquals(new String[] {"See release.sustenaut.eu, the repo and release overview", "registration"},
                PermissionSets.STARTERS.get("release"));
        assertArrayEquals(new String[] {"Sign off docs on the engine's approvals page", "page"},
                PermissionSets.STARTERS.get("docs-reviewers"));
        assertFalse(PermissionSets.STARTERS.containsKey("_comment"));
    }
}
