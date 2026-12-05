package eu.sustenaut.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** The permission-set rules (SetRules): each refusal names its reason; what is allowed answers null. */
class SetRulesTest {

    @Test
    void aPermissionStaysInOneSetAtLeast() {
        assertEquals("permissionLastSet", SetRules.takePermissionOut(1));
        assertEquals("permissionLastSet", SetRules.takePermissionOut(0));
        assertNull(SetRules.takePermissionOut(2));
    }

    @Test
    void aSetHoldingAPermissionNoOtherHoldsCannotBeDeleted() {
        assertEquals("setHoldsLastCopy", SetRules.deleteSet(List.of(2L, 1L)));
        assertNull(SetRules.deleteSet(List.of(2L, 3L)));
        assertNull(SetRules.deleteSet(List.of()));
    }

    @Test
    void theLastPersonOtherThanAControllerStays() {
        assertEquals("lastPerson", SetRules.takePersonOut(false, 0));
        assertNull(SetRules.takePersonOut(false, 1));
        assertNull(SetRules.takePersonOut(true, 0), "a controller leaving never counts against the rule");
    }

    @Test
    void aNewSetNeedsEverything() {
        assertNull(SetRules.newSet("ops", false, false, false, "Run things", 1, true, false, true, 0));
        assertEquals("setNeedsName", SetRules.newSet("", false, false, false, "d", 1, true, false, true, 0));
        assertEquals("badSetName", SetRules.newSet("Ops Team", false, false, false, "d", 1, true, false, true, 0));
        assertEquals("badSetName", SetRules.newSet("controller", false, false, false, "d", 1, true, false, true, 0));
        assertEquals("setNeedsDescription", SetRules.newSet("ops", false, false, false, " ", 1, true, false, true, 0));
        assertEquals("setNeedsPermission", SetRules.newSet("ops", false, false, false, "d", 0, true, false, true, 0));
        assertEquals("setNeedsPerson", SetRules.newSet("ops", false, false, false, "d", 1, false, false, false, 0));
        assertEquals("setFirstPersonController", SetRules.newSet("ops", false, false, false, "d", 1, true, true, true, 0));
        assertEquals("setPersonNotActive", SetRules.newSet("ops", false, false, false, "d", 1, true, false, false, 0));
        assertEquals("tooManySets", SetRules.newSet("ops", false, false, false, "d", 1, true, false, true, SetRules.MAX_SETS));
        assertNull(SetRules.newSet("ops", false, false, false, "d", 1, true, false, true, SetRules.MAX_SETS - 1));
    }

    @Test
    void setsAndPermissionsShareOneNamespace() {
        assertEquals("setNameTaken", SetRules.name("release", true, false, false));
        assertEquals("setNameIsPermission", SetRules.name("release", false, true, false));
        assertNull(SetRules.name("release", false, true, true), "the permission's own set may have its name");
        assertNull(SetRules.name("release-team", false, false, false));
    }

    @Test
    void descriptionsArePlainText() {
        assertNull(SetRules.description("", false));
        assertEquals("setNeedsDescription", SetRules.description("", true));
        assertEquals("badDescription", SetRules.description("<b>bold</b>", false));
        assertEquals("badDescription", SetRules.description("x".repeat(SetRules.MAX_DESCRIPTION + 1), false));
        assertNull(SetRules.description("Read the plan at plan.sustenaut.eu", true));
    }

    @Test
    void aNewPermissionLandsInASet() {
        assertEquals("permissionNeedsSet", SetRules.newPermission(0, false, false));
        assertNull(SetRules.newPermission(0, true, false));
        assertNull(SetRules.newPermission(0, false, true), "a set with its name takes it");
        assertNull(SetRules.newPermission(2, false, false));
    }

    @Test
    void warnings() {
        assertEquals(SetRules.Warning.NOBODY, SetRules.warning(0, 0, false));
        assertEquals(SetRules.Warning.ONLY_CONTROLLER, SetRules.warning(0, 0, true), "made with nobody: amber");
        assertEquals(SetRules.Warning.ONLY_CONTROLLER, SetRules.warning(1, 0, false));
        assertNull(SetRules.warning(2, 1, false));
        assertNull(SetRules.warning(1, 1, true));
    }

    @Test
    void theMoveJoinsOnlyASetThatGivesNothingNew() {
        assertTrue(SetRules.grantsNothingNew(List.of("sustenaut.eu/plan"), List.of("sustenaut.eu/plan", "sustenaut.eu/pub")));
        assertFalse(SetRules.grantsNothingNew(List.of("sustenaut.eu/plan", "sustenaut.eu/release"), List.of("sustenaut.eu/plan")));
    }
}
