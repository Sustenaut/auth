package eu.sustenaut.auth;

import java.util.Collection;

/**
 * The rules of permission sets (PermissionSets), as plain decisions on counts and names, so they
 * can be tested without Keycloak. Each check answers null when the change may go ahead, or the
 * reason it may not: a key of the access page's messages (accessDone_&lt;reason&gt;), so the page
 * always names why nothing changed.
 *
 * <ul>
 *   <li>Every permission stays in at least one set.
 *   <li>Every set keeps at least one person other than a controller; only "Remove person" may
 *       leave it with nobody.
 *   <li>A new set has a name, a description, at least one permission and a first person who is not
 *       a controller; there are at most {@value #MAX_SETS}.
 *   <li>Permissions and sets share one namespace: a set may take a permission's name only when it
 *       holds that permission (it is the permission's own set).
 * </ul>
 */
final class SetRules {

    static final int MAX_SETS = 100;
    static final int MAX_DESCRIPTION = 200;

    /** What a set's people say about it, shown at the top of every tab. */
    enum Warning {
        /** Nobody at all in it (red). */
        NOBODY,
        /** Only controllers in it, or made with nobody yet: grants nobody anything (amber). */
        ONLY_CONTROLLER
    }

    private SetRules() {}

    /** A set's (or a permission's) name: as a role's, lower case with an optional :level, never "controller". */
    static boolean validName(String name) {
        return TeamAccess.validRole(name);
    }

    /** Taking a permission out of a set that is one of {@code setsHoldingIt} sets holding it. */
    static String takePermissionOut(long setsHoldingIt) {
        return setsHoldingIt <= 1 ? "permissionLastSet" : null;
    }

    /** Deleting a set: for each permission it holds, how many sets hold that permission (this one included). */
    static String deleteSet(Collection<Long> setsHoldingEachPermission) {
        return setsHoldingEachPermission.stream().anyMatch(n -> n <= 1) ? "setHoldsLastCopy" : null;
    }

    /**
     * Taking someone out of a set: whether they are a controller, and how many people other than a
     * controller the set would have left. A controller leaving never counts against the rule.
     */
    static String takePersonOut(boolean personIsController, long otherPeopleLeft) {
        return !personIsController && otherPeopleLeft == 0 ? "lastPerson" : null;
    }

    /** A description: plain text, up to {@value #MAX_DESCRIPTION} characters; empty allowed where {@code required} is false. */
    static String description(String text, boolean required) {
        String s = text == null ? "" : text.strip();
        if (s.isEmpty()) {
            return required ? "setNeedsDescription" : null;
        }
        return s.length() > MAX_DESCRIPTION || !s.matches("[^<>{}\\p{Cntrl}]+") ? "badDescription" : null;
    }

    /**
     * A name for a set, new or renamed: free (no other set has it) and, if a permission has that
     * name, only for a set that holds that permission.
     */
    static String name(String name, boolean takenBySet, boolean namesAPermission, boolean holdsThatPermission) {
        if (name == null || name.isBlank()) {
            return "setNeedsName";
        }
        if (!validName(name)) {
            return "badSetName";
        }
        if (takenBySet) {
            return "setNameTaken";
        }
        return namesAPermission && !holdsThatPermission ? "setNameIsPermission" : null;
    }

    /**
     * A new set: its name (as {@link #name}), description, how many permissions it gets, whether a
     * first person was named and whether they are a controller, and how many sets there are already.
     */
    static String newSet(String name, boolean takenBySet, boolean namesAPermission, boolean holdsThatPermission,
            String description, int permissions, boolean firstPersonGiven, boolean firstPersonIsController,
            boolean firstPersonUsable, int sets) {
        if (sets >= MAX_SETS) {
            return "tooManySets";
        }
        String why = name(name, takenBySet, namesAPermission, holdsThatPermission);
        if (why == null) why = description(description, true);
        if (why == null && permissions < 1) why = "setNeedsPermission";
        if (why == null && !firstPersonGiven) why = "setNeedsPerson";
        if (why == null && firstPersonIsController) why = "setFirstPersonController";
        if (why == null && !firstPersonUsable) why = "setPersonNotActive";
        return why;
    }

    /** A new permission must end up in at least one set: chosen ones, its own, or the set of its name. */
    static String newPermission(int chosenSets, boolean ownSet, boolean aSetHasItsName) {
        return chosenSets == 0 && !ownSet && !aSetHasItsName ? "permissionNeedsSet" : null;
    }

    /**
     * A set's warning from its members: how many there are, how many of them are people other than
     * a controller (switched on), and whether it was made with nobody and has had nobody since.
     */
    static Warning warning(long members, long people, boolean waiting) {
        if (people > 0) {
            return null;
        }
        return members == 0 && !waiting ? Warning.NOBODY : Warning.ONLY_CONTROLLER;
    }

    /** Whether joining a set gives someone nothing they lack: every permission it holds, they hold already. */
    static boolean grantsNothingNew(Collection<String> setPermissions, Collection<String> held) {
        return held.containsAll(setPermissions);
    }
}
