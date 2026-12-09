Feature: Team access by permission sets
  The access page at /realms/team/access gives people permissions only through permission sets:
  top-level Keycloak groups in the team realm holding client roles of the domains' clients. Every
  permission stays in at least one set and every set keeps one person other than the controller;
  the extension refuses anything else inside the change's own transaction and the page names why.
  On start, Keycloak moves direct grants into sets, changing nobody's access.

  These run against the local compose stack (README "Run it"), as the controller signed in to the
  page. Each scenario starts from sustenaut.eu's client holding the permissions opportunity,
  release and plan; anna and bob are active members, carl is invited, and the controller holds
  the controller role. People are named by the part of their address before the @.

  Background:
    Given the team realm starts clean, with the permissions "opportunity, release, plan"
    And the set "opportunity" holds "opportunity" with "anna"
    And the set "ops" holds "release, plan" with "anna, bob"

  # The three tabs

  Scenario: The page opens on the users tab, and each tab has its own address
    When the controller opens "/access"
    Then the page shows the users tab
    And the row of "anna" shows the sets "ops, opportunity"
    And the row of "controller" shows the controller badge
    When the controller opens "/access/permissions"
    Then the permission "release" shows the sets "ops" and the source "its registration"
    When the controller opens "/access/sets"
    Then the card of "ops" shows the permissions "plan, release" and the people "anna, bob"

  Scenario: Someone without the controller role is refused every tab
    When "bob" opens "/access/sets"
    Then the answer is 403 and shows nothing of the sets

  Scenario: The page no longer grants roles directly
    When the controller posts to "grant" for "carl" with "sustenaut.eu/release"
    Then the answer is 404 or 405
    And "carl" holds nothing directly

  # People in sets

  Scenario: Someone joins a set and leaves it again
    When the controller adds "carl" to the set "ops"
    Then the page says "Added to the set"
    And "carl" has the permissions "plan, release"
    When the controller takes "carl" out of the set "ops"
    Then the page says "Taken out of the set"
    And "carl" has no permissions

  Scenario: The last person other than the controller stays in a set
    When the controller takes "anna" out of the set "opportunity"
    Then the page says "the set's last person other than the controller"
    And "anna" is in the set "opportunity"

  Scenario: The controller leaving a set never counts against that rule
    Given "controller" is in the set "opportunity"
    When the controller takes "controller" out of the set "opportunity"
    Then the page says "Taken out of the set"

  Scenario: Invite someone with sets ticked
    When the controller invites "dana" with the sets "ops"
    Then the page says "The invitation is on its way"
    And "dana" is in the set "ops"
    And "dana" holds nothing directly

  Scenario: Remove person always works, and a set it empties shows red on every tab
    When the controller removes "anna"
    Then the page says "Removed: out of every set"
    And "anna" is switched off and in no set
    And every tab warns that the set "opportunity" has nobody

  # Permissions in sets

  Scenario: A permission stays in at least one set
    When the controller takes the permission "release" out of the set "ops"
    Then the page says "it is the permission's last set"
    And the set "ops" holds "plan, release"

  Scenario: A permission in two sets can leave one
    Given the set "releasers" holds "release" with "bob"
    When the controller takes the permission "release" out of the set "ops"
    Then the page says "The permission is out of that set"
    And "anna" has the permissions "opportunity, plan"
    And "bob" has the permissions "plan, release"

  Scenario: A new permission gets its own set, amber until someone joins
    When the controller adds the permission "notebooks" described "Read the notebooks" with its own set
    Then the page says "The permission is added"
    And the set "notebooks" holds "notebooks" with nobody
    And the permission "notebooks" is described "Read the notebooks" from "by hand"
    And every tab warns that the set "notebooks" has only the controller
    When the controller adds "bob" to the set "notebooks"
    Then no tab warns about the set "notebooks"

  Scenario: A new permission with no set at all is refused
    When the controller adds the permission "notebooks" described "Read" with no set
    Then the page says "a permission needs a set"
    And there is no permission "notebooks"

  Scenario: A new permission whose name names a set joins that set
    Given the set "pub" holds "plan" with "bob"
    When the controller adds the permission "pub" described "Read pub" with no set
    Then the page says "The permission is added"
    And the set "pub" holds "plan, pub"

  Scenario: A description is edited on the page, unless code declares it
    When the controller describes the permission "plan" as "Read the plan"
    Then the page says "The description is saved"
    And the permission "plan" is described "Read the plan" from "its registration"
    Given sustenaut.eu declares "plan" described "The business plan" as a need
    When the controller describes the permission "plan" as "Something else"
    Then the page says "its need declares this description in code"
    And the permission "plan" is described "The business plan" from "its need"

  Scenario: A registration's new role joins the set of its name, made if missing
    When sustenaut.eu declares "estimate" described "Read the estimates"
    Then the set "estimate" holds "estimate" with nobody
    And the permission "estimate" is described "Read the estimates" from "its registration"

  # Sets

  Scenario: A new set
    When the controller makes the set "readers" described "Read things" with "plan" and first "carl"
    Then the page says "The set is made"
    And the set "readers" holds "plan" with "carl"
    And "carl" has the permissions "plan"

  Scenario Outline: A new set needs a name, a description, a permission and a first person other than the controller
    When the controller makes the set "<name>" described "<description>" with "<permissions>" and first "<first>"
    Then the page says "<reason>"
    And there are 2 sets

    Examples:
      | name     | description | permissions | first      | reason                                       |
      |          | Read things | plan        | carl       | A set needs a name                           |
      | readers  |             | plan        | carl       | A set needs a description                    |
      | readers  | Read things |             | carl       | A set needs at least one permission          |
      | readers  | Read things | plan        |            | A set needs a first person                   |
      | readers  | Read things | plan        | controller | The first person cannot be the controller    |
      | ops      | Read things | plan        | carl       | Another set has that name                    |
      | release  | Read things | plan        | carl       | only a set holding that permission may take it |

  Scenario: A new set may take a permission's name when it holds that permission
    When the controller makes the set "release" described "Release" with "release" and first "carl"
    Then the page says "The set is made"

  Scenario: At most 100 sets
    Given there are 100 sets
    When the controller makes the set "readers" described "Read things" with "plan" and first "carl"
    Then the page says "there are 100 sets already"

  Scenario: A set is renamed and described
    When the controller renames the set "ops" to "operations" described "Run the services"
    Then the page says "The set is saved"
    And the set "operations" holds "plan, release" with "anna, bob"

  Scenario: A set holding a permission no other set holds is not deleted
    When the controller deletes the set "ops"
    Then the page says "holds a permission that is in no other set"
    And there are 2 sets

  Scenario: A set whose permissions are elsewhere too is deleted
    Given the set "releasers" holds "release, plan" with "bob"
    When the controller deletes the set "ops"
    Then the page says "The set is deleted"
    And "anna" has the permissions "opportunity"
    And "bob" has the permissions "plan, release"

  # Warnings with a fix

  Scenario: A direct grant shows as a warning, and its button moves it into the set of its name
    Given "carl" holds "plan" directly
    Then every tab warns that "carl" holds "plan" directly
    When the controller moves the direct grant of "plan" to "carl" into its set
    Then the page says "Moved into the set of its name"
    And "carl" holds nothing directly
    And "carl" is in the set "plan"
    And "carl" has the permissions "plan"

  Scenario: A subgroup shows as a warning, and its button makes it a set of its own
    Given the set "ops" has a subgroup "night" holding "opportunity" with "carl"
    Then every tab warns about the subgroup "ops/night"
    When the controller moves the subgroup "ops/night"
    Then the page says "The subgroup is a set of its own now"
    And "carl" has the permissions "opportunity, plan, release"
    And "carl" is in the set "ops"
    And "carl" is in the set "night"

  # The one-time move on start

  Scenario: On start, direct grants move into sets and nobody's access changes
    Given the team realm starts clean, with the permissions "opportunity, release, plan, doc-reviewers"
    And "anna" holds "opportunity, release" directly
    And "bob" holds "plan" directly
    And "anna" and the controller have signed in to sustenaut.eu
    And the access hash and claims are noted
    When Keycloak starts again
    Then the set "opportunity" holds "opportunity" with "anna"
    And the set "release" holds "release" with "anna"
    And the set "plan" holds "plan" with "bob"
    And the set "doc-reviewers" holds "doc-reviewers" with nobody
    And the set "release" is described "See release.sustenaut.eu, the repo and release overview"
    And the permission "doc-reviewers" is described "Sign off docs on the engine's approvals page" from "by hand"
    And nobody holds anything directly
    And the access hash and claims are as noted
    And the history of "anna" says "joined the set release (moved from a direct grant)"
    When Keycloak starts again
    Then the realm is as it was after the first start
    And the access hash and claims are as noted

  Scenario: The move never widens a set that already has people
    Given the team realm starts clean, with the permissions "opportunity, release"
    And the set "release" holds "opportunity" with "bob"
    And "anna" holds "release" directly
    When Keycloak starts again
    Then "bob" has the permissions "opportunity"
    And "anna" has the permissions "release"
    And every tab warns that the permission "release" is in no set
    And every tab warns that "anna" holds "release" directly

  Scenario: The move puts a permission into an empty set of its name, which then waits amber
    Given the team realm starts clean, with the permissions "opportunity, release"
    And the set "opportunity" holds "opportunity" with "anna"
    And an empty set "release"
    When Keycloak starts again
    Then the set "release" holds "release" with nobody
    And every tab warns that the set "release" has only the controller

  Scenario: The move stops a set with people waiting, so emptying it later shows red
    Given the team realm starts clean, with the permissions "opportunity, release"
    And the set "opportunity" holds "opportunity" with "anna"
    And the set "release" holds "release" with "bob", marked waiting
    When Keycloak starts again
    Then the set "release" is not waiting
    When the controller removes "bob"
    Then every tab warns that the set "release" has nobody

  Scenario: A direct grant's button makes no set past the 100-set limit
    Given "carl" holds "release" directly
    And there are 100 sets
    When the controller moves the direct grant of "release" to "carl" into its set
    Then the page says "there are 100 sets already"
    And "carl" holds "release" directly

  # The read-only preview of the move, run against the live realm before the release

  Scenario: The preview says beforehand what the move then does, and changes nothing
    Given the team realm starts clean, with the permissions "opportunity, release, plan, doc-reviewers"
    And an empty set "plan"
    And "anna" holds "opportunity, release" directly
    And "bob" holds "plan" directly
    When the preview runs
    Then the preview changed nothing
    And the preview prints "make the set release: "See release.sustenaut.eu, the repo and release overview""
    And the preview prints "anna.team@example.org joins the set release"
    And the preview prints "drop anna.team@example.org's direct grant of sustenaut.eu/release"
    And the preview prints "ODD: the empty set plan is there already: it takes sustenaut.eu/plan and waits (amber)"
    And the preview prints "ODD: the group plan is there already"
    And the preview prints "source of sustenaut.eu/doc-reviewers: page"
    And the preview prints "make the set doc-reviewers: "Sign off docs on the engine's approvals page""
    When Keycloak starts again
    Then the realm is as the preview said

  Scenario: The preview names the odd data the move would leave alone
    Given the team realm starts clean, with the permissions "opportunity, release"
    And the set "release" holds "opportunity" with "bob"
    And the set "release" has a subgroup "night" holding "opportunity" with "carl"
    And "anna" holds "release" directly
    When the preview runs
    Then the preview prints "ODD: sustenaut.eu/release stays in no set: the set release has people (bob.team@example.org), who would gain it"
    And the preview prints "ODD: keep anna.team@example.org's direct grant of sustenaut.eu/release: no set release holds it"
    And the preview prints "ODD: release/night is a subgroup"
    When Keycloak starts again
    Then the realm is as the preview said

  Scenario: Warnings fold under one count per kind, the red ones open
    Given "carl" holds "plan" directly
    And an empty set "estimate"
    When the controller opens "/access/users"
    Then the warnings say "1 set has nobody in it", open
    And the warnings say "1 permission is held directly, not through a set", folded
