Feature: access-reader, the team realm's view-only client for the convergence engine
  The convergence engine's check reads the team realm every 30 minutes with access-converge.py
  --status --reader, in the cluster, as the realm's own client access-reader: a service account
  holding realm-management's view roles alone. It reads what the converger needs and can change
  nothing. These run against the local compose stack, as features/permission-sets.feature does.

  Background:
    Given the team realm starts clean, with the permissions "opportunity, docs-reviewers"
    And the set "opportunity" holds "opportunity" with "anna"

  Scenario: The reader reads the realm's access through the public address
    When access-converge.py reads the realm as access-reader
    Then it read the set "opportunity" holding "opportunity" with "anna"
    And it read the permissions "docs-reviewers, opportunity"

  Scenario Outline: The reader's token changes nothing in the realm
    When access-reader tries to <change>
    Then Keycloak refuses it with 403

    Examples:
      | change                          |
      | make the set "made-by-reader"   |
      | take "anna" out of "opportunity" |
