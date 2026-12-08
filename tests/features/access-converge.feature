Feature: access-converge.py, the access converger's hands in the team realm
  pubdeploy's auth.access need runs access-converge.py on the server over the admin channel:
  --status reads the realm as the converger sees it, and a plan put in front of the script on
  its standard input applies changes. These scenarios run it against a stand-in admin API
  (KEYCLOAK_ADMIN_URL), whose realm has the client example.eu with the permissions data and
  docs-reviewers, the set data holding data, and the accounts anna@example.org (in data),
  owner@example.eu (controller) and gone@example.org (switched off).

  Background:
    Given the stand-in realm

  Scenario: --status reads roles, sets and people, and changes nothing
    When access-converge.py runs with "--status --client example.eu"
    Then it succeeds
    And the status's roles are "data, docs-reviewers"
    And the status's set "data" holds "data" with the members "anna@example.org"
    And the status says "owner@example.eu" is controller
    And the status says "gone@example.org" is switched off
    And the admin API was only read

  Scenario: --status --reader reads the realm as its view-only client
    When access-converge.py runs with "--status --reader --client example.eu"
    Then it succeeds
    And it signed in as "access-reader at team"
    And the status's roles are "data, docs-reviewers"
    And the admin API was only read

  Scenario: A plan given with --reader is refused before anyone signs in
    When access-converge.py runs with "--reader" and the plan:
      """
      {"realm": "team", "client": "example.eu", "operations": [{"op": "leave", "set": "data", "email": "anna@example.org"}]}
      """
    Then it fails
    And it says "the reader reads only"
    And it never signed in
    And the admin API was only read

  Scenario: A plan's operations are applied, one line each
    When access-converge.py applies the plan:
      """
      {"realm": "team", "client": "example.eu", "operations": [
        {"op": "create-set", "set": "docs-reviewers", "description": "Sign off docs"},
        {"op": "grant", "set": "docs-reviewers", "role": "docs-reviewers"},
        {"op": "join", "set": "docs-reviewers", "email": "anna@example.org"},
        {"op": "leave", "set": "data", "email": "anna@example.org"},
        {"op": "role-description", "role": "data", "description": "Explore the datasets"}]}
      """
    Then it succeeds
    And it prints "made the set docs-reviewers"
    And it prints "put docs-reviewers in the set docs-reviewers"
    And it prints "put anna@example.org in the set docs-reviewers"
    And it prints "took anna@example.org out of the set data"
    And the stand-in's set "docs-reviewers" holds "docs-reviewers" with the members "anna@example.org"
    And the stand-in's set "data" has no members

  Scenario: The plan never shows on the command line
    When access-converge.py applies the plan:
      """
      {"realm": "team", "client": "example.eu", "operations": [{"op": "grant", "set": "data", "role": "docs-reviewers"}]}
      """
    Then it succeeds
    And its command line held no part of the plan

  Scenario Outline: What the converger never does, whatever the plan says
    When access-converge.py applies the plan:
      """
      {"realm": "team", "client": "example.eu", "operations": [<operation>]}
      """
    Then it fails
    And it says "<said>"
    And the admin API was only read

    Examples:
      | operation                                                    | said                                         |
      | {"op": "grant", "set": "data", "role": "controller"}         | the converger never touches it               |
      | {"op": "join", "set": "data", "email": "gone@example.org"}   | switched off or removed: off-limits          |
      | {"op": "invite", "email": "anna@example.org"}                | has an account already                       |
      | {"op": "join", "set": "data", "email": "nobody@example.org"} | nobody@example.org has no account            |
      | {"op": "rename", "set": "data"}                              | 'rename' is not an operation                 |
      | {"op": "create-set", "set": "data"}                          | create-set needs description                 |

  Scenario: A new person gets an account and the invitation
    When access-converge.py applies the plan:
      """
      {"realm": "team", "client": "example.eu", "operations": [{"op": "invite", "email": "new@example.org"}]}
      """
    Then it succeeds
    And it prints "made the account of new@example.org and sent the invitation"
    And the stand-in sent one invitation, to "new@example.org"
