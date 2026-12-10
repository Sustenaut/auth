Feature: access-converge.py, the access converger's hands in the team realm
  pubdeploy's auth.access need runs access-converge.py on the server over the admin channel:
  --status reads the realm as the converger sees it, and a plan put in front of the script on
  its standard input applies changes. These scenarios run it against a stand-in admin API
  (KEYCLOAK_ADMIN_URL), whose realm has the client example.eu with the permissions data and
  docs-reviewers, the set data holding data, and the accounts anna@example.org (in data),
  owner@example.eu and boss@example.eu (controllers), gone@example.org (switched off) and
  founder@example.org (the realm's registrant; owner@example.eu is example.eu's, but is
  controller), left@example.org (switched off and stamped removed by Remove person, a passkey
  kept) and waiting@example.org (invited, not signed up yet).

  Background:
    Given the stand-in realm

  Scenario: --status reads roles, sets and people, and changes nothing
    When access-converge.py runs with "--status --client example.eu"
    Then it succeeds
    And the status's roles are "data, docs-reviewers"
    And the status's set "data" holds "data" with the members "anna@example.org"
    And the status says "owner@example.eu" is controller
    And the status says "gone@example.org" is switched off
    And the status says "waiting@example.org" is invited
    And the status says "anna@example.org" is not invited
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

  Scenario: Remove person takes the account out of everything, signs it out and switches it off
    When access-converge.py removes "anna@example.org" as asked by "owner@example.eu"
    Then it succeeds
    And it prints "took anna@example.org out of the set data"
    And it prints "took anna@example.org's roles on example.eu"
    And it prints "switched anna@example.org off and stamped it removed (asked by owner@example.eu)"
    And the stand-in's "anna@example.org" is in no set, holds no role and was signed out
    And the stand-in's "anna@example.org" is switched off and stamped removed

  Scenario: Remove person takes a controller's role too, even a domain's registrant
    When access-converge.py removes "owner@example.eu" as asked by "boss@example.eu"
    Then it succeeds
    And it prints "took owner@example.eu's controller role"
    And the stand-in's "owner@example.eu" is in no set, holds no role and was signed out

  Scenario: An address with no account is nothing to remove
    When access-converge.py removes "nobody@example.org" as asked by "owner@example.eu"
    Then it succeeds
    And it prints "nobody@example.org has no account: nothing to remove"
    And the admin API was only read

  Scenario Outline: What Remove person never does
    When access-converge.py runs with "<args>"
    Then it fails
    And it says "<said>"
    And the admin API was only read

    Examples:
      | args                                                                  | said                                   |
      | --remove owner@example.eu --by owner@example.eu                       | nobody removes themselves              |
      | --remove owner@example.eu --by anna@example.org                       | anna@example.org is not an enabled controller |
      | --remove anna@example.org --by gone@example.org                       | gone@example.org is not an enabled controller |
      | --remove founder@example.org --by owner@example.eu                    | founder@example.org is a registrant    |
      | --remove anna@example.org --by owner@example.eu --reader              | the reader reads only                  |
      | --remove anna@example.org --by owner@example.eu --status              | --remove runs alone                    |
      | --remove anna@example.org                                             | --remove needs the address removed     |

  Scenario: Put back switches a removed account on again, unstamped, in no set, with a new invitation
    When access-converge.py puts back "left@example.org" as asked by "owner@example.eu"
    Then it succeeds
    And it prints "switched left@example.org on again and took the removed stamp away (asked by owner@example.eu)"
    And it prints "sent left@example.org a new invitation"
    And the stand-in's "left@example.org" is switched on, not stamped, and in no set
    And the stand-in sent one invitation, to "left@example.org"

  Scenario: Resend invitation sends it again
    When access-converge.py resends "waiting@example.org"'s invitation as asked by "owner@example.eu"
    Then it succeeds
    And it prints "sent waiting@example.org the invitation again (asked by owner@example.eu"
    And the stand-in sent one invitation, to "waiting@example.org"

  Scenario Outline: What Put back and Resend invitation never do
    When access-converge.py runs with "<args>"
    Then it fails
    And it says "<said>"
    And the admin API was only read

    Examples:
      | args                                                                  | said                                          |
      | --restore left@example.org --by anna@example.org                      | anna@example.org is not an enabled controller |
      | --restore owner@example.eu --by owner@example.eu                      | nobody restores themselves                    |
      | --restore gone@example.org --by owner@example.eu                      | was not removed by Remove person              |
      | --restore anna@example.org --by owner@example.eu                      | was not removed by Remove person              |
      | --restore nobody@example.org --by owner@example.eu                    | invite them as someone new                    |
      | --restore left@example.org                                            | --restore needs the address and --by          |
      | --restore left@example.org --by owner@example.eu --reader             | the reader reads only                         |
      | --restore left@example.org --by owner@example.eu --remove anna@example.org | --remove runs alone                      |
      | --resend left@example.org --by owner@example.eu                       | switched off or removed: put them back first  |
      | --resend gone@example.org --by owner@example.eu                       | switched off or removed: put them back first  |
      | --resend nobody@example.org --by owner@example.eu                     | nobody@example.org has no account             |
      | --resend anna@example.org --by gone@example.org                       | gone@example.org is not an enabled controller |
      | --resend anna@example.org --by owner@example.eu --status              | --resend runs alone                           |
