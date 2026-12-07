Feature: The access block, exported from the team realm as it stands
  scripts/access_export.py reads the snapshot export-access.sh takes through the admin API and
  writes release-state's access block (version 1): the controllers, each set with its
  description and permissions, and each person whose account is on, by address in lower case,
  with their sets. What it does not keep, or what a person should look at, is a NOTE: or ODD:
  line on stderr. Each scenario's realm has the client example.eu, with the permissions
  docs-reviewers, data and example-review.

  Background:
    Given a realm whose client "example.eu" has the permissions "docs-reviewers, data, example-review"

  Scenario: Sets, people and controllers become the block, a hand-made permission kept as org config
    Given the set "docs-reviewers" described "Sign off docs" holds "docs-reviewers, example-review"
    And the set "data" holds "data"
    And "example-review" was made by hand on the page
    And "Anna@Example.org" is in the sets "data, docs-reviewers"
    And "bob@example.org" is in no set
    And "owner@example.eu" is a controller in the sets "data"
    When the export runs
    Then the block is:
      """
      {"access": {"version": 1,
                  "controllers": ["owner@example.eu"],
                  "sets": {"data": {"permissions": ["example.eu/data"]},
                           "docs-reviewers": {"description": "Sign off docs",
                                              "permissions": ["example.eu/docs-reviewers", "example.eu/example-review"]}},
                  "people": {"anna@example.org": {"sets": ["data", "docs-reviewers"]},
                             "bob@example.org": {"sets": []}}}}
      """
    And it notes "NOTE: example.eu/example-review was made by hand on the page; kept as org config in docs-reviewers until a need declares it"
    And it notes "NOTE: owner@example.eu is a controller, so in no set: data dropped"
    And it notes "1 controller(s), 2 set(s), 2 people; 2 note(s), 0 odd"

  Scenario: What the block does not keep is said
    Given the set "data" holds "data"
    And the set "empty" holds ""
    And the set "Ops Team" holds "docs-reviewers"
    And the subgroup "data/inner" holds ""
    And "owner@example.eu" is a controller in the sets ""
    And "gone@example.org" is switched off, in the sets "data"
    And "direct@example.org" holds "example-review" directly
    And an account with no address
    When the export runs
    Then the block's people are "direct@example.org"
    And the block's sets are "Ops Team, data"
    And it notes "NOTE: the set empty holds no permission and has no description: left out"
    And it notes "ODD: the set Ops Team is not a lower-case name the block takes: rename it on the page, then export again"
    And it notes "ODD: data/inner is a subgroup: not kept; its people keep only the sets they are in themselves"
    And it notes "NOTE: gone@example.org is switched off: not kept"
    And it notes "ODD: direct@example.org holds example.eu/example-review directly, outside any set: the block keeps no direct grant"
    And it notes "ODD: the account nobody has no address: not kept"
    And it notes "NOTE: example.eu/example-review is in no set"

  Scenario: A realm without a controller is said, as access-check refuses its block
    Given the set "data" holds "data"
    And "anna@example.org" is in the sets "data"
    When the export runs
    Then it notes "ODD: nobody holds the role controller: access-check refuses a block without one"

  Scenario: One address with two accounts is one person, in both accounts' sets
    Given the set "data" holds "data"
    And the set "docs-reviewers" holds "docs-reviewers"
    And "anna@example.org" is in the sets "data"
    And "ANNA@example.org" is in the sets "docs-reviewers"
    And "owner@example.eu" is a controller in the sets ""
    When the export runs
    Then the block's people are "anna@example.org"
    And it notes "ODD: anna@example.org has two accounts: their sets are joined"

  Scenario: A set's description longer than the block takes is said
    Given the set "data" described with 201 characters holds "data"
    And "owner@example.eu" is a controller in the sets ""
    When the export runs
    Then it notes "ODD: the set data's description is longer than 200 characters: shorten it on the page, then export again"

  Scenario: The export script takes --preview or nothing else
    When export-access.sh runs with "--frob"
    Then the exit code is 2
    And stderr mentions "usage:"
