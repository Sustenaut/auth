Feature: A person's token from their own machine, for one of our services
  The team realm's own public clients sign a person in on their machine (the code flow with PKCE
  to a loopback address, or the device flow) for a five-minute token for one service. Their
  access claim is a choice of the person's roles on sustenaut.eu's client, never the word
  controller: storage-cli's the storage- roles alone, for storage; convergence-cli's every role,
  for the convergence engine, where a member of a gate's group reads that gate.

  These run against the local compose stack (tests/stack/).

  Background:
    Given the team realm starts clean, with the permissions "opportunity, docs-reviewers, storage-docs-review"
    And the set "opportunity" holds "opportunity" with "anna"
    And the set "docs-reviewers" holds "docs-reviewers, storage-docs-review" with "bob"

  Scenario: A token for the engine carries every permission the person holds
    When "bob" signs in on their machine with "convergence-cli"
    Then the token is for "https://convergence.sustenaut.eu" from "convergence-cli"
    And its access claim is "docs-reviewers, storage-docs-review"

  Scenario: A token for storage, for the same person, still carries the storage permissions alone
    When "bob" signs in on their machine with "storage-cli"
    Then the token is for "storage.sustenaut.eu" from "storage-cli"
    And its access claim is "storage-docs-review"

  Scenario: A controller's token for the engine carries every permission, and not the word controller
    When "controller" signs in on their machine with "convergence-cli"
    Then its access claim is "docs-reviewers, opportunity, storage-docs-review"

  Scenario: A permission taken away is gone from the engine's token at the next refresh
    When "bob" signs in on their machine with "convergence-cli"
    And "bob" leaves the set "docs-reviewers"
    And the token is refreshed
    Then its access claim is empty

  Scenario: Signing in to the console gives it every permission the person holds
    When "bob" signs in to the console
    Then the token is for "https://convergence.sustenaut.eu" from "console"
    And its access claim is "docs-reviewers, storage-docs-review"
    And the console's sign-in proxy reads "docs-reviewers, storage-docs-review" from the ID token

  Scenario: The console asks for the engine's token by its scope
    When "bob" signs in to the console, asking for "for-convergence"
    Then the token is for "https://convergence.sustenaut.eu" from "console"

  Scenario: The console trades a person's token for one that observability takes
    When "bob" signs in to the console, asking for "for-convergence"
    And the console trades the token for one with "for-observability"
    Then the traded token is for "https://convergence.sustenaut.eu, https://observability.sustenaut.eu", and ends when the first does
    And its access claim is "docs-reviewers, storage-docs-review"

  Scenario: Nobody trades the console's token without its secret
    When "bob" signs in to the console
    Then the token can't be traded without the console's secret

  Scenario: A token of someone who signed out can't be traded
    When "bob" signs in to the console
    And the console's sign-in proxy signs them out with their ID token
    Then the token can't be traded any more

  Scenario: Signing out of the console ends the person's session, with no browser involved
    When "bob" signs in to the console
    And the console's sign-in proxy signs them out with their ID token
    Then the console can refresh the token no more
