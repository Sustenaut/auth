Feature: Step 2's recorder compares two records without showing what they hold
  tests/upgrade/recorder.py compares what Keycloak held before an upgrade with what it holds
  after, on a restored copy of the real database (step 2). It names where something vanished or
  changed, by path and ids, and never a value, a username or an address: the copy holds real
  people. Each scenario's first record has the realm family with the user u-1 (liis@example.org),
  the client example.net (k-1) with a secret, and the realm attribute sustenaut.access.registrant.

  Background:
    Given a record of the realm "family"

  Scenario: Nothing vanished or changed, and something new is fine
    Given the second record is the same with a new realm setting "newDefault"
    When the records are compared
    Then the comparison passes, saying "nothing vanished or changed"

  Scenario: A changed address shows where, never the address
    Given in the second record the user "u-1" has the email "liis.kask@example.org"
    When the records are compared
    Then the comparison fails, naming ".family.users[id=u-1].email: <redacted> -> <redacted>"
    And nothing it printed holds an address

  Scenario: A vanished client is named by its id
    Given in the second record the client "example.net" is gone
    When the records are compared
    Then the comparison fails, naming ".family.clients[id=k-1]: gone"

  Scenario: A rewritten attribute holding an address shows no value
    Given in the second record the realm attribute "sustenaut.access.registrant" is "someone@example.org"
    When the records are compared
    Then the comparison fails, naming ".family.settings.attributes.sustenaut.access.registrant: <redacted> -> <redacted>"
    And nothing it printed holds an address

  Scenario: The upgrade scenario's own comparison shows values, never a secret
    Given in the second record the client "example.net" has a new secret
    And in the second record the realm setting "displayName" is "Family"
    When the records are compared as the upgrade scenario compares them
    Then it names ".family.clients[id=k-1].clientSecret: <redacted> -> <redacted>"
    And it names ".family.settings.displayName: 'auth.sustenaut.eu' -> 'Family'"

  Scenario: A record it can't read is exit 2, its content never printed
    Given the second record is not JSON
    When the records are compared
    Then the comparison can't run, exit 2
