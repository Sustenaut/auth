Feature: The slot switch's own steps move one slot's objects and judge the candidate
  dev/switch.py runs in Jobs in namespace auth during a switch (two-slot deploy, step 4), as the
  switch account. Here the API server is a stand-in holding Deployments keycloak-a and keycloak-b,
  StatefulSets postgres and postgres-b, Service keycloak serving slot a and ConfigMap slot naming
  slot a; the two Keycloaks are stand-ins that hand back records.

  Scenario: Scaling the standby's PostgreSQL up waits until it is ready
    Given StatefulSet postgres-b becomes ready after 2 looks
    When the switch scales postgres of slot b to 1
    Then it says "step: postgres-b asked for 1", "step: postgres-b has 1 ready" and "verdict: scaled postgres-b to 1"
    And StatefulSet postgres-b was asked for 1 replica through its scale subresource
    And it waited 5 seconds 2 times

  Scenario: Scaling that never gets ready fails after its wait
    Given Deployment keycloak-b never becomes ready
    When the switch scales keycloak of slot b to 1, waiting 20 seconds
    Then it says "verdict: not scaled: keycloak-b has 0 ready of 1 after 20 s"
    And it exits 1

  Scenario: Scaling down waits until no pod is left
    Given Deployment keycloak-b runs 1 pod
    When the switch scales keycloak of slot b to 0
    Then it says "verdict: scaled keycloak-b to 0"

  Scenario: The slot that serves is never scaled down
    When the switch scales postgres of slot a to 0
    Then it says "verdict: not scaled: slot a serves (Service keycloak), so postgres stays up"
    And it exits 1
    And nothing was scaled

  Scenario: Serving moves Service keycloak's selector and reads it back
    When the switch serves slot b
    Then it says "step: Service keycloak selects slot b" and "verdict: serving b"
    And Service keycloak selects app keycloak, slot b

  Scenario: A Service that reads back otherwise is not served
    Given the API server keeps Service keycloak's old selector
    When the switch serves slot b
    Then it says "verdict: not serving b"
    And it exits 1

  Scenario: Archiving names the new slot in ConfigMap slot
    When the switch archives slot b
    Then it says "verdict: archiving b"
    And ConfigMap slot names slot b

  Scenario: A refused patch says so and does nothing else
    Given the API server refuses to change ConfigMap slot
    When the switch archives slot b
    Then it says "verdict: nothing done: patch ConfigMap slot: 403"
    And it exits 1

  Scenario: The candidate holding all the serving slot holds passes
    Given both slots hold the same realms on Keycloak "26.8.2"
    When the switch judges candidate b against serving a, version "26.8.2"
    Then it says "verdict: passed"
    And it exits 0

  Scenario: Sign-ins on the serving slot during the switch are no difference
    Given both slots hold the same realms on Keycloak "26.8.2"
    And the serving slot has 3 more sessions and a passkey counter moved on
    And the candidate's realm team lacks the freeze flag
    When the switch judges candidate b against serving a, version "26.8.2"
    Then it says "verdict: passed"

  Scenario: A first sign-in and a new account after the seed pass, and the account is counted as lost
    Given both slots hold the same realms on Keycloak "26.8.2"
    And a person signed in to the serving slot for the first time after the seed
    And a wallet sign-in made an account on the serving slot after the seed
    And the candidate's realm family carries config-cli's import checksum anew
    When the switch judges candidate b against serving a, version "26.8.2", seeded at "2026-12-30T10:00:00Z"
    Then it says "lost: 1 account(s) made on the serving slot since the seed" and "verdict: passed"

  Scenario Outline: A changed role, client or group fails the switch
    Given both slots hold the same realms on Keycloak "26.8.2"
    And the candidate's <what> differs
    When the switch judges candidate b against serving a, version "26.8.2", seeded at "2026-12-30T10:00:00Z"
    Then it says "verdict: failed: 1 vanished or changed"

    Examples:
      | what           |
      | user's role    |
      | client         |
      | group          |

  Scenario: A user gone from the candidate fails, without naming the person
    Given both slots hold the same realms on Keycloak "26.8.2"
    And the candidate lacks a user of realm family
    When the switch judges candidate b against serving a, version "26.8.2"
    Then it says "verdict: failed: 1 vanished or changed"
    And nothing it says holds "liis@example.org"
    And it exits 1

  Scenario: A candidate on another version, or lacking a signing key, fails
    Given both slots hold the same realms on Keycloak "26.8.2"
    And the candidate's JWKS of realm sustenaut lacks a key id
    When the switch judges candidate b against serving a, version "26.9.0"
    Then it says "verdict: failed: the candidate runs Keycloak 26.8.2, not 26.9.0; realm sustenaut's JWKS lacks 1 key id(s) the serving slot signs with"

  Scenario: Signing keys that couldn't be read never count as all there
    Given both slots hold the same realms on Keycloak "26.8.2"
    And the serving slot's JWKS of realm team is not a key set
    When the switch judges candidate b against serving a, version "26.8.2"
    Then it says "verdict: failed: realm team's JWKS on the serving slot could not be read"

  Scenario: A realm that has signed nothing yet has no key to lose
    Given both slots hold the same realms on Keycloak "26.8.2"
    And both slots' JWKS of realm team hold no key
    When the switch judges candidate b against serving a, version "26.8.2"
    Then it says "verdict: passed"
