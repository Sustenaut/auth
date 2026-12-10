Feature: This branch's Keycloak takes over the database main's left behind
  A Keycloak bump, a new plugin commit or a change to our providers reaches production as a new
  image started on the database the running one used, which it migrates as it starts; the realm
  job then applies the realms again. auth-proofs' other jobs start every image on an empty
  database, so they never see that migration. Here main's images run first and main's proofs fill
  their database; people hold what they would hold on the day (a wallet's member credential, a
  passkey, a browser session, an offline token); then this branch's image starts on the same
  database. Nothing that was there may change or vanish, and what people hold must still work.
  Afterwards the proofs run again on the upgraded stack (auth-proofs.yml, job upgrade).

  These run against the local compose stack (tests/upgrade/), started from main's tree.

  Scenario: Everything people and apps hold survives the upgrade
    Given the stack runs main's Keycloak, with main's proofs run on it
    And a wallet holds a member credential for a new account in the sustenaut realm
    And a team member has set up a passkey on their phone, and signed in with it
    And the team member holds an offline token from "storage-cli"
    And what the realms hold is recorded
    When Keycloak is replaced by this branch's image on the same database
    Then the server runs this branch's Keycloak version, and the database was migrated to it
    And Keycloak started without errors
    And nothing that was recorded changed or vanished
    When the realm job applies this branch's realms
    Then the team member's browser is still signed in
    And the team member signs in with their passkey, to the same account
    And the offline token still refreshes, for the same account
    And the wallet signs in with its member credential, to the same account
    And the tokens issued before the upgrade still verify against the realms' keys
