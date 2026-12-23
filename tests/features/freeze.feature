Feature: The admin freeze closes auth to changes and opens it again
  dev/freeze.py runs in a Job in namespace auth while auth is being updated (two-slot deploy,
  step 2). It flags every realm (the extension's own writes refuse: Freeze.java), points the admin
  tunnel's Service at no pod, and puts the frozen form of NetworkPolicy keycloak on, in that
  order; unfreeze undoes them, the network first. Here Keycloak and the API server are stand-ins
  holding the realms sustenaut, family and team, Service keycloak-admin and NetworkPolicy keycloak
  in its open form.

  Scenario: Freezing flags every realm, closes the tunnel, then the network
    When auth is frozen until "2026-12-21T13:45:00Z"
    Then it says "step: realms done", "step: tunnel done", "step: network done" and "verdict: frozen until 2026-12-21T13:45:00Z"
    And every realm has sustenaut.frozen "2026-12-21T13:45:00Z"
    And Service keycloak-admin selects no pod
    And NetworkPolicy keycloak is in its frozen form

  Scenario: A step that fails undoes the ones before it, last first
    Given the API server refuses to change NetworkPolicy keycloak
    When auth is frozen until "2026-12-21T13:45:00Z"
    Then it says "step: network failed", "undo: tunnel done", "undo: realms done" and "verdict: not frozen"
    And it exits 1
    And no realm has sustenaut.frozen
    And Service keycloak-admin selects the Keycloak pods
    And NetworkPolicy keycloak is in its open form

  Scenario: Unfreezing opens the network first and can run again
    Given auth is frozen until "2026-12-21T13:45:00Z"
    When auth is unfrozen
    And auth is unfrozen
    Then it says "step: network done", "step: tunnel done", "step: realms done" and "verdict: unfrozen"
    And no realm has sustenaut.frozen
    And Service keycloak-admin selects the Keycloak pods
    And NetworkPolicy keycloak is in its open form

  Scenario: Unfreezing waits for the opened network to reach Keycloak
    Given auth is frozen until "2026-12-21T13:45:00Z"
    And Keycloak can't be reached for the first 2 tries
    When auth is unfrozen
    Then it says "step: tunnel done", "wait: keycloak not reached (connection refused), trying again in 5 s" and "step: realms done"
    And it waited 5 seconds 2 times
    And no realm has sustenaut.frozen

  Scenario: Unfreezing gives up when Keycloak stays out of reach
    Given auth is frozen until "2026-12-21T13:45:00Z"
    And Keycloak can't be reached for the first 12 tries
    When auth is unfrozen
    Then it says "step failed: connection refused" and "verdict: still frozen in part: run unfreeze again"
    And it exits 1
    And it waited 5 seconds 11 times

  Scenario: A Keycloak that keeps a removed attribute gets it blanked, and says so
    Given auth is frozen until "2026-12-21T13:45:00Z"
    And Keycloak keeps realm attributes left out of a write
    When auth is unfrozen
    Then it says "step: realms done (blanked in sustenaut, family, team (Keycloak kept the key))" and "verdict: unfrozen"
    And every realm has sustenaut.frozen blank, which the extension reads as not frozen

  Scenario: A window opens the admin tunnel alone, and closes it again
    Given Service keycloak-admin selects no pod
    When a window is opened
    Then it says "step: tunnel done" and "verdict: open"
    And Service keycloak-admin selects the Keycloak pods
    And no realm has sustenaut.frozen
    And NetworkPolicy keycloak is in its open form
    When the window is closed
    Then it says "step: tunnel done" and "verdict: closed"
    And Service keycloak-admin selects no pod

  Scenario: A window the API server refuses says so
    Given the API server refuses to change Service keycloak-admin
    When a window is opened
    Then it says "step: tunnel failed" and "verdict: not opened"
    And it exits 1

  Scenario: The frozen form admits HTTP only from Traefik and the freeze's own pods
    When the two forms of NetworkPolicy keycloak are read
    Then the frozen form admits port 8080 only from Traefik in kube-system and pods labelled sustenaut/role freezer
    And both forms admit port 9000 from anywhere
    And both forms admit ports 7800 and 57800 only from Keycloak's pods
