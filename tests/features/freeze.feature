Feature: The admin freeze closes auth to changes and opens it again
  dev/freeze.py runs in a Job in namespace auth while auth is being updated (two-slot deploy,
  step 2). It flags every realm (the extension's own writes refuse: Freeze.java), points the admin
  tunnel's Service at no pod, and puts the frozen form of NetworkPolicy keycloak on, in that
  order; unfreeze undoes them, the network first. Here Keycloak and the API server are stand-ins
  holding the realms sustenaut, family and team, Service keycloak-admin closed (by default), Service keycloak serving slot a, and
  NetworkPolicy keycloak in its everyday form.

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
    And Service keycloak-admin selects no pod
    And NetworkPolicy keycloak is in its everyday form

  Scenario: Unfreezing opens the network first, leaves the tunnel closed, and can run again
    Given auth is frozen until "2026-12-21T13:45:00Z"
    When auth is unfrozen
    And auth is unfrozen
    Then it says "step: network done", "step: tunnel done", "step: realms done" and "verdict: unfrozen"
    And no realm has sustenaut.frozen
    And Service keycloak-admin selects no pod
    And NetworkPolicy keycloak is in its everyday form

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
    When a window is opened
    Then it says "step: tunnel done" and "verdict: open"
    And Service keycloak-admin selects the Keycloak pods of slot a, which Service keycloak serves
    And no realm has sustenaut.frozen
    And NetworkPolicy keycloak is in its everyday form
    When the window is closed
    Then it says "step: tunnel done" and "verdict: closed"
    And Service keycloak-admin selects no pod

  Scenario: A window opens onto the slot that serves, never both
    Given Service keycloak serves slot b
    When a window is opened
    Then it says "verdict: open"
    And Service keycloak-admin selects the Keycloak pods of slot b, which Service keycloak serves

  Scenario: A window is not opened when Service keycloak names no Keycloak
    Given Service keycloak selects {"app": "postgres"}
    When a window is opened
    Then it says "step: tunnel failed: Service keycloak selects" and "verdict: not opened"
    And it exits 1
    And Service keycloak-admin selects no pod

  Scenario: A window the API server refuses says so
    Given the API server refuses to change Service keycloak-admin
    When a window is opened
    Then it says "step: tunnel failed" and "verdict: not opened"
    And it exits 1

  Scenario: Both forms admit HTTP only from Traefik and named callers
    When the two forms of NetworkPolicy keycloak are read
    Then the frozen form admits port 8080 only from Traefik in kube-system and pods labelled sustenaut/role freezer
    And the everyday form admits port 8080 only from Traefik in kube-system, pods of auth labelled sustenaut/role admin or freezer, and the engine's pod in convergence
    And both forms admit port 9000 from anywhere
    And neither form admits ports 7800 and 57800
    And each slot's Keycloak admits ports 7800 and 57800 only from its own slot's Keycloak, in both forms

  Scenario: The admin tunnel's Service is closed as deployed
    When k8s/keycloak.yaml is read
    Then its Service keycloak-admin selects no pod, by the selector freeze.py closes it with
