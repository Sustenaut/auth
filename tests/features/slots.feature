Feature: Two slots of Keycloak, the standby at 0 replicas
  Two-slot deploy, step 3 (keycloak-upgrade/step-3-slots-spec.md). Slot a is today's Keycloak
  (Deployment keycloak-a) on today's PostgreSQL (StatefulSet postgres, unchanged). Slot b is
  k8s/slot-b.yaml: the same Keycloak on its own PostgreSQL, both at 0 replicas outside a switch,
  archiving nothing. Here the rendered manifests are read as the deploy applies them.

  Scenario: The slots' Deployments and Services never select each other's pods
    When the manifests in k8s/ are read
    Then Deployment keycloak-a selects only pods of slot a, and keycloak-b only pods of slot b
    And Services keycloak-a and keycloak-b each select one slot's Keycloak pods
    And only Service keycloak, keycloak-a, keycloak-b and keycloak-admin select Keycloak pods
    And no pod of postgres-b is selected by Service postgres
    And the manifests' dump reads PostgreSQL through PGHOST, postgres by default

  Scenario: Slot b is slot a's Keycloak at 0 replicas, on its own database
    When the manifests in k8s/ are read
    Then Deployment keycloak-b is keycloak-a but for its name, its slot label, 0 replicas and its database postgres-b

  Scenario: Slot b's PostgreSQL archives nothing and holds no bucket credential
    When the manifests in k8s/ are read
    Then StatefulSet postgres-b has 0 replicas and archive_mode off
    And StatefulSet postgres-b has one container, with no WAL-G setting and no Google credential
    And StatefulSet postgres-b's pod template is postgres's but for those, its labels and its name

  Rule: Release-state's AUTH_ACTIVE_SLOT decides which slot serves, and a deploy never switches it
    auth.yml renders the declared slot (dev/active_slot.py render) into Service keycloak's selector
    and the nightly dump's PostgreSQL, and reads the live Service keycloak before it applies
    anything (dev/active_slot.py check, step 3 review R1).

    Scenario Outline: The declared slot is rendered into Service keycloak and the nightly dump
      When the manifests are rendered for slot <slot>
      Then Service keycloak selects only Keycloak pods of slot <slot>
      And the nightly dump reads PostgreSQL <database>

      Examples:
        | slot | database   |
        | a    | postgres   |
        | b    | postgres-b |

    Scenario: A slot that is neither a nor b is refused
      When the manifests are rendered for slot c
      Then it is refused, naming "AUTH_ACTIVE_SLOT"

    Scenario Outline: A live Service keycloak that agrees with the declared slot lets the deploy apply
      When slot <declared> is checked against a live Service keycloak selecting <live>
      Then the deploy goes on: "<said>"

      Examples:
        | declared | live                  | said                                       |
        | a        | slot a                | serves slot a, as declared                 |
        | b        | slot b                | serves slot b, as declared                 |
        | a        | app keycloak only     | from before slots, which is slot a         |
        | a        | no Service            | no Service keycloak yet                    |
        | b        | no Service            | no Service keycloak yet                    |

    Scenario Outline: A live Service keycloak on another slot stops the deploy
      When slot <declared> is checked against a live Service keycloak selecting <live>
      Then it is refused, naming "<named>"

      Examples:
        | declared | live              | named                                 |
        | a        | slot b            | serves b                              |
        | b        | slot a            | serves a                              |
        | b        | app keycloak only | serves no single slot                 |
        | a        | an unreadable one | reading the live Service keycloak failed |
