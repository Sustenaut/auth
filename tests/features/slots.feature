Feature: Two slots of Keycloak, the standby at 0 replicas
  Two-slot deploy, steps 3 and 4 (keycloak-upgrade/step-3-slots-spec.md, step-4-switch-spec.md).
  Slot a is Deployment keycloak-a on StatefulSet postgres. Slot b is k8s/slot-b.yaml: the same
  Keycloak on its own PostgreSQL, both at 0 replicas outside a switch. Both PostgreSQL archive
  only while ConfigMap slot names them, each to its own WAL-G prefix, so a switch flips one
  ConfigMap and restarts no PostgreSQL. Here the manifests are read as the deploy applies them.

  Scenario: The slots' Deployments and Services never select each other's pods
    When the manifests in k8s/ are read
    Then Deployment keycloak-a selects only pods of slot a, and keycloak-b only pods of slot b
    And Services keycloak-a and keycloak-b each select one slot's Keycloak pods
    And only Service keycloak, keycloak-a, keycloak-b and keycloak-admin select Keycloak pods
    And no pod of postgres-b is selected by Service postgres
    And the nightly dump picks its PostgreSQL from ConfigMap slot when it runs

  Scenario Outline: The nightly dump follows a switch without a deploy
    When the nightly dump runs while ConfigMap slot names <active>
    Then it dumps PostgreSQL <database>

    Examples:
      | active | database   |
      | a      | postgres   |
      | b      | postgres-b |
      | c      | (none)     |

  Scenario: Slot b is slot a's Keycloak at 0 replicas, on its own database
    When the manifests in k8s/ are read
    Then Deployment keycloak-b is keycloak-a but for its name, its slot label, 0 replicas and its database postgres-b

  Scenario: Each slot's PostgreSQL archives only while ConfigMap slot names it
    When the manifests in k8s/ are read
    Then StatefulSets postgres and postgres-b, as slots a and b, archive through wal-push-active and read ConfigMap slot in both containers
    And StatefulSet postgres-b is postgres but for its name, its labels, 0 replicas, its slot b and its WAL-G prefix keycloak-b
    And k8s/slot.yaml names slot a, until auth.yml renders the declared slot

  Rule: Release-state's AUTH_ACTIVE_SLOT decides which slot serves, and a deploy never switches it
    auth.yml renders the declared slot (dev/active_slot.py render) into Service keycloak's selector,
    ConfigMap slot and the slots' replicas, and reads the live Service keycloak before it applies
    anything (dev/active_slot.py check, step 3 review R1).

    Scenario Outline: The declared slot is rendered into Service keycloak and ConfigMap slot
      When the manifests are rendered for slot <slot>
      Then Service keycloak selects only Keycloak pods of slot <slot>
      And ConfigMap slot names slot <slot>
      And slot <slot>'s Keycloak and PostgreSQL run 1 replica each, and the other slot's 0
      And every rendered patch names an object the manifests in k8s/ hold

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

  Scenario: The switch's account moves only what a switch moves, each by name
    When k8s/admin/switch.yaml is read
    Then its Role may get and patch Service keycloak, ConfigMap slot and the scale of Deployments keycloak-a and keycloak-b and StatefulSets postgres and postgres-b, only get those objects themselves, and nothing else
