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

  Scenario: Slot b is slot a's Keycloak at 0 replicas, on its own database
    When the manifests in k8s/ are read
    Then Deployment keycloak-b is keycloak-a but for its name, its slot label, 0 replicas and its database postgres-b

  Scenario: Slot b's PostgreSQL archives nothing and holds no bucket credential
    When the manifests in k8s/ are read
    Then StatefulSet postgres-b has 0 replicas and archive_mode off
    And StatefulSet postgres-b has one container, with no WAL-G setting and no Google credential
    And StatefulSet postgres-b's pod template is postgres's but for those, its labels and its name
