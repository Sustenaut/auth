# Step 2's recorder (recorder.py): what a Keycloak holds, read through its admin API, and the
# private comparison of two such records. pg-backup's upgrade-check runs it beside a restored copy
# of the real database, once against live's Keycloak and once against the candidate. Built from
# main only (auth.yml), so a pull request can never change what judges its own bump on real data.
# It also carries the admin freeze (dev/freeze.py, two-slot deploy step 2), the slot switch's own
# steps (dev/switch.py, step 4), and the two forms of
# NetworkPolicy keycloak it puts on, as main has them.
# Build context: the repository root; recorder.Dockerfile.dockerignore lets in only what is copied.
# The base by digest, so a rebuild of the same commit gets the same Python. Move it by hand.
FROM docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /recorder
COPY tests/upgrade/recorder.requirements.lock ./
# Wheels only: no package's build script runs here.
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r recorder.requirements.lock
COPY tests/upgrade/state.py tests/upgrade/compare.py tests/upgrade/recorder.py ./
COPY dev/freeze.py dev/switch.py ./
COPY k8s/admin/keycloak-cluster.yaml k8s/admin/keycloak-frozen.yaml ./policies/
ENV FREEZE_POLICIES=/recorder/policies
USER 65534:65534
ENTRYPOINT ["python", "/recorder/recorder.py"]
