# Step 2's recorder (recorder.py): what a Keycloak holds, read through its admin API, and the
# private comparison of two such records. pg-backup's upgrade-check runs it beside a restored copy
# of the real database, once against live's Keycloak and once against the candidate. Built from
# main only (auth.yml), so a pull request can never change what judges its own bump on real data.
# Build context: tests/upgrade.
# The base by digest, so a rebuild of the same commit gets the same Python. Move it by hand.
FROM docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /recorder
COPY recorder.requirements.lock ./
# Wheels only: no package's build script runs here.
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r recorder.requirements.lock
COPY state.py compare.py recorder.py ./
USER 65534:65534
ENTRYPOINT ["python", "/recorder/recorder.py"]
