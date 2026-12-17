# The Operator Bridge reference software. Run `make setup` once, then `make check`.
PY := .venv/bin/python

# The specification this software implements: operator-bridge-spec at the tag of this release.
SPEC_URL ?= https://github.com/haps-alliance/operator-bridge-spec
SPEC_TAG := v$(shell sed -n 's/^__version__ = "\(.*\)"$$/\1/p' reference/psi_discovery/__init__.py)
CODE_COMPONENTS := spec/discovery/hatm_psi_v1_openapi.yaml spec/discovery/hatm_psi_v1_authz_openapi.yaml \
  spec/discovery/artifacts/jurisdiction-e88af834c70f9d2f.txt spec/participants/participants.example.json \
  testkit/vectors/appendix-a.json testkit/vectors/authz-vectors.json

.PHONY: setup spec-text text check

setup:
	test -d .venv || /usr/bin/env python3.12 -m venv .venv
	$(PY) -m pip install -e ".[dev]"
	$(PY) -m pip install --require-hashes -r testkit/hosted/requirements.txt
	$(MAKE) spec-text

# The specification's text is not part of this repository: it is under the specification's
# licence, in operator-bridge-spec. The suites check the code against it, so this fetches it
# at this release's tag into the paths .gitignore keeps out of Git, after checking that the
# Code Components copied here are that tag's, byte for byte.
spec-text:
	rm -rf .spec
	git -c advice.detachedHead=false clone --quiet --depth 1 --branch $(SPEC_TAG) $(SPEC_URL) .spec
	for f in $(CODE_COMPONENTS); do cmp -s .spec/$$f $$f || { echo "$$f differs from $(SPEC_TAG)"; exit 1; }; done
	cp .spec/spec/discovery/*.md spec/discovery/
	cp .spec/spec/discovery/artifacts/README.md spec/discovery/artifacts/
	@echo "spec-text: the specification's text at $(SPEC_TAG), outside Git"

text:
	@test -f spec/discovery/HATM_PSI_SPEC_v1.0.md || { echo "the specification's text is missing: run make spec-text"; exit 1; }

# What CI runs. A test that cannot find a file it reads skips; here every such file is
# present, so a skip is a file gone missing and fails the run (tests/conftest.py).
check: text
	$(PY) -m pytest -q --refuse-unlisted-skips --ignore=tests/hosted
	$(PY) tools/spec_index.py --check
	$(PY) tools/spec_index.py --doc spec/discovery/HATM_PSI_AUTHZ_EXTENSION_v1.0.md --defined-in spec/discovery/HATM_PSI_SPEC_v1.0.md --check
	$(PY) -m psi_discovery.vectors --out .vectors-appendix-a.json
	cmp .vectors-appendix-a.json testkit/vectors/appendix-a.json
	$(PY) -m psi_discovery.authz_vectors --artifact spec/discovery/artifacts/jurisdiction-e88af834c70f9d2f.txt --out .vectors-authz.json
	cmp .vectors-authz.json testkit/vectors/authz-vectors.json
	$(PY) -m psi_discovery.directory --check spec/participants/participants.example.json
	$(PY) -m pytest -q --refuse-unlisted-skips tests/hosted
