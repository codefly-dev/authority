CODEFLY ?= codefly
GO_MODULES := $(sort $(patsubst %/go.mod,%,$(shell git ls-files '*/go.mod')))
ROLE_PLAN := github.com/codefly-dev/authority/libraries/authority-core/go/roleplan
export GOWORK := off
# A package that claims conformance profiles fails when its run did not check
# the claim (a narrowed run): see libraries/conformance/go/README.md.
export CONFORMANCE_REQUIRE_CLAIM := 1
# The package gate holds the release order to the repository's history and
# tags, and fails where the checkout has neither instead of skipping:
# tools/packagegate/release_test.go.
export PACKAGEGATE_REQUIRE_HISTORY := 1

.PHONY: verify policy-gate unit role-plan playground-check scenarios

verify: policy-gate unit role-plan playground-check scenarios

# The build-time policy check: a published method that declares no method
# policy, or two, fails here, before the hop refuses every call to it. With
# it, the cheapest check there is: no file carries a line an unresolved merge
# left behind (tools/packagegate/markers.go).
policy-gate:
	cd tools/packagegate && go run ./cmd/policygate $(addprefix ../../,$(sort $(patsubst %/module.codefly.yaml,%,$(wildcard modules/*/module.codefly.yaml))))
	cd tools/packagegate && go test -count=1 -run '^TestNoCommittedConflictMarkers$$' .

# The two client implementations that reserve hop admissions in Postgres must
# exercise the same real transport regression as the hosted Go/Python jobs.
unit:
	@test -n "$$HOP_TEST_POSTGRES" || { echo "HOP_TEST_POSTGRES must name a disposable PostgreSQL database for the Go and Python hop tests" >&2; exit 1; }
	@set -eu; for module in $(GO_MODULES); do \
		echo "Checking $$module"; \
		(cd "$$module" && go vet ./... && \
		 packages=$$(go list ./...) && \
		 packages=$$(printf '%s\n' "$$packages" | awk '$$0 != "$(ROLE_PLAN)"') && \
		 test -n "$$packages" && go test -race -count=1 $$packages); \
	done
	cd libraries/authority-core/go && go test -count=1 -run '^TestReachOfIsFastOnDenseCompositions$$' ./decide
	cd libraries/authority-client/python && uv run --isolated --with . --with pytest --with asyncpg python -m pytest -q
	cd libraries/authority-client/typescript && npm ci && npm test

role-plan:
	cd libraries/authority-core/go && go test -race -count=1 ./roleplan

# Doctor reads the modules the playground pins from the module cache and never
# writes there: on a checkout no run has used it reports each one "declared but
# not materialized" and stops. `ci plan` is the cheapest command that pulls
# every pin, and it starts nothing.
playground-check:
	cd modules/authority/services/edge/web && npm ci && npm run check:bundle
	cd playground && $(CODEFLY) ci plan --all && $(CODEFLY) config generate documents-collection-cursor SIGNING_KEY && $(CODEFLY) doctor workspace

scenarios:
	cd libraries/scenario/go && CODEFLY_BINARY="$(CODEFLY)" go test -race -tags composition -count=1 -timeout 20m ./playground
