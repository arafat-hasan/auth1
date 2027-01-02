# Ids of a length of their own: Git's short ones depend on the size of the clone, and would make two builds
# of one commit differ (TDD-08 §8).
VERSION ?= $(shell git describe --tags --always --abbrev=12 --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: build test e2e zap load load-hash load-smoke lint vuln generate spec-lint spec-diff migrate \
	image check-image check-release check-compose check-k8s check-alerts compose-up compose-down

build:
	go build -ldflags "$(LDFLAGS)" -o bin/auth1 ./cmd/auth1

test:
	go test -race -timeout 45m ./...

# The acceptance suite (test/e2e, TDD-08 §9) on a stack of its own, which it removes. E2E_RUN picks
# cases, as in make e2e E2E_RUN='^TestT(9|14)[A-Z]'. A failure leaves the containers' logs in E2E_LOGS.
# The pattern reaches the shell as it is: make expands no $ in it, and a quote does not end it.
E2E_RUN ?= .
E2E_LOGS ?= $(CURDIR)/logs/e2e
e2e:
	AUTH1_E2E_LOGS='$(E2E_LOGS)' go test -tags e2e -count=1 -timeout 20m -v -run '$(subst ','\'',$(value E2E_RUN))' ./test/e2e

# The ZAP scan of the running stack (test/zap): ZAP_REPORT_DIR=<directory> keeps its reports.
zap:
	./scripts/zap.sh

# The load test (test/load/README.md): a stack of its own with the limits of deploy/k8s, k6 at the target
# rates of SDD §5, results in logs/load. LOAD_ARGS are its flags, as in make load LOAD_ARGS='-runs 3 -lose 1'.
load:
	go run ./test/load run $(LOAD_ARGS)

# The time of one Argon2id hash by memory, iterations and hashes at once, under a pod's limits.
load-hash:
	go run ./test/load hash $(LOAD_ARGS)

# The same scripts at a few requests a second: the answers are judged, no latency is. Then a few hashes.
load-smoke:
	go run ./test/load run -smoke $(LOAD_ARGS)
	go run ./test/load hash -memory 19MiB -iterations 2 -at-once 1,2 -runs 1 -hashes 4

lint:
	go vet ./...
	go vet -tags e2e ./test/e2e
	golangci-lint run

vuln:
	GOTOOLCHAIN=$$(go env GOVERSION) go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

generate:
	go generate ./...

# Lints the contracts: vacuum for OpenAPI, the AsyncAPI CLI for AsyncAPI.
spec-lint:
	go -C tools tool vacuum lint -b -d -r ../api/vacuum.yaml ../api/openapi.yaml
	npx --yes @asyncapi/cli@6.3.1 config analytics --disable >/dev/null
	SUPPRESS_NO_CONFIG_WARNING=1 npx --yes @asyncapi/cli@6.3.1 validate api/asyncapi.yaml

# Breaking changes in both contracts, and their versions, against the newest release tag.
spec-diff:
	./scripts/spec-diff.sh

# make migrate ARGS="status --config config.yaml --dsn-file <migrator dsn>"
migrate:
	go run ./cmd/auth1 migrate $(ARGS)

# The container image, stamped as build stamps the binary.
IMAGE ?= auth1:dev
image:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --tag $(IMAGE) .

check-image: image
	./scripts/check-image.sh $(IMAGE) $(VERSION) $(COMMIT)

# What a release does with the image, without publishing it: two builds compared, the checks above, the bills of
# materials and a push to a registry of its own. A few minutes.
check-release:
	./scripts/check-release.sh $(VERSION) $(COMMIT)

# The local stack (deploy/compose/README.md). check-compose runs one of its own and removes it.
COMPOSE = VERSION=$(VERSION) COMMIT=$(COMMIT) docker compose --file deploy/compose/compose.yaml
compose-up:
	$(COMPOSE) up --build --detach --wait

compose-down:
	$(COMPOSE) down --volumes

check-compose:
	./scripts/check-compose.sh

check-k8s:
	./scripts/check-k8s.sh

# The Prometheus rules (deploy/prometheus) and their tests, with promtool in Docker.
check-alerts:
	./scripts/check-alerts.sh
