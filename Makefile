GO = GOTOOLCHAIN=go1.27.5 go
NPM = npm --prefix frontend
BIN = .build/bin

.PHONY: deps build verify smoke

deps:
	$(NPM) ci --ignore-scripts --no-audit --no-fund

build:
	$(NPM) run build
	mkdir -p $(BIN)
	$(GO) build -trimpath -buildvcs=false -o $(BIN)/ ./backend/cmd/...

verify: build
	$(GO) vet ./...
	$(GO) test -race ./...
	$(NPM) test
	$(NPM) run test:contract

smoke: build
	bash tests/local/smoke.sh

.PHONY: test-core
test-core: build
	SIGILO_TEST_CORE=1 bash tests/local/smoke.sh

.PHONY: test-auth
test-auth: build
	$(GO) build -trimpath -buildvcs=false -o $(BIN)/test-idp ./backend/test/idp
	SIGILO_TEST_CORE=1 SIGILO_TEST_G3=1 bash tests/local/smoke.sh

.PHONY: test-browser
test-browser:
	SIGILO_TEST_BROWSER=1 $(MAKE) test-auth

.PHONY: test-management
test-management:
	SIGILO_TEST_MANAGEMENT=1 $(MAKE) test-auth

.PHONY: test-recovery
test-recovery:
	SIGILO_TEST_G4=1 $(MAKE) test-auth

.PHONY: test-platform
test-platform:
	bash tests/local/platform.sh

.PHONY: test-load
test-load:
	SIGILO_TEST_LOAD=1 $(MAKE) test-auth

.PHONY: test-hardening
test-hardening:
	SIGILO_TEST_HARDENING=1 $(MAKE) test-auth

.PHONY: test-pitr
test-pitr:
	SIGILO_TEST_PITR=1 $(MAKE) test-recovery

.PHONY: test-keycloak
test-keycloak:
	env SIGILO_TEST_KEYCLOAK=1 $(MAKE) test-auth
