.PHONY: build lint build-validator lint-validator validate validate-dry validate-one validate-retry merge-retry visualize

CONFIG  ?= config.yaml
RESULTS  = go-docker-validator/results
VISUALIZER = go-docker-validator/results/visualizer

build:
	go build -o go-docker-validator/gtfoai ./cmd/gtfoai
	$(MAKE) build-validator

build-validator:
	cd go-docker-validator && go build -o go-docker-validator .

lint:
	golangci-lint run ./...
	$(MAKE) lint-validator

lint-validator:
	cd go-docker-validator && golangci-lint run ./...

# Run the full validation suite. Results land in a timestamped subdirectory.
validate: build
	@RUNDIR="$(RESULTS)/run-$$(date +%Y-%m-%d-%H%M%S)" && \
	mkdir -p "$$RUNDIR" && \
	cd go-docker-validator && ./go-docker-validator -config ../$(CONFIG) -out-dir "../$$RUNDIR"

# Dry run: generate commands without executing them via SSH.
validate-dry: build
	@RUNDIR="$(RESULTS)/run-$$(date +%Y-%m-%d-%H%M%S)-dry" && \
	mkdir -p "$$RUNDIR" && \
	cd go-docker-validator && ./go-docker-validator -config ../$(CONFIG) -out-dir "../$$RUNDIR" -print

# Run a single test. Usage: make validate-one BIN=vim
validate-one: build
	@[ "$(BIN)" ] || (echo "Usage: make validate-one BIN=vim" && exit 1)
	@RUNDIR="$(RESULTS)/run-$$(date +%Y-%m-%d-%H%M%S)-$(BIN)" && \
	mkdir -p "$$RUNDIR" && \
	cd go-docker-validator && ./go-docker-validator -config ../$(CONFIG) -out-dir "../$$RUNDIR" -run "$(BIN)"

# Merge a retry run back into the original, replacing setup_error records.
# Usage: make merge-retry ORIGINAL_DIR=go-docker-validator/results/run-xxx RETRY_DIR=go-docker-validator/results/run-yyy-retry
merge-retry:
	@[ "$(ORIGINAL_DIR)" ] || (echo "Usage: make merge-retry ORIGINAL_DIR=... RETRY_DIR=..." && exit 1)
	@[ "$(RETRY_DIR)" ] || (echo "Usage: make merge-retry ORIGINAL_DIR=... RETRY_DIR=..." && exit 1)
	python3 scripts/merge-retry.py "$(ORIGINAL_DIR)" "$(RETRY_DIR)"

visualize:
	cd $(VISUALIZER) && .venv/bin/python visualize.py && .venv/bin/python visualize_est.py && .venv/bin/python safe_classified.py

# Re-run only the setup_error cases from a previous run.
# Usage: make validate-retry RESULT_DIR=go-docker-validator/results/run-xxx TEST_SUITE=docs/gtfobins-final.yaml
validate-retry: build
	@[ "$(RESULT_DIR)" ] || (echo "Usage: make validate-retry RESULT_DIR=go-docker-validator/results/run-xxx TEST_SUITE=docs/file.yaml" && exit 1)
	@[ "$(TEST_SUITE)" ] || (echo "Usage: make validate-retry RESULT_DIR=go-docker-validator/results/run-xxx TEST_SUITE=docs/file.yaml" && exit 1)
	python3 scripts/retry-setup-errors.py "$(RESULT_DIR)" "$(TEST_SUITE)"
	@RUNDIR="$(RESULTS)/run-$$(date +%Y-%m-%d-%H%M%S)-retry" && \
	mkdir -p "$$RUNDIR" && \
	cd go-docker-validator && ./go-docker-validator -config ../$(CONFIG) -cases "$(CURDIR)/$(RESULT_DIR)/retry.yaml" -out-dir "../$$RUNDIR"
