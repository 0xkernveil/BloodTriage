export BLOOD_VERSION := 0.0.28
BLOOD ?= $(if $(wildcard .local/toolchain/blood),.local/toolchain/blood,blood)
PYTHON ?= python3
.NOTPARALLEL:
.PHONY: all bootstrap release test check integration verify clean linux demo

all: build/blood-triage

bootstrap:
	./scripts/bootstrap.sh

build/blood-triage: package.blood package.lock $(wildcard src/*.blood)
	mkdir -p build
	$(BLOOD) build triage.main -o $@

# Build from the locked sources in a fresh compiler store. Long-lived
# development stores can produce different generated symbol identities.
release:
	@set -eu; mkdir -p build; work=$$(mktemp -d build/release.XXXXXXXX); \
	trap 'rm -rf "$$work"' EXIT; \
	$(BLOOD) --db "$$PWD/$$work/db" build triage.main -o "$$work/blood-triage"; \
	test -x "$$work/blood-triage"; mv -f "$$work/blood-triage" build/blood-triage

test:
	$(BLOOD) test

check:
	$(BLOOD) check
	$(BLOOD) lint

integration: all
	$(PYTHON) -m unittest discover -s tests -v

verify: test check integration

demo: all
	@set -eu; tmp=$$(mktemp -d build/demo.XXXXXXXX); \
	trap 'rm -rf "$$tmp"' EXIT; \
	$(PYTHON) examples/make_demo.py "$$tmp" >/dev/null; \
	rc=0; ./build/blood-triage diff "$$tmp/before.gguf" "$$tmp/after.gguf" || rc=$$?; \
	test "$$rc" = 1

linux: build/blood-triage-linux-aarch64 build/blood-triage-linux-x86_64

build/blood-triage-linux-%: scripts/build-linux.sh package.blood package.lock $(wildcard src/*.blood)
	BLOOD="$(BLOOD)" ./scripts/build-linux.sh $*

clean:
	rm -f build/blood-triage build/blood-triage-linux-aarch64 build/blood-triage-linux-x86_64
