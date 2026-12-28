.PHONY: clean build-image build run

IMAGE_NAME := bpf-builder:latest
BUILD_DIR := /usr/local/src/app

PODMAN ?= podman
PODMAN_BASE_ARGS := --quiet
PODMAN_BUILD_ARGS := $(PODMAN_BASE_ARGS) -f Containerfile -t $(IMAGE_NAME)
PODMAN_RUN_ARGS := $(PODMAN_BASE_ARGS) --rm -v $(CURDIR):$(BUILD_DIR):z $(IMAGE_NAME)

APPS := wxguard

clean:
	@$(PODMAN) image rm --ignore $(IMAGE_NAME)
	@$(MAKE) -f Makefile.bpf clean

build-image:
	@$(PODMAN) build $(PODMAN_BUILD_ARGS) . > /dev/null

$(APPS): build-image
	@$(PODMAN) run $(PODMAN_RUN_ARGS) $@

run: $(APP)
	sudo ./$(APP)

test:
	@$(CC) $(CFLAGS) wxtest.c -o wxtest
	./wxtest
