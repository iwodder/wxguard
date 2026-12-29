CURRENT_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
include $(CURRENT_DIR)build/common.mk

.PHONY: clean build-image build run

IMAGE_NAME := bpf-builder:latest
BUILD_DIR := /usr/local/src/app

PODMAN ?= podman
PODMAN_BASE_ARGS := --quiet
PODMAN_BUILD_ARGS := $(PODMAN_BASE_ARGS) -f Containerfile -t $(IMAGE_NAME)
PODMAN_RUN_ARGS := $(PODMAN_BASE_ARGS) --rm -v $(CURDIR):$(BUILD_DIR):z $(IMAGE_NAME)

APPS := wxguard

clean:
	$(call msg,CLEAN)
	$(Q)$(PODMAN) image rm --ignore $(IMAGE_NAME)
	$(Q)rm -rf $(OUTPUT) $(BIN)

build-image:
	$(call msg,BUILD_IMAGE)
	$(Q)$(PODMAN) build $(PODMAN_BUILD_ARGS) . > /dev/null

$(APPS): build-image
	$(call msg,COMPILE,$@)
	$(Q)$(PODMAN) run $(PODMAN_RUN_ARGS) $@

run: $(APP)
	sudo ./$(BIN)/$(APP)

test:
	@$(CC) $(CFLAGS) wxtest.c -o $(BIN)/wxtest
	./$(BIN)/wxtest
