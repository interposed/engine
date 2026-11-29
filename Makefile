# interposed/engine - build and test.
# The Go logic layer runs anywhere. The BPF build and the kernel integration
# layer need Linux with clang/libbpf and a BPF-LSM kernel.

GO       ?= GOWORK=off go
CLANG    ?= clang
ARCH     ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
BPF_SRC  := $(wildcard bpf/*.bpf.c)
# Objects are emitted into the loader package so //go:embed can pick them up.
OBJ_DIR  := loader/objs
BPF_OBJ  := $(patsubst bpf/%.bpf.c,$(OBJ_DIR)/%.bpf.o,$(BPF_SRC))
BPF_CFLAGS ?= -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_$(ARCH) -Ibpf

.PHONY: all build test vet fmt bpf vmlinux verify test-integration clean

all: build test

build:
	$(GO) build ./...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

# vmlinux.h - the CO-RE type source, dumped from the running kernel's BTF.
bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

# BPF objects (Linux only), built into the loader's embed dir.
bpf: $(BPF_OBJ)

$(OBJ_DIR)/%.bpf.o: bpf/%.bpf.c bpf/common.bpf.h bpf/vmlinux.h | $(OBJ_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OBJ_DIR):
	mkdir -p $(OBJ_DIR)

# Does the kernel accept the objects just built? Loads every program and
# unloads it; attaches nothing. Needs root, not BPF-LSM. Run it per compiler:
#   make verify CLANG=clang-18
verify: bpf
	$(GO) test -c -tags verifier -o ./verify.test ./loader
	sudo ./verify.test -test.run TestKernelAcceptsEveryProgram -test.v

# Kernel regression layer (Linux + BPF-LSM + loaded enforcer; see docs/TESTPLAN.md).
# Builds the objects first so the loader can embed and attach them. Needs root.
test-integration: bpf
	$(GO) test -tags 'integration' -v ./test/...

clean:
	rm -f $(OBJ_DIR)/*.bpf.o bpf/vmlinux.h
