# interposed/core - build and test.
# The Go logic layer runs anywhere. The BPF build and the kernel integration
# layer need Linux with clang/libbpf and a BPF-LSM kernel.

GO      ?= GOWORK=off go
CLANG   ?= clang
ARCH    ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
BPF_SRC := $(wildcard bpf/*.bpf.c)
BPF_OBJ := $(BPF_SRC:.c=.o)

.PHONY: all build test vet fmt bpf test-integration clean

all: build test

build:
	$(GO) build ./...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

# BPF objects (Linux only). Requires vmlinux.h in bpf/ (bpftool btf dump).
bpf: $(BPF_OBJ)

bpf/%.bpf.o: bpf/%.bpf.c bpf/common.bpf.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Ibpf -c $< -o $@

# Kernel regression layer (Linux + BPF-LSM + loaded enforcer; see docs/TESTPLAN.md).
test-integration:
	$(GO) test -tags 'linux integration' ./test/...

clean:
	rm -f bpf/*.bpf.o
