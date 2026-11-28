package loader

import (
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"
)

func TestRepeatWindowZeroTurnsSuppressionOff(t *testing.T) {
	ns, err := repeatWindowNS(0)
	if err != nil || ns != 0 {
		t.Fatalf("repeatWindowNS(0) = %d, %v; want 0 (off), nil", ns, err)
	}
}

func TestRepeatWindowNegativeIsRefusedNotReadAsHuge(t *testing.T) {
	if ns, err := repeatWindowNS(-time.Nanosecond); err == nil {
		t.Fatalf("repeatWindowNS(-1ns) = %d, nil; want an error", ns)
	}
}

func TestRepeatWindowIsNanoseconds(t *testing.T) {
	ns, err := repeatWindowNS(DefaultEventRepeatWindow)
	if err != nil || ns != 1_000_000_000 {
		t.Fatalf("repeatWindowNS(default) = %d, %v; want 1e9 (EV_REPEAT_DEFAULT_NS)", ns, err)
	}
	ns, _ = repeatWindowNS(1500 * time.Millisecond)
	if ns != 1_500_000_000 {
		t.Fatalf("repeatWindowNS(1.5s) = %d, want 1500000000", ns)
	}
}

// The Go default must be the kernel's: the kernel header is parsed so a change
// to one side without the other fails here.
func TestDefaultRepeatWindowMatchesTheKernelConstant(t *testing.T) {
	b, err := os.ReadFile("../bpf/common.bpf.h")
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	m := regexp.MustCompile(`(?m)^#define EV_REPEAT_DEFAULT_NS (\d+)ULL`).FindSubmatch(b)
	if m == nil {
		t.Fatal("EV_REPEAT_DEFAULT_NS not found in bpf/common.bpf.h")
	}
	want, _ := repeatWindowNS(DefaultEventRepeatWindow)
	if got, _ := strconv.ParseUint(string(m[1]), 10, 64); got != want {
		t.Fatalf("EV_REPEAT_DEFAULT_NS = %d, DefaultEventRepeatWindow = %d ns", got, want)
	}
}

func TestRepeatBurstMatchesTheKernelConstant(t *testing.T) {
	b, err := os.ReadFile("../bpf/common.bpf.h")
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	m := regexp.MustCompile(`(?m)^#define EV_REPEAT_BURST (\d+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("EV_REPEAT_BURST not found in bpf/common.bpf.h")
	}
	if got, _ := strconv.Atoi(string(m[1])); got != EventRepeatBurst {
		t.Fatalf("EV_REPEAT_BURST = %d, EventRepeatBurst = %d", got, EventRepeatBurst)
	}
}
