package loader

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBPFLSMActiveReadsTheKernelList(t *testing.T) {
	cases := []struct {
		list string
		want bool
	}{
		{"lockdown,capability,landlock,yama,apparmor,bpf,ima,evm\n", true},
		{"bpf", true},
		{"lockdown,capability, bpf ,ima", true},
		// The list an Ubuntu box boots with by default: BPF-LSM is compiled in
		// and not active.
		{"lockdown,capability,landlock,yama,apparmor,ima,evm\n", false},
		{"lockdown,bpfilter,ebpf", false}, // a name that only contains "bpf" is not bpf
		{"", false},
	}
	for _, c := range cases {
		if got := bpfLSMActive(c.list); got != c.want {
			t.Errorf("bpfLSMActive(%q) = %v, want %v", c.list, got, c.want)
		}
	}
}

func TestLoaderRefusesWhenBPFIsNotAnActiveLSM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lsm")
	if err := os.WriteFile(p, []byte("lockdown,capability,landlock,yama,apparmor,ima,evm\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkBPFLSM(p)
	if !errors.Is(err, ErrBPFLSMInactive) {
		t.Fatalf("a kernel without bpf in its active list must be refused, got %v", err)
	}
}

func TestLoaderProceedsWhenBPFIsActiveAndRefusesAnUnreadableList(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "lsm")
	if err := os.WriteFile(p, []byte("capability,apparmor,bpf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkBPFLSM(p); err != nil {
		t.Fatalf("bpf is active, want no refusal, got %v", err)
	}
	// No securityfs: nothing shows the hooks would ever run, so the loader
	// refuses rather than report a tier that may enforce nothing.
	if err := checkBPFLSM(filepath.Join(dir, "absent")); !errors.Is(err, ErrLSMListUnreadable) {
		t.Fatalf("an unreadable list must be refused, got %v", err)
	}
}
