package runner

import "testing"

func TestRlimitsEncodeDecodeRoundTrip(t *testing.T) {
	in := Rlimits{CPUSeconds: 5, MemoryBytes: 1 << 30, FileSizeBytes: 1024, OpenFiles: 64, Processes: 128}
	out := decodeRlimits(in.encode())
	if out != in {
		t.Errorf("roundtrip = %+v, want %+v", out, in)
	}
}

func TestRlimitsEmpty(t *testing.T) {
	if !(Rlimits{}).Empty() {
		t.Error("zero Rlimits should be Empty")
	}
	if (Rlimits{OpenFiles: 1}).Empty() {
		t.Error("a set limit should not be Empty")
	}
}

func TestDecodeRlimitsIgnoresGarbage(t *testing.T) {
	// A malformed env may only under-apply a limit, never invent one.
	r := decodeRlimits("nofile=32,bogus,as=notanumber,=5,nproc=7")
	if r.OpenFiles != 32 || r.Processes != 7 {
		t.Errorf("decode = %+v, want nofile=32 nproc=7 only", r)
	}
	if r.MemoryBytes != 0 {
		t.Errorf("bad as value should be ignored, got %d", r.MemoryBytes)
	}
}
