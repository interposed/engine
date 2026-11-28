package loader

import "testing"

func TestParseSqThreadReadsTheThreadOfAnSQPollRing(t *testing.T) {
	info := "pos:\t0\nflags:\t02000002\nSqMask:\t0x7\nSqThread:\t4242\nSqThreadCpu:\t3\n"
	tid, ring, ok := parseSqThread(info)
	if !ring || !ok || tid != 4242 {
		t.Fatalf("got tid=%d ring=%v ok=%v, want 4242 true true", tid, ring, ok)
	}
}

func TestParseSqThreadSaysARingWithNoThreadCannotBeGated(t *testing.T) {
	for _, v := range []string{"-1", "0", "x", ""} {
		_, ring, ok := parseSqThread("SqThread:\t" + v + "\n")
		if !ring || ok {
			t.Fatalf("SqThread %q: ring=%v ok=%v, want a ring that names no thread", v, ring, ok)
		}
	}
}

func TestParseSqThreadIgnoresOtherFiles(t *testing.T) {
	if _, ring, _ := parseSqThread("pos:\t0\nflags:\t0100002\nmnt_id:\t29\n"); ring {
		t.Fatal("a plain file's fdinfo was read as an SQPOLL ring")
	}
}

func TestEventBudgetRejectsValuesTheKernelWouldClamp(t *testing.T) {
	if validEventBudget(1000001, 1) == nil {
		t.Fatal("burst past the ceiling accepted")
	}
	if validEventBudget(1, 1000000001) == nil {
		t.Fatal("rate past the ceiling accepted")
	}
	for _, c := range [][2]uint64{{0, 0}, {DefaultEventBudgetBurst, DefaultEventBudgetRate}, {1000000, 1000000000}} {
		if err := validEventBudget(c[0], c[1]); err != nil {
			t.Fatalf("%v refused: %v", c, err)
		}
	}
}
