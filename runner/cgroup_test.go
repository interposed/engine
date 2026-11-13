//go:build unix

package runner

import "testing"

func TestCgroupLimitsEmpty(t *testing.T) {
	if !(CgroupLimits{}).Empty() {
		t.Error("zero CgroupLimits should be Empty")
	}
	for _, c := range []CgroupLimits{
		{MemoryMaxBytes: 1},
		{PidsMax: 1},
		{CPUPercent: 1},
	} {
		if c.Empty() {
			t.Errorf("%+v should not be Empty", c)
		}
	}
}
