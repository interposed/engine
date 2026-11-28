package loader

import (
	"fmt"
	"time"
)

// DefaultEventRepeatWindow is the repeat window the kernel uses from load
// (HARDENING M4, bpf/common.bpf.h "repeat suppression"): a task may emit at
// most EventRepeatBurst identical events per window, and the rest are counted
// in Suppressed instead of written to the ring. A flood of one refused action
// then costs EventRepeatBurst ring records per window, so it cannot fill the
// ring and hide a different event after it. It mirrors EV_REPEAT_DEFAULT_NS.
const DefaultEventRepeatWindow = time.Second

// EventRepeatBurst is how many identical events a task emits per repeat window
// before the rest are suppressed. It mirrors EV_REPEAT_BURST. A burst, not one,
// because distinct syscalls can produce identical records (O_RDWR and O_TRUNC
// are both a file.open) and the same action after a policy change is a new
// decision: at ordinary rates every one is kept.
const EventRepeatBurst = 16

// repeatWindowNS is the ev_repeat_cfg value for a window: nanoseconds, with 0
// meaning suppression is off. A negative window is refused rather than read
// as "off" or as a huge unsigned window that would suppress every repeat.
func repeatWindowNS(d time.Duration) (uint64, error) {
	if d < 0 {
		return 0, fmt.Errorf("loader: event repeat window %v is negative (0 turns suppression off)", d)
	}
	return uint64(d.Nanoseconds()), nil
}

// DefaultEventBudgetBurst and DefaultEventBudgetRate are the per-source event
// budget the kernel uses from load (bpf/common.bpf.h "event budget"): a watch
// tree, or an unwatched process's cgroup, may write DefaultEventBudgetBurst
// events at once and DefaultEventBudgetRate per second after that. A flood of
// DIFFERENT events then costs at most that much of the ring, which holds about
// six bursts, so it cannot hide another source's events. They mirror
// EV_BUDGET_BURST and EV_BUDGET_RATE.
const (
	DefaultEventBudgetBurst = 4096
	DefaultEventBudgetRate  = 2048
)

// validEventBudget refuses values the kernel would clamp: a burst above a
// million or a rate above one event per nanosecond.
func validEventBudget(burst, rate uint64) error {
	if burst > 1000000 {
		return fmt.Errorf("loader: event budget burst %d is above 1000000", burst)
	}
	if rate > 1000000000 {
		return fmt.Errorf("loader: event budget rate %d/s is above 1e9", rate)
	}
	return nil
}
