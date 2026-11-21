//go:build linux

package ambient

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"

	"golang.org/x/sys/unix"
)

// Netlink process-connector constants (linux/connector.h, linux/cn_proc.h). Kept
// local so the build does not depend on which of these x/sys/unix happens to
// export on a given version.
const (
	netlinkConnector  = 0x0b       // NETLINK_CONNECTOR
	cnIdxProc         = 0x1        // CN_IDX_PROC
	cnValProc         = 0x1        // CN_VAL_PROC
	procCNMcastListen = 0x1        // PROC_CN_MCAST_LISTEN
	procEventExec     = 0x00000002 // PROC_EVENT_EXEC

	nlmsgHdrLen = 16 // sizeof(struct nlmsghdr)
	nlmsgDone   = 0x3
	cnMsgLen    = 20 // sizeof(struct cn_msg) with an empty data[]
	// proc_event fixed header: __u32 what, __u32 cpu, __u64 timestamp_ns.
	procEventHdrLen = 16
)

// ExecFeeder drives REAL-TIME ambient adoption: it subscribes to the kernel
// process connector and, on every exec, hands the new pid to the shared
// Sweeper.AdoptPid. This closes the up-to-30s adoption latency of the /proc sweep
// - an interactive shell (or, with AdoptTTYless, a cron/systemd/non-interactive-ssh
// root) is held within milliseconds of exec, not on the next sweep tick. The sweep
// stays as a backstop for anything this misses (events dropped under load, or
// processes that pre-date the daemon).
//
// It changes NO BPF object: the connector is a kernel netlink multicast the daemon
// (running as root) subscribes to. There is still a tiny exec->adopt window here; a
// race-free hold is the sleepable-LSM hardening tracked separately (WS6).
type ExecFeeder struct {
	Sweeper *Sweeper
	Log     *slog.Logger
}

// Run subscribes and adopts on each exec until ctx is done. It returns nil on a
// clean shutdown, or the first unrecoverable error (e.g. the connector is
// unavailable: CONFIG_PROC_EVENTS off, or missing CAP_NET_ADMIN). The caller keeps
// the periodic sweep running regardless, so a feeder failure degrades to the old
// 30s-latency behaviour rather than losing adoption entirely.
func (f *ExecFeeder) Run(ctx context.Context) error {
	if f.Sweeper == nil {
		return fmt.Errorf("exec feeder: no sweeper wired")
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, netlinkConnector)
	if err != nil {
		return fmt.Errorf("exec feeder: netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		return fmt.Errorf("exec feeder: bind proc connector: %w", err)
	}
	if err := subscribeProcConnector(fd); err != nil {
		return err
	}
	// Closing the fd makes the blocking Recvfrom below return so Run unwinds on
	// ctx cancellation without a read deadline dance.
	go func() { <-ctx.Done(); unix.Close(fd) }()
	if f.Log != nil {
		f.Log.Info("ambient exec feeder: subscribed to the process connector")
	}

	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if ctx.Err() != nil {
				return nil // clean shutdown
			}
			return fmt.Errorf("exec feeder: recv: %w", err)
		}
		f.handle(buf[:n])
	}
}

// subscribeProcConnector sends the PROC_CN_MCAST_LISTEN op so the kernel starts
// multicasting proc events to this socket.
func subscribeProcConnector(fd int) error {
	msg := make([]byte, nlmsgHdrLen+cnMsgLen+4)
	be := binary.NativeEndian
	be.PutUint32(msg[0:], uint32(len(msg))) // nlmsghdr.nlmsg_len
	be.PutUint16(msg[4:], nlmsgDone)        // nlmsg_type
	// nlmsg_flags / seq / pid left zero.
	cn := msg[nlmsgHdrLen:]
	be.PutUint32(cn[0:], cnIdxProc) // cn_msg.id.idx
	be.PutUint32(cn[4:], cnValProc) // cn_msg.id.val
	// seq / ack left zero.
	be.PutUint16(cn[16:], 4) // cn_msg.len (payload is the 4-byte op)
	// flags left zero.
	be.PutUint32(cn[cnMsgLen:], procCNMcastListen)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("exec feeder: subscribe: %w", err)
	}
	return nil
}

// handle walks the netlink messages in one datagram and adopts on each exec.
func (f *ExecFeeder) handle(dgram []byte) {
	be := binary.NativeEndian
	for len(dgram) >= nlmsgHdrLen {
		l := int(be.Uint32(dgram[0:]))
		if l < nlmsgHdrLen || l > len(dgram) {
			return // malformed
		}
		f.handleProcEvent(dgram[nlmsgHdrLen:l], be)
		aligned := (l + 3) &^ 3 // NLMSG_ALIGN
		if aligned >= len(dgram) {
			return
		}
		dgram = dgram[aligned:]
	}
}

// handleProcEvent parses one cn_msg payload; on PROC_EVENT_EXEC it hands the
// process tgid to the shared adoption decision.
func (f *ExecFeeder) handleProcEvent(p []byte, be binary.ByteOrder) {
	if len(p) < cnMsgLen+procEventHdrLen {
		return
	}
	pe := p[cnMsgLen:] // struct proc_event
	if be.Uint32(pe[0:]) != procEventExec {
		return
	}
	// EXEC event_data at proc_event+16: { __s32 process_pid; __s32 process_tgid }.
	// The tgid is the process id we adopt (the whole subtree is then covered by the
	// kernel's watched-ancestor walk).
	if len(pe) < procEventHdrLen+8 {
		return
	}
	tgid := int32(be.Uint32(pe[procEventHdrLen+4:]))
	if tgid <= 0 {
		return
	}
	f.Sweeper.AdoptPid(int(tgid))
}
