package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
)

// promptGate is the open-core basic-approval gate: a plain allow/deny prompt on
// an unknown (quarantined) binary. It is the reference seam.ApprovalGate for the
// standalone runner -- a y/n in the terminal, the CLI equivalent of a button in
// a UI. It is deliberately basic: no PIN, no hardware ceremony, no identity. A
// richer gate (a hardware consent ceremony, an identity-aware, escalating
// resolver) plugs in at a higher tier via the same seam.
//
// The prompt is written to out (the run uses stderr, so it never corrupts the
// JSON audit stream on stdout) and the choice is read from in. Anything that is
// not an explicit allow -- deny, an empty line, EOF, a read error -- is a deny.
// Fail-closed is the default on every path.
type promptGate struct {
	in  *bufio.Reader
	out io.Writer
}

// newPromptGate returns a basic-approval gate reading from in and prompting on
// out.
func newPromptGate(in io.Reader, out io.Writer) *promptGate {
	return &promptGate{in: bufio.NewReader(in), out: out}
}

// Decide asks the operator to allow or deny one unknown binary. The seam allows
// a gate to block for a human; this one does. ctx cancellation is honored
// before the prompt (a cancelled run denies rather than asks).
func (g *promptGate) Decide(ctx context.Context, req seam.ApprovalRequest) (enforcer.Decision, error) {
	if err := ctx.Err(); err != nil {
		return enforcer.DecisionDeny, nil
	}
	fmt.Fprintf(g.out, "\n  approval needed: %s\n", req.Target)
	fmt.Fprintf(g.out, "    %s, %s -- not in the allow or deny list\n", req.Principal.ID, req.Kind)
	fmt.Fprint(g.out, "    1) allow   let it run (allows this binary for the rest of the run)\n")
	fmt.Fprint(g.out, "    2) deny    keep it blocked\n")
	fmt.Fprint(g.out, "  choose [1/2] (default deny): ")

	line, err := g.in.ReadString('\n')
	if line == "" && err != nil {
		// EOF or a read error with nothing typed: no human answered. Deny.
		fmt.Fprintln(g.out, "deny (no response)")
		return enforcer.DecisionDeny, nil
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "1", "y", "yes", "a", "allow":
		fmt.Fprintln(g.out, "  -> allow")
		return enforcer.DecisionAllow, nil
	default:
		fmt.Fprintln(g.out, "  -> deny")
		return enforcer.DecisionDeny, nil
	}
}

// isTerminal reports whether f is an interactive terminal, using only the
// standard library (no x/term dependency): a character device is a tty.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

var _ seam.ApprovalGate = (*promptGate)(nil)
