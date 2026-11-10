//go:build unix

// Command interposed is the core enforcer's command-line. It is deliberately
// plain: pure subcommands, text in and text out, no interactive TUI, no styled
// output, nothing that probes the terminal. Scriptable and quiet.
//
//	interposed version
//	interposed run <file.yaml> -- <command> [args...]
//	interposed policy validate <file.yaml>
//	interposed policy show     <file.yaml>
//	interposed policy compile  <file.yaml>
//
// `run` is the standalone enforcing runtime: on Linux with BPF-LSM it attaches
// the floor and enforces a policy on a process tree, needing root. The policy
// inspection commands need no privilege and work on any OS. Richer daemon
// surfaces (live reload, a control socket, per-agent identity) are a platform
// concern layered on top; the open core runs a policy on a machine by itself.
package main

import (
	"fmt"
	"os"

	"github.com/interposed/core/compile"
	"github.com/interposed/core/policy"
	"github.com/interposed/core/runner"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case runner.StubSentinel:
		// Re-exec trampoline for `run`: stop, wait to be watched, exec the target.
		runner.RunStub(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("interposed %s\n", Version)
	case "run":
		os.Exit(runCmd(os.Args[2:]))
	case "policy":
		os.Exit(policyCmd(os.Args[2:]))
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "interposed: unknown command %q\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `interposed - core enforcer CLI

usage:
  interposed version
  interposed run <file.yaml> -- <command> [args...]   enforce a policy on a command (Linux, root)
  interposed run --pid <pid> <file.yaml>              enforce a policy on a running process tree
  interposed policy validate <file.yaml>   check a policy loads and is valid
  interposed policy show     <file.yaml>   print the normalized policy
  interposed policy compile  <file.yaml>   resolve a policy to kernel-map entries

exit status is non-zero on any error.
`)
}

func policyCmd(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "interposed policy: need a subcommand and a file")
		return 2
	}
	sub, path := args[0], args[1]
	p, err := policy.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	switch sub {
	case "validate":
		fmt.Printf("ok: %s is valid (name=%q posture=%s)\n", path, p.Name, p.Posture)
		return 0
	case "show":
		out, err := policy.Marshal(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		os.Stdout.Write(out)
		return 0
	case "compile":
		me, err := compile.Compile(p, compile.StatResolver)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("policy %q compiled:\n", p.Name)
		fmt.Printf("  posture:        %s\n", p.Posture)
		fmt.Printf("  verdict_by_id:    %d inode entries\n", len(me.Verdicts))
		fmt.Printf("  egress rules:   %d (default=%s)\n", len(me.EgressRules), egressWord(me.DefaultEgress))
		if len(me.Unresolved) > 0 {
			fmt.Printf("  UNRESOLVED exec paths (not on disk): %v\n", me.Unresolved)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "interposed policy: unknown subcommand %q\n", sub)
		return 2
	}
}

func egressWord(v uint8) string {
	if v == 1 {
		return "allow"
	}
	return "deny"
}
