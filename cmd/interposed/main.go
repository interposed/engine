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
//	interposed policy keygen   --out <prefix>
//	interposed policy sign     --key <priv.pem> <file.yaml>
//	interposed policy verify   --pubkey <pub.pem> <file.yaml>
//
// `run` is the standalone enforcing runtime: on Linux with BPF-LSM it attaches
// the floor and enforces a policy on a process tree, needing root. The policy
// inspection commands need no privilege and work on any OS. Richer daemon
// surfaces (live reload, a control socket, per-agent identity) are a platform
// concern layered on top; the open core runs a policy on a machine by itself.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/runner"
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
  interposed policy keygen --out <prefix>  generate an ed25519 signing key pair
  interposed policy sign   --key <priv.pem> <file.yaml>     sign a policy (provenance)
  interposed policy verify --pubkey <pub.pem> <file.yaml>   verify a policy's signature

signing proves a policy's provenance (who authored it, unaltered); it is not
tamper-resistance against a hostile root. See docs/SIGNING.md.

exit status is non-zero on any error.
`)
}

func policyCmd(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "interposed policy: need a subcommand")
		return 2
	}
	switch args[0] {
	case "keygen":
		return policyKeygen(args[1:])
	case "sign":
		return policySign(args[1:])
	case "verify":
		return policyVerify(args[1:])
	}
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "interposed policy: need a file")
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

// policyKeygen writes a fresh ed25519 signing key pair. The private key signs
// policies; the public key is handed to the machines that verify them.
func policyKeygen(args []string) int {
	fs := flag.NewFlagSet("policy keygen", flag.ContinueOnError)
	out := fs.String("out", "", "write <out>.key (private, 0600) and <out>.pub (public); default: print both to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	priv, pub, err := policy.GenerateKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *out == "" {
		os.Stdout.Write(pub)
		os.Stdout.Write(priv)
		return 0
	}
	if err := os.WriteFile(*out+".key", priv, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*out+".pub", pub, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("wrote %s.key (private, keep secret) and %s.pub (public)\n", *out, *out)
	return 0
}

// policySign writes a detached signature over a policy file's exact bytes. The
// policy must parse first, so an invalid policy is never signed. --method is the
// extension point (ed25519 today; a hardware/PIN method rides the same shape).
func policySign(args []string) int {
	fs := flag.NewFlagSet("policy sign", flag.ContinueOnError)
	method := fs.String("method", "ed25519", "signature method (only ed25519 in the open core)")
	key := fs.String("key", "", "PEM private key file (required)")
	out := fs.String("out", "", "signature output path; default: <policy>.sig")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *method != "ed25519" {
		fmt.Fprintf(os.Stderr, "interposed policy sign: unknown method %q (the open core signs ed25519; hardware/PIN methods are a platform add-on)\n", *method)
		return 2
	}
	if fs.NArg() < 1 || *key == "" {
		fmt.Fprintln(os.Stderr, "usage: interposed policy sign --key <priv.pem> [--out <sig>] <policy.yaml>")
		return 2
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if _, err := policy.Parse(data); err != nil {
		fmt.Fprintf(os.Stderr, "refusing to sign: %v\n", err)
		return 1
	}
	privPEM, err := os.ReadFile(*key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	sig, err := policy.Sign(data, privPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	sigPath := *out
	if sigPath == "" {
		sigPath = path + ".sig"
	}
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("signed %s -> %s (%s)\n", path, sigPath, *method)
	return 0
}

// policyVerify checks a detached signature over a policy against a public key.
// Prints VERIFIED (exit 0) or FAILED (exit 1). No privilege, any OS.
func policyVerify(args []string) int {
	fs := flag.NewFlagSet("policy verify", flag.ContinueOnError)
	pub := fs.String("pubkey", "", "PEM public key file (required)")
	sigf := fs.String("sig", "", "signature file; default: <policy>.sig")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 || *pub == "" {
		fmt.Fprintln(os.Stderr, "usage: interposed policy verify --pubkey <pub.pem> [--sig <sig>] <policy.yaml>")
		return 2
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	sigPath := *sigf
	if sigPath == "" {
		sigPath = path + ".sig"
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	pubPEM, err := os.ReadFile(*pub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := policy.Verify(data, sig, pubPEM); err != nil {
		fmt.Printf("FAILED: %v\n", err)
		return 1
	}
	fmt.Println("VERIFIED")
	return 0
}
