package attach

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/interposed/engine/ingress"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/interposed/engine/observe"
)

func TestNegotiateDownPicksHighestCommonVersion(t *testing.T) {
	cases := []struct {
		a, b [2]int
		want int
	}{
		{[2]int{1, 1}, [2]int{1, 1}, 1},
		{[2]int{1, 3}, [2]int{1, 2}, 2}, // newer addon, older daemon: speak the daemon's highest
		{[2]int{2, 5}, [2]int{1, 4}, 4},
		{[2]int{1, 2}, [2]int{2, 9}, 2},
	}
	for _, c := range cases {
		got, ok := Negotiate(c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("Negotiate(%v,%v) = %d,%v; want %d", c.a, c.b, got, ok, c.want)
		}
	}
}

func TestNoCommonVersionRefuses(t *testing.T) {
	for _, c := range [][2][2]int{
		{{1, 1}, {2, 3}},
		{{4, 6}, {1, 3}},
		{{3, 1}, {1, 3}}, // not a range
		{{0, 2}, {1, 2}}, // version 0 does not exist
	} {
		if v, ok := Negotiate(c[0], c[1]); ok {
			t.Errorf("Negotiate(%v,%v) = %d, want refusal", c[0], c[1], v)
		}
	}
}

func TestRulesetLowerGenerationRefused(t *testing.T) {
	if apply, err := AcceptGeneration(41, 40); err == nil || apply {
		t.Fatalf("a lower generation must be refused, got apply=%v err=%v", apply, err)
	}
	if apply, err := AcceptGeneration(41, 0); err == nil || apply {
		t.Fatalf("generation 0 must be refused, got apply=%v err=%v", apply, err)
	}
	if apply, err := AcceptGeneration(41, 41); err != nil || apply {
		t.Fatalf("the same generation is acknowledged, not re-applied: apply=%v err=%v", apply, err)
	}
	if apply, err := AcceptGeneration(41, 42); err != nil || !apply {
		t.Fatalf("a higher generation is applied: apply=%v err=%v", apply, err)
	}
	if apply, err := AcceptGeneration(0, 1); err != nil || !apply {
		t.Fatalf("the first rule set is applied: apply=%v err=%v", apply, err)
	}
}

// countingReader records how many bytes were actually handed out.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestOversizedFrameRejectedBeforeDecode(t *testing.T) {
	// A frame that claims 3 GiB: rejected on the prefix, nothing else read.
	var huge bytes.Buffer
	_ = binary.Write(&huge, binary.BigEndian, uint32(3<<30))
	huge.WriteString(`{"t":"hello","d":{}}`)
	cr := &countingReader{r: &huge}
	if _, resync, err := Read(cr); !errors.Is(err, ErrOversized) || resync {
		t.Fatalf("want ErrOversized with no resync, got resync=%v err=%v", resync, err)
	}
	if cr.n != 4 {
		t.Fatalf("read %d bytes of a 3 GiB frame; only the 4-byte prefix may be read", cr.n)
	}

	// A frame just over the cap whose body is valid JSON: still rejected, and
	// the stream stays usable for the frame after it.
	body := `{"t":"bye","d":{"reason":"` + strings.Repeat("x", MaxFrame) + `"}}`
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(body)))
	buf.WriteString(body)
	if err := Write(&buf, TBye, Bye{Reason: "next"}); err != nil {
		t.Fatal(err)
	}
	if _, resync, err := Read(&buf); !errors.Is(err, ErrOversized) || !resync {
		t.Fatalf("want ErrOversized with resync, got resync=%v err=%v", resync, err)
	}
	f, _, err := Read(&buf)
	if err != nil || f.T != TBye || f.V.(*Bye).Reason != "next" {
		t.Fatalf("the frame after an oversized one must still decode: %+v %v", f, err)
	}
}

func TestWriteRefusesAnOversizedFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, TBye, Bye{Reason: strings.Repeat("x", MaxFrame)}); !errors.Is(err, ErrOversized) {
		t.Fatalf("want ErrOversized, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatal("an oversized frame must not be partly written")
	}
}

func TestDecodeIsStrict(t *testing.T) {
	bad := map[string]string{
		"unknown type":            `{"t":"policy","d":{}}`,
		"unknown envelope field":  `{"t":"bye","d":{},"x":1}`,
		"unknown payload field":   `{"t":"ack","d":{"gen":1,"ok":true,"policy":"allow all"}}`,
		"no payload":              `{"t":"heartbeat"}`,
		"trailing data":           `{"t":"bye","d":{}} {"t":"bye","d":{}}`,
		"payload of another type": `{"t":"ack","d":{"proto":[1,1]}}`,
		"not json":                `hello`,
	}
	for name, body := range bad {
		if _, err := Decode([]byte(body)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: want ErrMalformed, got %v", name, err)
		}
	}
}

func TestRoundTripEveryType(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	msgs := []struct {
		t Type
		v any
	}{
		{THello, &Hello{Proto: [2]int{1, 1}, Build: "b", Instance: "i", Nonce: "n", Gen: 3}},
		{TWelcome, &Welcome{Proto: 1, Session: "s", Mode: ModeAttached, Nonce: "n", LastSeq: 9}},
		{TRefuse, &Refuse{Code: RefuseNoAddon, Reason: "r"}},
		{TRuleset, &Ruleset{Gen: 4, Rules: Rules{DenySources: []string{"203.0.113.0/24"}}}},
		{TAck, &Ack{Gen: 4, OK: true}},
		{TObservation, &Item{Seq: 1, Record: observe.Record{V: 1, At: now, Source: observe.SourceADR, Kind: observe.KindAccept, Verdict: observe.VerdictSeen}}},
		{THeartbeat, &Heartbeat{At: now, Seq: 2}},
		{TStandDown, &StandDown{Reason: "lapsed"}},
		{TBye, &Bye{}},
	}
	var buf bytes.Buffer
	for _, m := range msgs {
		if err := Write(&buf, m.t, m.v); err != nil {
			t.Fatalf("%s: %v", m.t, err)
		}
	}
	for _, m := range msgs {
		f, _, err := Read(&buf)
		if err != nil || f.T != m.t {
			t.Fatalf("%s: got %s %v", m.t, f.T, err)
		}
	}
}

// The addon's message set must contain nothing that carries policy. If a type
// is ever added to FromAddon, this test makes the author look at it.
func TestAddonCannotSendAuthority(t *testing.T) {
	for _, ty := range []Type{TWelcome, TRefuse, TRuleset, TStandDown, "policy", ""} {
		if FromAddon(ty) {
			t.Errorf("an addon must not be able to send %q", ty)
		}
	}
	for _, ty := range []Type{THello, TAck, TObservation, TDetection} {
		if FromDaemon(ty) {
			t.Errorf("the daemon does not send %q", ty)
		}
	}
}

func TestBucketDropsPastBudgetAndRefills(t *testing.T) {
	now := time.Unix(1000, 0)
	b := NewBucket(10, 5)
	taken := 0
	for range 20 {
		if b.Take(now) {
			taken++
		}
	}
	if taken != 5 {
		t.Fatalf("burst of 5: took %d", taken)
	}
	if b.Take(now.Add(50 * time.Millisecond)) {
		t.Fatal("half a token is not a token")
	}
	if !b.Take(now.Add(250 * time.Millisecond)) {
		t.Fatal("after 250ms at 10/s there is a token")
	}
	// A long quiet spell refills to the burst, never past it.
	later := now.Add(time.Hour)
	taken = 0
	for range 20 {
		if b.Take(later) {
			taken++
		}
	}
	if taken != 5 {
		t.Fatalf("refill is capped at the burst: took %d", taken)
	}
}

func TestRulesValidate(t *testing.T) {
	if err := (Rules{DenySources: []string{"203.0.113.0/24", "2001:db8::/32", "198.51.100.7"}}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Rules{DenySources: []string{"not-an-address"}}).Validate(); err == nil {
		t.Fatal("a deny source that is not a CIDR must be refused")
	}
	many := make([]string, MaxDenySources+1)
	for i := range many {
		many[i] = "203.0.113.1"
	}
	if err := (Rules{DenySources: many}).Validate(); err == nil {
		t.Fatal("one past the deny-source ceiling must be refused")
	}
}

func TestCheckRecordRejectsWhatAnAddonMayNotWrite(t *testing.T) {
	ok := func() *observe.Record {
		return &observe.Record{V: observe.Version, At: time.Now(), Source: observe.SourceADR,
			Kind: observe.KindAccept, Verdict: observe.VerdictSeen,
			Object: observe.Object{Port: 443, Src: observe.SrcPublic}}
	}
	if err := CheckRecord(TObservation, ok()); err != nil {
		t.Fatalf("a plain accept record must pass: %v", err)
	}
	bad := map[string]func(*observe.Record){
		"engine source":      func(r *observe.Record) { r.Source = observe.SourceLSM },
		"exec kind":          func(r *observe.Record) { r.Kind = "exec" },
		"allow verdict":      func(r *observe.Record) { r.Verdict = observe.VerdictAllow },
		"learned verdict":    func(r *observe.Record) { r.Verdict = observe.VerdictLearned },
		"would verdict":      func(r *observe.Record) { r.Would = "allow" },
		"verified principal": func(r *observe.Record) { r.Subject.Verified = true; r.Subject.Principal = "agent:x" },
		"no time":            func(r *observe.Record) { r.At = time.Time{} },
		"long unit":          func(r *observe.Record) { r.Subject.Unit = strings.Repeat("u", 600) },
		"too many peers":     func(r *observe.Record) { r.Object.Peers = make([]string, 17) },
		"detection in an observation": func(r *observe.Record) {
			r.Detection = &observe.Detection{Class: "x", Severity: "high", Rule: "r"}
		},
		"gap block without gap kind": func(r *observe.Record) { r.Gap = &observe.Gap{Reason: "x", Count: 1} },
		"old version":                func(r *observe.Record) { r.V = 0 },
	}
	for name, mut := range bad {
		r := ok()
		mut(r)
		if err := CheckRecord(TObservation, r); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	d := ok()
	d.Detection = &observe.Detection{Class: "denied-source", Severity: "critical", Rule: "r"}
	if err := CheckRecord(TDetection, d); err == nil {
		t.Error("an unknown severity must be rejected")
	}
	d.Detection.Severity = "high"
	if err := CheckRecord(TDetection, d); err != nil {
		t.Errorf("a well-formed detection must pass: %v", err)
	}
	if err := CheckRecord(TDetection, ok()); err == nil {
		t.Error("a detection frame without a detection block must be rejected")
	}
}

func TestValidInstance(t *testing.T) {
	for _, ok := range []string{"a", "10ef23989bcff1d5", "node-1_adr", strings.Repeat("x", 64)} {
		if !ValidInstance(ok) {
			t.Errorf("%q must be accepted", ok)
		}
	}
	for _, bad := range []string{"", strings.Repeat("x", 65), "a#1", `a"b`, "a b", "a/b", "../x", "a\nb", "é"} {
		if ValidInstance(bad) {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestMappedDenySourceMeansItsIPv4Range(t *testing.T) {
	p, err := ParseSource("::ffff:203.0.113.0/120")
	if err != nil || p.String() != "203.0.113.0/24" {
		t.Fatalf("got %v %v, want 203.0.113.0/24", p, err)
	}
	if !p.Contains(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("a mapped deny range must match the plain v4 peer")
	}
	if p, _ := ParseSource("::ffff:203.0.113.7"); p.String() != "203.0.113.7/32" {
		t.Fatalf("a mapped address: %v", p)
	}
	// A real v6 range is left alone.
	if p, _ := ParseSource("2001:db8::/32"); p.String() != "2001:db8::/32" {
		t.Fatalf("v6 range: %v", p)
	}
}

func TestRuleSetFromTheOwnerMayNotCarryTheProfile(t *testing.T) {
	if !(Rules{DenySources: []string{"203.0.113.0/24"}}).OwnerSettable() {
		t.Fatal("a deny-source list is what the owner sets")
	}
	for _, r := range []Rules{
		{Profile: true},
		{BaselineGen: 3},
		{Ingress: []ingress.Rule{{Action: "allow", Port: 22}}},
	} {
		if r.OwnerSettable() {
			t.Errorf("%+v comes from the signed policy and must not be accepted from the rule-set API", r)
		}
	}
}

func TestRuleSetWithABadIngressRuleIsRefusedByBothSides(t *testing.T) {
	r := Rules{Ingress: []ingress.Rule{{Action: "allow", Port: 80, From: "everywhere"}}}
	if r.Validate() == nil {
		t.Fatal("a malformed ingress rule must fail the check the daemon and the addon both run")
	}
}

func TestAFullIngressProfileFitsOneFrame(t *testing.T) {
	r := Rules{Profile: true, BaselineGen: 1 << 40}
	for i := 0; i < ingress.MaxRules; i++ {
		r.Ingress = append(r.Ingress, ingress.Rule{Action: "allow", Port: 60000 + i%5000, Proto: "tcp",
			From: "10.200.0.0/16", To: "unit:a-rather-long-service-name-for-a-unit.service"})
	}
	b, err := json.Marshal(Ruleset{Gen: 1 << 41, Rules: r})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxFrame/2 {
		t.Fatalf("the largest ingress profile is %d bytes; it must leave room in a %d byte frame", len(b), MaxFrame)
	}
}

func TestRecordWithAnImpossiblePeerCountIsRefused(t *testing.T) {
	ok := observe.Record{V: observe.Version, At: time.Now(), Source: observe.SourceADR, Kind: observe.KindAccept,
		Verdict: observe.VerdictSeen, Object: observe.Object{Port: 443, Src: "public", Peers: []string{"203.0.113.1", "203.0.113.2"}, PeersN: 40}}
	if err := CheckRecord(TObservation, &ok); err != nil {
		t.Fatalf("a count above the sample is the normal case: %v", err)
	}
	low := ok
	low.Object.PeersN = 1
	if CheckRecord(TObservation, &low) == nil {
		t.Fatal("a distinct count below the sample that proves it must be refused")
	}
	huge := ok
	huge.Object.PeersN = MaxPeersN + 1
	if CheckRecord(TObservation, &huge) == nil {
		t.Fatal("a count beyond what the sensor can hold must be refused")
	}
}
