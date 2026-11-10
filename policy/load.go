package policy

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Parse reads a YAML policy from bytes, normalizes it, and validates it. A
// policy that fails to parse or validate is returned as an error with no usable
// Policy, so a caller cannot accidentally run on a half-read, fall-open config.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("policy: parse yaml: %w", err)
	}
	p.Normalize()
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, nil
}

// Load reads and parses a policy file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(data)
}

// Marshal renders a policy back to YAML (round-trips Parse for tests and for
// writing a normalized file).
func Marshal(p *Policy) ([]byte, error) {
	return yaml.Marshal(p)
}
