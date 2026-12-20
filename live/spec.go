package live

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Spec is the live part of a scope as the control plane signs it: what a person confirmed for one live test.
type Spec struct {
	Environment string    `json:"environment"`
	From        time.Time `json:"from"`
	Until       time.Time `json:"until"`
	Classes     []string  `json:"classes"`
	Budget      int       `json:"budget"`
	PerSecond   int       `json:"per_second"`
	Writes      []Write   `json:"writes"`
	Contact     Contact   `json:"contact"`
}

// Contact is who to call during the window.
type Contact struct {
	Name  string `json:"name"`
	Phone string `json:"phone"`
}

// Classes are the test classes a scope can allow, in the order of the module document.
var Classes = []string{"access_control", "authentication", "injection", "ssrf_files", "business_logic", "configuration"}

var writeMethods = []string{"POST", "PUT", "PATCH", "DELETE"}

// Policy turns the confirmed spec into the rules of the scope proxy. It refuses a spec this runner does not understand.
func (s Spec) Policy() (Policy, error) {
	if len(s.Classes) == 0 {
		return Policy{}, errors.New("the live part allows no test class")
	}
	for _, c := range s.Classes {
		if !slices.Contains(Classes, c) {
			return Policy{}, fmt.Errorf("unknown test class %q: a newer runner may be needed", c)
		}
	}
	for _, w := range s.Writes {
		for _, m := range w.Methods {
			if !slices.Contains(writeMethods, m) {
				return Policy{}, fmt.Errorf("write rule %q: unknown method %q", w.Prefix, m)
			}
		}
	}
	p := Policy{Environment: s.Environment, From: s.From, Until: s.Until, Budget: s.Budget, PerSecond: s.PerSecond, Writes: s.Writes}
	return p, p.Validate()
}

// Watch asks the control plane every interval whether the run may go on, and stops the proxy for good when it may not:
// when someone pressed stop, or when the answer did not come for misses checks in a row. It returns when the proxy is
// stopped or ctx ends.
func Watch(ctx context.Context, px *Proxy, every time.Duration, misses int, check func(context.Context) (stop string, err error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	failed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if px.Stopped() != "" {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, every)
		reason, err := check(cctx)
		cancel()
		switch {
		case err != nil:
			if failed++; failed >= misses {
				px.Stop(fmt.Sprintf("the control plane did not answer %d times in a row (%v)", failed, err))
				return
			}
		case reason != "":
			px.Stop(reason)
			return
		default:
			failed = 0
		}
	}
}
