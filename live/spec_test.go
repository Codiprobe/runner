package live

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSpecBecomesAPolicy(t *testing.T) {
	now := time.Now()
	s := Spec{Environment: "staging", From: now, Until: now.Add(time.Hour), Classes: []string{"access_control"}, Budget: 10, PerSecond: 2,
		Writes: []Write{{Methods: []string{"POST"}, Prefix: "/api/test/"}}}
	p, err := s.Policy()
	if err != nil || p.Budget != 10 || len(p.Writes) != 1 {
		t.Fatalf("%+v, %v", p, err)
	}
	for name, change := range map[string]func(*Spec){
		"unknown class":  func(s *Spec) { s.Classes = []string{"denial_of_service"} },
		"no class":       func(s *Spec) { s.Classes = nil },
		"unknown method": func(s *Spec) { s.Writes = []Write{{Methods: []string{"CONNECT"}, Prefix: "/"}} },
		"no budget":      func(s *Spec) { s.Budget = 0 },
	} {
		bad := s
		change(&bad)
		if _, err := bad.Policy(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWatchStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	px, _, _ := setup(t, Policy{})
	var calls atomic.Int32
	Watch(ctx, px, time.Millisecond, 3, func(context.Context) (string, error) {
		if calls.Add(1) == 4 {
			return "stopped from the dashboard by Luuk", nil
		}
		return "", nil
	})
	if px.Stopped() != "stopped from the dashboard by Luuk" {
		t.Errorf("after a stop: %q", px.Stopped())
	}

	px, _, _ = setup(t, Policy{})
	Watch(ctx, px, time.Millisecond, 3, func(context.Context) (string, error) { return "", errors.New("offline") })
	if !strings.Contains(px.Stopped(), "did not answer 3 times") {
		t.Errorf("without answers: %q", px.Stopped())
	}
	if ctx.Err() != nil {
		t.Error("Watch did not return by itself")
	}
}
