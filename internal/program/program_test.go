package program

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPrepareRejectsMalformedPrograms(t *testing.T) {
	for _, node := range []*Node{{Op: "unknown"}, {Op: "assign", Args: []*Node{nil, {Op: "string"}}}, {Op: "call", Args: []*Node{{Op: "string"}, nil}}, {Op: "if"}, {Op: "block"}} {
		if err := Prepare(node); err == nil {
			t.Errorf("accepted %#v", node)
		}
	}
	nested := &Node{Op: "nil"}
	for range 130 {
		nested = &Node{Op: "array", Args: []*Node{nested}}
	}
	if err := Prepare(nested); err == nil {
		t.Fatal("unbounded nesting accepted")
	}
}
func TestStateLimitsAndCancellation(t *testing.T) {
	node := &Node{Op: "sequence", Args: []*Node{{Op: "string", Text: "a"}, {Op: "string", Text: "b"}, {Op: "string", Text: "c"}}}
	state := State{Context: t.Context(), MaxSteps: 2}
	if _, err := state.Run(node); err == nil {
		t.Fatal("step limit ignored")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	state = State{Context: ctx}
	if _, err := state.Run(node); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	scan := &Node{Op: "call", Text: "scan", Args: []*Node{{Op: "var", Text: "body"}, {Op: "regex", Text: "x"}}}
	if err := Prepare(scan); err != nil {
		t.Fatal(err)
	}
	state = State{Context: t.Context(), Vars: map[string]*Value{"body": Text(strings.Repeat("x", 10001))}}
	if _, err := state.Run(scan); err == nil {
		t.Fatal("capture limit ignored")
	}
}
func TestShortCircuitAndRubyTruth(t *testing.T) {
	node := &Node{Op: "binary", Text: "or", Args: []*Node{{Op: "number", Number: 0}, {Op: "call", Text: "unavailable", Args: []*Node{{Op: "constant", Text: "Global"}}}}}
	if err := Prepare(node); err != nil {
		t.Fatal(err)
	}
	state := State{Context: t.Context()}
	got, err := state.Run(node)
	if err != nil || got == nil || got.Kind != "number" || got.Number != 0 {
		t.Fatalf("%#v %v", got, err)
	}
}
