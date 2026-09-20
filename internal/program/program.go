// Package program implements the bounded, data-only control flow used by
// converted detector hooks. Programs have no filesystem, process, or dynamic
// code-loading operations. Network access is provided explicitly by the host.
package program

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/leebaird/WhatWeb/internal/fingerprint"
)

// Node is one expression in a detector program. Programs are generated from
// reviewed source during migration; the scanner never evaluates source text.
type Node struct {
	Op     string  `json:"op"`
	Text   string  `json:"text,omitempty"`
	Number float64 `json:"number,omitempty"`
	Args   []*Node `json:"args,omitempty"`
	regex  *fingerprint.Pattern
}

type Value struct {
	Kind   string
	Text   string
	Number float64
	Bool   bool
	Items  []*Value
	Fields map[string]*Value
	Keys   []string
	Regex  *fingerprint.Pattern
	Native any
}

func Text(value string) *Value      { return &Value{Kind: "string", Text: value} }
func Number(value float64) *Value   { return &Value{Kind: "number", Number: value} }
func Bool(value bool) *Value        { return &Value{Kind: "bool", Bool: value} }
func Array(values ...*Value) *Value { return &Value{Kind: "array", Items: values} }
func Object() *Value                { return &Value{Kind: "object", Fields: make(map[string]*Value)} }

func (v *Value) Set(key string, value *Value) {
	if _, exists := v.Fields[key]; !exists {
		v.Keys = append(v.Keys, key)
	}
	v.Fields[key] = value
}

func (v *Value) Truth() bool { return v != nil && (v.Kind != "bool" || v.Bool) }

func (v *Value) String() string {
	if v == nil {
		return ""
	}
	switch v.Kind {
	case "string", "symbol", "constant":
		return v.Text
	case "number":
		return strconv.FormatFloat(v.Number, 'f', -1, 64)
	case "bool":
		return strconv.FormatBool(v.Bool)
	case "array", "object":
		return v.Inspect()
	default:
		return v.Text
	}
}

func (v *Value) Inspect() string {
	if v == nil {
		return "nil"
	}
	switch v.Kind {
	case "string":
		return strconv.Quote(v.Text)
	case "symbol":
		return ":" + v.Text
	case "array":
		parts := make([]string, len(v.Items))
		for i, item := range v.Items {
			parts[i] = item.Inspect()
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case "object":
		parts := make([]string, 0, len(v.Keys))
		for _, key := range v.Keys {
			parts = append(parts, strconv.Quote(key)+"=>"+v.Fields[key].Inspect())
		}
		return "{" + strings.Join(parts, ", ") + "}"
	default:
		return v.String()
	}
}

type Host interface {
	Call(context.Context, *Value, string, []*Value) (*Value, error)
}

// Prepare compiles all static patterns before workers share a program.
func Prepare(node *Node) error {
	return prepare(node, 0)
}

func prepare(node *Node, depth int) error {
	if node == nil {
		return nil
	}
	if depth > 128 {
		return errors.New("program nesting exceeds 128")
	}
	count := len(node.Args)
	valid := true
	switch node.Op {
	case "nil", "string", "symbol", "constant", "number", "bool", "var", "regex":
		valid = count == 0
	case "dynamic_regex", "unary", "block":
		valid = count == 1
	case "assign", "binary", "rescue":
		valid = count == 2
	case "if":
		valid = count == 3
	case "call":
		valid = count >= 1
		for _, arg := range node.Args {
			valid = valid && arg != nil
		}
	case "index":
		valid = count >= 2 && count <= 3
	case "object":
		valid = count%2 == 0
	case "interpolate", "sequence", "array", "return", "break", "next":
	default:
		valid = false
	}
	if !valid || (node.Op == "assign" && node.Args[0] == nil) {
		return fmt.Errorf("invalid %q program expression", node.Op)
	}
	if node.Op == "regex" {
		pattern, err := fingerprint.CompilePattern(node.Text, int(node.Number))
		if err != nil {
			return err
		}
		node.regex = pattern
	}
	for _, arg := range node.Args {
		if err := prepare(arg, depth+1); err != nil {
			return err
		}
	}
	return nil
}

type State struct {
	Context  context.Context
	Host     Host
	Vars     map[string]*Value
	Steps    int
	MaxSteps int
	depth    int
	groups   []*Value
}

type flow struct {
	kind  string
	value *Value
}

func (f *flow) Error() string { return f.kind }

func (s *State) Run(node *Node) (*Value, error) {
	if s.Context == nil {
		return nil, errors.New("missing program context")
	}
	if s.MaxSteps == 0 {
		s.MaxSteps = 1_000_000
	}
	if s.Vars == nil {
		s.Vars = make(map[string]*Value)
	}
	value, err := s.eval(node)
	var control *flow
	if errors.As(err, &control) && control.kind == "return" {
		return control.value, nil
	}
	return value, err
}

func (s *State) eval(node *Node) (*Value, error) {
	if node == nil {
		return nil, nil
	}
	s.Steps++
	if s.Steps > s.MaxSteps {
		return nil, errors.New("detector operation limit exceeded")
	}
	if err := s.Context.Err(); err != nil {
		return nil, err
	}
	s.depth++
	defer func() { s.depth-- }()
	if s.depth > 128 {
		return nil, errors.New("detector recursion limit exceeded")
	}
	switch node.Op {
	case "nil":
		return nil, nil
	case "string", "symbol", "constant":
		return &Value{Kind: node.Op, Text: node.Text}, nil
	case "interpolate":
		values, err := s.values(node.Args)
		if err != nil {
			return nil, err
		}
		var result strings.Builder
		for _, value := range values {
			result.WriteString(value.String())
		}
		return Text(result.String()), nil
	case "dynamic_regex":
		if len(node.Args) != 1 {
			return nil, errors.New("invalid dynamic pattern")
		}
		value, err := s.eval(node.Args[0])
		if err != nil {
			return nil, err
		}
		if len(value.String()) > 64*1024 {
			return nil, errors.New("pattern size exceeds limit")
		}
		pattern, err := fingerprint.CompilePattern(value.String(), int(node.Number))
		if err != nil {
			return nil, err
		}
		return &Value{Kind: "regex", Regex: pattern}, nil
	case "number":
		return Number(node.Number), nil
	case "bool":
		return Bool(node.Number != 0), nil
	case "regex":
		if node.regex == nil {
			return nil, errors.New("unprepared detector pattern")
		}
		return &Value{Kind: "regex", Regex: node.regex}, nil
	case "var":
		if strings.HasPrefix(node.Text, "$") {
			index, err := strconv.Atoi(node.Text[1:])
			if err == nil && index >= 0 && index < len(s.groups) {
				return s.groups[index], nil
			}
			return nil, nil
		}
		return s.Vars[node.Text], nil
	case "sequence":
		var result *Value
		for _, child := range node.Args {
			value, err := s.eval(child)
			if err != nil {
				return nil, err
			}
			result = value
		}
		return result, nil
	case "array":
		values, err := s.values(node.Args)
		return Array(values...), err
	case "object":
		if len(node.Args)%2 != 0 {
			return nil, errors.New("invalid object expression")
		}
		values, err := s.values(node.Args)
		if err != nil {
			return nil, err
		}
		result := Object()
		for i := 0; i < len(values); i += 2 {
			result.Set(values[i].String(), values[i+1])
		}
		return result, nil
	case "if":
		if len(node.Args) != 3 {
			return nil, errors.New("invalid conditional")
		}
		condition, err := s.eval(node.Args[0])
		if err != nil {
			return nil, err
		}
		if condition.Truth() {
			return s.eval(node.Args[1])
		}
		return s.eval(node.Args[2])
	case "return", "break", "next":
		values, err := s.values(node.Args)
		if err != nil {
			return nil, err
		}
		var value *Value
		if len(values) == 1 {
			value = values[0]
		} else if len(values) > 1 {
			value = Array(values...)
		}
		return nil, &flow{kind: node.Op, value: value}
	case "assign":
		if len(node.Args) != 2 {
			return nil, errors.New("invalid assignment")
		}
		value, err := s.eval(node.Args[1])
		if err != nil {
			return nil, err
		}
		return value, s.assign(node.Args[0], value)
	case "call":
		return s.call(node)
	case "index":
		values, err := s.values(node.Args)
		if err != nil {
			return nil, err
		}
		if len(values) < 2 {
			return nil, errors.New("invalid index expression")
		}
		return index(values[0], values[1:])
	case "unary":
		if len(node.Args) != 1 {
			return nil, errors.New("invalid unary expression")
		}
		value, err := s.eval(node.Args[0])
		if err != nil {
			return nil, err
		}
		switch node.Text {
		case "!", "not":
			return Bool(!value.Truth()), nil
		case "-":
			if value != nil && value.Kind == "number" {
				return Number(-value.Number), nil
			}
		}
		return nil, fmt.Errorf("unsupported unary operator %q", node.Text)
	case "binary":
		return s.binary(node)
	case "rescue":
		if len(node.Args) != 2 {
			return nil, errors.New("invalid rescue expression")
		}
		value, err := s.eval(node.Args[0])
		var control *flow
		if err == nil || errors.As(err, &control) || s.Context.Err() != nil {
			return value, err
		}
		return s.eval(node.Args[1])
	default:
		return nil, fmt.Errorf("unknown detector operation %q", node.Op)
	}
}

func (s *State) values(nodes []*Node) ([]*Value, error) {
	values := make([]*Value, 0, len(nodes))
	for _, node := range nodes {
		value, err := s.eval(node)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

func (s *State) assign(node *Node, value *Value) error {
	switch node.Op {
	case "var":
		s.Vars[node.Text] = value
		return nil
	case "array":
		items := []*Value{value}
		if value != nil && value.Kind == "array" {
			items = value.Items
		}
		for i, child := range node.Args {
			var item *Value
			if i < len(items) {
				item = items[i]
			}
			if err := s.assign(child, item); err != nil {
				return err
			}
		}
		return nil
	case "index":
		values, err := s.values(node.Args)
		if err != nil {
			return err
		}
		if len(values) != 2 || values[0] == nil {
			return errors.New("invalid indexed assignment")
		}
		if values[0].Kind == "object" {
			values[0].Set(values[1].String(), value)
			return nil
		}
	case "call":
		if len(node.Args) == 1 && s.Host != nil {
			receiver, err := s.eval(node.Args[0])
			if err != nil {
				return err
			}
			_, err = s.Host.Call(s.Context, receiver, node.Text+"=", []*Value{value})
			return err
		}
	}
	return errors.New("unsupported assignment destination")
}
