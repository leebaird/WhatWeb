package program

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func equal(a, b *Value) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case "number":
		return a.Number == b.Number
	case "bool":
		return a.Bool == b.Bool
	case "string", "symbol", "constant":
		return a.Text == b.Text
	case "array":
		return slices.EqualFunc(a.Items, b.Items, equal)
	case "object":
		if len(a.Fields) != len(b.Fields) {
			return false
		}
		for key, value := range a.Fields {
			other, ok := b.Fields[key]
			if !ok || !equal(value, other) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

func (s *State) binary(node *Node) (*Value, error) {
	if len(node.Args) != 2 {
		return nil, errors.New("invalid binary expression")
	}
	a, err := s.eval(node.Args[0])
	if err != nil {
		return nil, err
	}
	if node.Text == "&&" || node.Text == "and" {
		if !a.Truth() {
			return a, nil
		}
		return s.eval(node.Args[1])
	}
	if node.Text == "||" || node.Text == "or" {
		if a.Truth() {
			return a, nil
		}
		return s.eval(node.Args[1])
	}
	b, err := s.eval(node.Args[1])
	if err != nil {
		return nil, err
	}
	switch node.Text {
	case "==":
		return Bool(equal(a, b)), nil
	case "!=":
		return Bool(!equal(a, b)), nil
	case "=~", "!~":
		if a != nil && a.Kind == "regex" {
			a, b = b, a
		}
		if b == nil || b.Kind != "regex" {
			return nil, errors.New("match requires a pattern")
		}
		var groups [][]*string
		if a != nil {
			groups = b.Regex.FindAll(a.String(), 1)
		}
		s.groups = nil
		if len(groups) != 0 {
			s.groups = groupValues(groups[0])
		}
		if node.Text == "!~" {
			return Bool(len(groups) == 0), nil
		}
		if len(groups) == 0 {
			return nil, nil
		}
		return Number(0), nil // Callers use truthiness; zero is true.
	case "<<":
		if a != nil && a.Kind == "array" {
			a.Items = append(a.Items, b)
			return a, nil
		}
		if a != nil && a.Kind == "string" {
			a.Text += b.String()
			return a, nil
		}
	case "+":
		if a != nil && b != nil && a.Kind == "string" && b.Kind == "string" {
			return Text(a.Text + b.Text), nil
		}
		if a != nil && b != nil && a.Kind == "array" && b.Kind == "array" {
			return Array(append(slices.Clone(a.Items), b.Items...)...), nil
		}
	case "..":
		return &Value{Kind: "range", Items: []*Value{a, b}}, nil
	}
	if a != nil && b != nil && a.Kind == "number" && b.Kind == "number" {
		switch node.Text {
		case "+":
			return Number(a.Number + b.Number), nil
		case "-":
			return Number(a.Number - b.Number), nil
		case "*":
			return Number(a.Number * b.Number), nil
		case "/":
			if b.Number == 0 {
				return nil, errors.New("division by zero")
			}
			return Number(math.Floor(a.Number / b.Number)), nil
		case "**":
			return Number(math.Pow(a.Number, b.Number)), nil
		case "<":
			return Bool(a.Number < b.Number), nil
		case "<=":
			return Bool(a.Number <= b.Number), nil
		case ">":
			return Bool(a.Number > b.Number), nil
		case ">=":
			return Bool(a.Number >= b.Number), nil
		}
	}
	if a != nil && b != nil && a.Kind == "string" && b.Kind == "string" {
		switch node.Text {
		case "<":
			return Bool(a.Text < b.Text), nil
		case "<=":
			return Bool(a.Text <= b.Text), nil
		case ">":
			return Bool(a.Text > b.Text), nil
		case ">=":
			return Bool(a.Text >= b.Text), nil
		}
	}
	return nil, fmt.Errorf("unsupported operands for %s", node.Text)
}

func groupValues(groups []*string) []*Value {
	values := make([]*Value, len(groups))
	for i, group := range groups {
		if group != nil {
			values[i] = Text(*group)
		}
	}
	return values
}

func index(receiver *Value, args []*Value) (*Value, error) {
	if receiver == nil {
		return nil, errors.New("indexing nil")
	}
	if receiver.Kind == "object" {
		return receiver.Fields[args[0].String()], nil
	}
	if receiver.Kind == "constant" && receiver.Text == "Hash" && len(args) == 1 && args[0] != nil && args[0].Kind == "object" {
		return args[0], nil
	}
	if args[0] == nil {
		return nil, errors.New("nil index")
	}
	items := receiver.Items
	if receiver.Kind == "string" {
		for _, char := range receiver.Text {
			items = append(items, Text(string(char)))
		}
	}
	if receiver.Kind != "string" && receiver.Kind != "array" && receiver.Kind != "match" {
		return nil, errors.New("unsupported index receiver")
	}
	first := args[0]
	last := -1
	if first.Kind == "range" {
		if len(first.Items) != 2 || first.Items[0] == nil || first.Items[1] == nil {
			return nil, errors.New("invalid slice range")
		}
		last = int(first.Items[1].Number)
		first = first.Items[0]
		if last < 0 {
			last += len(items)
		}
		last++
	}
	if first.Kind != "number" {
		return nil, errors.New("non-numeric index")
	}
	start := int(first.Number)
	if start < 0 {
		start += len(items)
	}
	if start < 0 || start > len(items) {
		return nil, nil
	}
	if len(args) > 1 {
		if args[1] == nil || args[1].Kind != "number" {
			return nil, errors.New("invalid slice length")
		}
		last = start + int(args[1].Number)
	}
	if last < 0 {
		if start == len(items) {
			return nil, nil
		}
		return items[start], nil
	}
	if last < start {
		last = start
	}
	if last > len(items) {
		last = len(items)
	}
	if receiver.Kind == "string" {
		var out strings.Builder
		for _, item := range items[start:last] {
			out.WriteString(item.String())
		}
		return Text(out.String()), nil
	}
	return Array(slices.Clone(items[start:last])...), nil
}

func flatten(value *Value, result *[]*Value) {
	if value != nil && value.Kind == "array" {
		for _, item := range value.Items {
			flatten(item, result)
		}
		return
	}
	*result = append(*result, value)
}

func (s *State) call(node *Node) (*Value, error) {
	if len(node.Args) == 0 {
		return nil, errors.New("missing call receiver")
	}
	receiver, err := s.eval(node.Args[0])
	if err != nil {
		return nil, err
	}
	argsNodes := node.Args[1:]
	var block *Node
	if len(argsNodes) > 0 && argsNodes[len(argsNodes)-1].Op == "block" {
		block = argsNodes[len(argsNodes)-1]
		argsNodes = argsNodes[:len(argsNodes)-1]
	}
	args, err := s.values(argsNodes)
	if err != nil {
		return nil, err
	}
	if block != nil {
		return s.iterate(receiver, node.Text, args, block)
	}
	value, handled, err := s.method(receiver, node.Text, args)
	if handled || err != nil {
		return value, err
	}
	if s.Host != nil {
		return s.Host.Call(s.Context, receiver, node.Text, args)
	}
	return nil, fmt.Errorf("unsupported detector call %s", node.Text)
}

func (s *State) method(receiver *Value, name string, args []*Value) (*Value, bool, error) {
	result, handled, err := s.builtin(receiver, name, args)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", name, err)
	}
	return result, handled, nil
}

func (s *State) builtin(v *Value, name string, args []*Value) (*Value, bool, error) {
	switch name {
	case "nil?":
		return Bool(v == nil), true, nil
	case "to_s":
		if len(args) > 0 && v != nil && v.Kind == "number" {
			base := int(args[0].Number)
			if base < 2 || base > 36 {
				return nil, true, errors.New("invalid numeric base")
			}
			return Text(strconv.FormatInt(int64(v.Number), base)), true, nil
		}
		if v != nil && v.Kind == "match" && len(v.Items) > 0 {
			return v.Items[0], true, nil
		}
		return Text(v.String()), true, nil
	}
	if v == nil {
		return nil, false, nil
	}
	if name == "empty?" {
		return Bool((v.Kind == "string" && v.Text == "") || (v.Kind == "array" && len(v.Items) == 0) || (v.Kind == "object" && len(v.Fields) == 0)), true, nil
	}
	if name == "size" || name == "length" {
		size := len(v.Items)
		if v.Kind == "string" {
			size = utf8.RuneCountInString(v.Text)
		}
		if v.Kind == "object" {
			size = len(v.Fields)
		}
		return Number(float64(size)), true, nil
	}
	if v.Kind == "array" || v.Kind == "match" {
		switch name {
		case "prefix":
			if len(args) != 1 {
				return nil, true, errors.New("prefix expects one argument")
			}
			var items []*Value
			flatten(v, &items)
			for i, item := range items {
				items[i] = Text(args[0].String() + item.String())
			}
			return Array(items...), true, nil
		case "first":
			if len(v.Items) == 0 {
				return nil, true, nil
			}
			return v.Items[0], true, nil
		case "last":
			if len(v.Items) == 0 {
				return nil, true, nil
			}
			return v.Items[len(v.Items)-1], true, nil
		case "pop":
			if len(v.Items) == 0 {
				return nil, true, nil
			}
			item := v.Items[len(v.Items)-1]
			v.Items = v.Items[:len(v.Items)-1]
			return item, true, nil
		case "flatten", "flatten!":
			var items []*Value
			flatten(v, &items)
			if name == "flatten!" {
				v.Items = items
				return v, true, nil
			}
			return Array(items...), true, nil
		case "join":
			var parts []string
			var items []*Value
			flatten(v, &items)
			for _, item := range items {
				parts = append(parts, item.String())
			}
			sep := ""
			if len(args) > 0 {
				sep = args[0].String()
			}
			return Text(strings.Join(parts, sep)), true, nil
		case "uniq":
			var items []*Value
			for _, item := range v.Items {
				if !slices.ContainsFunc(items, func(old *Value) bool { return equal(old, item) }) {
					items = append(items, item)
				}
			}
			return Array(items...), true, nil
		case "sort":
			items := slices.Clone(v.Items)
			slices.SortStableFunc(items, func(a, b *Value) int {
				if a != nil && b != nil && a.Kind == "number" && b.Kind == "number" {
					return cmp.Compare(a.Number, b.Number)
				}
				return strings.Compare(a.String(), b.String())
			})
			return Array(items...), true, nil
		case "include?":
			if len(args) != 1 {
				return nil, true, errors.New("expected one argument")
			}
			return Bool(slices.ContainsFunc(v.Items, func(item *Value) bool { return equal(item, args[0]) })), true, nil
		case "push":
			v.Items = append(v.Items, args...)
			return v, true, nil
		case "compact":
			var items []*Value
			for _, item := range v.Items {
				if item != nil {
					items = append(items, item)
				}
			}
			return Array(items...), true, nil
		}
	}
	if v.Kind == "object" {
		switch name {
		case "keys":
			var items []*Value
			for _, key := range v.Keys {
				items = append(items, Text(key))
			}
			return Array(items...), true, nil
		case "values":
			var items []*Value
			for _, key := range v.Keys {
				items = append(items, v.Fields[key])
			}
			return Array(items...), true, nil
		}
	}
	if v.Kind == "string" {
		switch name {
		case "strip":
			return Text(strings.Trim(v.Text, "\x00\t\n\v\f\r ")), true, nil
		case "upcase", "upcase!":
			text := strings.ToUpper(v.Text)
			if name == "upcase!" {
				v.Text = text
				return v, true, nil
			}
			return Text(text), true, nil
		case "downcase", "downcase!":
			text := strings.ToLower(v.Text)
			if name == "downcase!" {
				v.Text = text
				return v, true, nil
			}
			return Text(text), true, nil
		case "include?":
			if len(args) != 1 {
				return nil, true, errors.New("expected one argument")
			}
			return Bool(strings.Contains(v.Text, args[0].String())), true, nil
		case "to_i":
			text := strings.TrimSpace(v.Text)
			end := 0
			for i, c := range text {
				if (c >= '0' && c <= '9') || (i == 0 && (c == '+' || c == '-')) {
					end = i + 1
				} else {
					break
				}
			}
			n, _ := strconv.ParseInt(text[:end], 10, 64)
			return Number(float64(n)), true, nil
		case "force_encoding":
			return v, true, nil
		case "encoding":
			return Text("UTF-8"), true, nil
		case "scan", "match", "match?":
			if len(args) != 1 || args[0] == nil || args[0].Kind != "regex" {
				return nil, true, errors.New("expected a pattern")
			}
			limit := 10_001
			if name != "scan" {
				limit = 1
			}
			groups := args[0].Regex.FindAll(v.Text, limit)
			if len(groups) > 10_000 {
				return nil, true, errors.New("pattern result limit exceeded")
			}
			s.groups = nil
			if name == "match?" {
				return Bool(len(groups) > 0), true, nil
			}
			if name == "match" {
				if len(groups) == 0 {
					return nil, true, nil
				}
				s.groups = groupValues(groups[0])
				return &Value{Kind: "match", Items: s.groups}, true, nil
			}
			var items []*Value
			for _, group := range groups {
				values := groupValues(group)
				s.groups = values
				if len(values) == 1 {
					items = append(items, values[0])
				} else {
					items = append(items, Array(values[1:]...))
				}
			}
			return Array(items...), true, nil
		case "split":
			result, err := split(v.Text, args)
			return result, true, err
		case "gsub", "gsub!":
			result, changed, err := substitute(v.Text, args)
			if err != nil {
				return nil, true, err
			}
			if name == "gsub!" {
				if !changed {
					return nil, true, nil
				}
				v.Text = result
				return v, true, nil
			}
			return Text(result), true, nil
		case "insert":
			if len(args) != 2 || args[0] == nil || args[0].Kind != "number" {
				return nil, true, errors.New("expected index and text")
			}
			chars := []rune(v.Text)
			index := int(args[0].Number)
			if index < 0 {
				index += len(chars) + 1
			}
			if index < 0 || index > len(chars) {
				return nil, true, errors.New("insertion index out of range")
			}
			v.Text = string(chars[:index]) + args[1].String() + string(chars[index:])
			return v, true, nil
		}
	}
	if v.Kind == "regex" && (name == "match" || name == "match?") && len(args) == 1 {
		return s.builtin(args[0], name, []*Value{v})
	}
	return nil, false, nil
}

func (s *State) iterate(receiver *Value, name string, args []*Value, block *Node) (*Value, error) {
	if receiver == nil {
		return nil, errors.New("iteration over nil")
	}
	if name == "scan" {
		values, _, err := s.builtin(receiver, "scan", args)
		if err != nil {
			return nil, err
		}
		if _, err := s.iterate(values, "each", nil, block); err != nil {
			return nil, err
		}
		return receiver, nil
	}
	if name != "each" && name != "map" {
		return nil, fmt.Errorf("unsupported iterator %s", name)
	}
	items := receiver.Items
	if receiver.Kind == "range" {
		if len(items) != 2 || items[0] == nil || items[1] == nil || items[0].Kind != "number" || items[1].Kind != "number" {
			return nil, errors.New("invalid numeric range")
		}
		first, last := int(items[0].Number), int(items[1].Number)
		if last-first > 100_000 {
			return nil, errors.New("iteration range exceeds limit")
		}
		items = nil
		for n := first; n <= last; n++ {
			items = append(items, Number(float64(n)))
		}
	}
	if receiver.Kind == "object" {
		for _, key := range receiver.Keys {
			items = append(items, Array(Text(key), receiver.Fields[key]))
		}
	}
	if receiver.Kind != "array" && receiver.Kind != "object" && receiver.Kind != "range" {
		return nil, errors.New("unsupported iteration receiver")
	}
	if len(block.Args) != 1 {
		return nil, errors.New("invalid iterator body")
	}
	parameters := strings.Split(block.Text, ",")
	old := make(map[string]*Value)
	present := make(map[string]bool)
	for _, name := range parameters {
		old[name], present[name] = s.Vars[name]
	}
	defer func() {
		for _, name := range parameters {
			if present[name] {
				s.Vars[name] = old[name]
			} else {
				delete(s.Vars, name)
			}
		}
	}()
	var mapped []*Value
	for _, item := range items {
		values := []*Value{item}
		if len(parameters) > 1 && item != nil && item.Kind == "array" {
			values = item.Items
		}
		for i, name := range parameters {
			var value *Value
			if i < len(values) {
				value = values[i]
			}
			s.Vars[name] = value
		}
		value, err := s.eval(block.Args[0])
		if control, ok := errors.AsType[*flow](err); ok {
			switch control.kind {
			case "next":
				mapped = append(mapped, control.value)
				continue
			case "break":
				return control.value, nil
			}
		}
		if err != nil {
			return nil, err
		}
		mapped = append(mapped, value)
	}
	if name == "map" {
		return Array(mapped...), nil
	}
	return receiver, nil
}
