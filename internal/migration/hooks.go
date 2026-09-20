package migration

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/leebaird/WhatWeb/internal/program"
)

type hookToken struct {
	text    string
	literal *program.Node
	pos     int
}
type hookParser struct {
	source  string
	pos     int
	current hookToken
	err     error
	depth   int
}

func CompileHook(source string, start int) (*program.Node, error) {
	p := &hookParser{source: source, pos: start}
	p.next()
	code := p.sequence("end")
	p.require("end")
	if p.err != nil {
		return nil, p.err
	}
	return code, nil
}

func (p *hookParser) fail(message string) {
	if p.err == nil {
		p.err = fmt.Errorf("byte %d: %s (near %q)", p.current.pos, message, p.current.text)
	}
}

func (p *hookParser) next() {
	if p.err != nil {
		return
	}
	for p.pos < len(p.source) {
		c := p.source[p.pos]
		if c == ' ' || c == '\t' || c == '\r' {
			p.pos++
			continue
		}
		if c == '#' {
			for p.pos < len(p.source) && p.source[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		if c == '\\' && p.pos+1 < len(p.source) && p.source[p.pos+1] == '\n' {
			p.pos += 2
			continue
		}
		if (p.pos == 0 || p.source[p.pos-1] == '\n') && strings.HasPrefix(p.source[p.pos:], "=begin") {
			end := strings.Index(p.source[p.pos:], "\n=end")
			if end < 0 {
				p.fail("unterminated comment")
				return
			}
			p.pos += end + len("\n=end")
			continue
		}
		break
	}
	p.current = hookToken{pos: p.pos}
	if p.pos == len(p.source) {
		p.current.text = "eof"
		return
	}
	start := p.pos
	c := p.source[p.pos]
	if c == '\'' || c == '"' {
		p.current.literal = p.literal(c, c, false)
		p.current.text = "literal"
		return
	}
	if strings.HasPrefix(p.source[p.pos:], "%w|") {
		p.pos += 3
		end := strings.IndexByte(p.source[p.pos:], '|')
		if end < 0 {
			p.fail("unterminated word list")
			return
		}
		array := &program.Node{Op: "array"}
		for word := range strings.FieldsSeq(p.source[p.pos : p.pos+end]) {
			array.Args = append(array.Args, &program.Node{Op: "string", Text: word})
		}
		p.pos += end + 1
		p.current.literal, p.current.text = array, "literal"
		return
	}
	if c == '/' || (c == '%' && strings.HasPrefix(p.source[p.pos:], "%r")) {
		if c == '%' {
			p.pos += 2
		}
		if p.pos >= len(p.source) {
			p.fail("missing pattern delimiter")
			return
		}
		open := p.source[p.pos]
		close := open
		switch open {
		case '{':
			close = '}'
		case '(':
			close = ')'
		case '[':
			close = ']'
		case '<':
			close = '>'
		}
		p.current.literal = p.literal(open, close, true)
		p.current.text = "literal"
		return
	}
	if c >= '0' && c <= '9' {
		for p.pos < len(p.source) && p.source[p.pos] >= '0' && p.source[p.pos] <= '9' {
			p.pos++
		}
		if p.pos+1 < len(p.source) && p.source[p.pos] == '.' && p.source[p.pos+1] >= '0' && p.source[p.pos+1] <= '9' {
			p.pos++
			for p.pos < len(p.source) && p.source[p.pos] >= '0' && p.source[p.pos] <= '9' {
				p.pos++
			}
		}
		number, err := strconv.ParseFloat(p.source[start:p.pos], 64)
		if err != nil {
			p.err = err
			return
		}
		p.current.text = "literal"
		p.current.literal = &program.Node{Op: "number", Number: number}
		return
	}
	if identifierByte(c) || c == '@' || c == '$' {
		p.pos++
		for p.pos < len(p.source) && identifierByte(p.source[p.pos]) {
			p.pos++
		}
		if p.pos < len(p.source) && (p.source[p.pos] == '?' || p.source[p.pos] == '!') {
			p.pos++
		}
		p.current.text = p.source[start:p.pos]
		return
	}
	for _, op := range []string{"=~", "!~", "==", "!=", "<=", ">=", "<<", "&&", "||", "=>", "::", "+=", "-=", "**", ".."} {
		if strings.HasPrefix(p.source[p.pos:], op) {
			p.pos += len(op)
			p.current.text = op
			return
		}
	}
	p.pos++
	p.current.text = string(c)
}

func (p *hookParser) take(text string) bool {
	if p.current.text == text && p.err == nil {
		p.next()
		return true
	}
	return false
}
func (p *hookParser) require(text string) {
	if !p.take(text) {
		p.fail("expected " + text)
	}
}
func (p *hookParser) lines() {
	for p.err == nil && (p.current.text == "\n" || p.current.text == ";") {
		p.next()
	}
}
func (p *hookParser) isStop(stops []string) bool {
	return slices.Contains(stops, p.current.text)
}

func (p *hookParser) sequence(stops ...string) *program.Node {
	result := &program.Node{Op: "sequence"}
	p.lines()
	for p.err == nil && p.current.text != "eof" && !p.isStop(stops) {
		start := p.current.pos
		result.Args = append(result.Args, p.statement())
		if p.current.pos == start {
			p.fail("parser made no progress")
			break
		}
		p.lines()
	}
	return result
}

func (p *hookParser) statement() *program.Node {
	var result *program.Node
	switch p.current.text {
	case "if", "unless":
		invert := p.current.text == "unless"
		p.next()
		result = p.conditional(invert)
	case "begin":
		p.next()
		body := p.sequence("rescue", "end")
		var fallback *program.Node
		if p.take("rescue") {
			if p.current.text != "\n" && p.current.text != ";" {
				p.fail("typed rescue requires native implementation")
			}
			fallback = p.sequence("end")
		}
		p.require("end")
		result = &program.Node{Op: "rescue", Args: []*program.Node{body, fallback}}
	case "return", "break", "next":
		kind := p.current.text
		p.next()
		result = &program.Node{Op: kind}
		if !p.endExpression() {
			result.Args = append(result.Args, p.expression(0))
		}
	default:
		result = p.expression(0)
		if p.take(",") {
			left := &program.Node{Op: "array", Args: []*program.Node{result}}
			for {
				left.Args = append(left.Args, p.expression(11))
				if !p.take(",") {
					break
				}
			}
			p.require("=")
			right := p.expression(0)
			if p.take(",") {
				values := &program.Node{Op: "array", Args: []*program.Node{right}}
				for {
					values.Args = append(values.Args, p.expression(0))
					if !p.take(",") {
						break
					}
				}
				right = values
			}
			result = &program.Node{Op: "assign", Args: []*program.Node{left, right}}
		}
	}
	if p.current.text == "if" || p.current.text == "unless" {
		invert := p.current.text == "unless"
		p.next()
		condition := p.expression(0)
		if invert {
			condition = &program.Node{Op: "unary", Text: "!", Args: []*program.Node{condition}}
		}
		result = &program.Node{Op: "if", Args: []*program.Node{condition, result, nil}}
	}
	if p.take("rescue") {
		result = &program.Node{Op: "rescue", Args: []*program.Node{result, p.expression(0)}}
	}
	return result
}

func (p *hookParser) conditional(invert bool) *program.Node {
	condition := p.expression(0)
	p.take("then")
	p.lines()
	if invert {
		condition = &program.Node{Op: "unary", Text: "!", Args: []*program.Node{condition}}
	}
	body := p.sequence("else", "elsif", "end")
	var other *program.Node
	if p.take("elsif") {
		other = p.conditional(false)
	} else {
		if p.take("else") {
			other = p.sequence("end")
		}
		p.require("end")
	}
	return &program.Node{Op: "if", Args: []*program.Node{condition, body, other}}
}

var precedences = map[string]int{"=": 10, "+=": 10, "-=": 10, "or": 12, "and": 14, "||": 20, "&&": 25, "..": 30, "==": 40, "!=": 40, "=~": 40, "!~": 40, "<": 45, "<=": 45, ">": 45, ">=": 45, "<<": 50, "+": 60, "-": 60, "*": 70, "/": 70, "**": 80}

func (p *hookParser) expression(minimum int) *program.Node {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > 128 {
		p.fail("expression nesting exceeds 128")
		return nil
	}
	left := p.primary()
	for p.err == nil {
		switch p.current.text {
		case ".", "::":
			p.next()
			name := p.current.text
			p.next()
			if left != nil && left.Op == "constant" && len(name) > 0 && name[0] >= 'A' && name[0] <= 'Z' {
				left = &program.Node{Op: "constant", Text: left.Text + "::" + name}
				continue
			}
			call := &program.Node{Op: "call", Text: name, Args: []*program.Node{left}}
			if p.take("(") {
				call.Args = append(call.Args, p.arguments(")")...)
			} else if p.startsArgument() {
				call.Args = append(call.Args, p.expression(51))
			}
			left = call
			continue
		case "[":
			p.next()
			left = &program.Node{Op: "index", Args: append([]*program.Node{left}, p.arguments("]")...)}
			continue
		case "(":
			if left == nil || left.Op != "var" {
				p.fail("unsupported callable expression")
				return left
			}
			p.next()
			left = &program.Node{Op: "call", Text: left.Text, Args: append([]*program.Node{{Op: "constant", Text: "Global"}}, p.arguments(")")...)}
			continue
		case "do", "{":
			if left == nil || left.Op != "call" {
				break
			}
			close := "end"
			if p.current.text == "{" {
				close = "}"
			}
			p.next()
			var names []string
			if p.take("|") {
				for p.err == nil && p.current.text != "|" {
					names = append(names, p.current.text)
					p.next()
					if !p.take(",") {
						break
					}
				}
				p.require("|")
			}
			body := p.sequence(close)
			p.require(close)
			left.Args = append(left.Args, &program.Node{Op: "block", Text: strings.Join(names, ","), Args: []*program.Node{body}})
			continue
		}
		precedence := precedences[p.current.text]
		if precedence == 0 || precedence < minimum {
			return left
		}
		op := p.current.text
		p.next()
		p.lines()
		nextMinimum := precedence + 1
		if precedence == 10 {
			nextMinimum = precedence
		}
		right := p.expression(nextMinimum)
		switch op {
		case "=":
			left = &program.Node{Op: "assign", Args: []*program.Node{left, right}}
		case "+=", "-=":
			left = &program.Node{Op: "assign", Args: []*program.Node{left, {Op: "binary", Text: op[:1], Args: []*program.Node{left, right}}}}
		default:
			left = &program.Node{Op: "binary", Text: op, Args: []*program.Node{left, right}}
		}
	}
	return left
}

func (p *hookParser) primary() *program.Node {
	if p.err != nil {
		return nil
	}
	token := p.current
	p.next()
	if token.literal != nil {
		return token.literal
	}
	switch token.text {
	case "nil":
		return &program.Node{Op: "nil"}
	case "true":
		return &program.Node{Op: "bool", Number: 1}
	case "false":
		return &program.Node{Op: "bool"}
	case "!", "not", "-":
		minimum := 81
		if token.text == "not" {
			minimum = 30
		}
		return &program.Node{Op: "unary", Text: token.text, Args: []*program.Node{p.expression(minimum)}}
	case ":":
		name := p.current.text
		p.next()
		return &program.Node{Op: "symbol", Text: name}
	case "(":
		p.lines()
		value := p.expression(0)
		p.lines()
		p.require(")")
		return value
	case "[":
		return &program.Node{Op: "array", Args: p.arguments("]")}
	case "{":
		result := &program.Node{Op: "object"}
		p.lines()
		for p.err == nil && !p.take("}") {
			key := p.expression(11)
			if key != nil && key.Op == "var" && p.take(":") {
				key = &program.Node{Op: "symbol", Text: key.Text}
			} else {
				p.require("=>")
			}
			p.lines()
			value := p.expression(0)
			result.Args = append(result.Args, key, value)
			p.lines()
			if !p.take(",") {
				p.require("}")
				break
			}
			p.lines()
		}
		return result
	case "eof", "\n", "end":
		p.fail("expected expression")
		return nil
	}
	if len(token.text) > 0 && (identifierByte(token.text[0]) || token.text[0] == '@' || token.text[0] == '$') {
		kind := "var"
		if token.text[0] >= 'A' && token.text[0] <= 'Z' {
			kind = "constant"
		}
		result := &program.Node{Op: kind, Text: token.text}
		if token.text == "randstr" {
			return &program.Node{Op: "call", Text: token.text, Args: []*program.Node{{Op: "constant", Text: "Global"}}}
		}
		if kind == "var" && p.startsArgument() {
			return &program.Node{Op: "call", Text: token.text, Args: []*program.Node{{Op: "constant", Text: "Global"}, p.expression(51)}}
		}
		return result
	}
	p.fail("unsupported primary " + token.text)
	return nil
}

func (p *hookParser) arguments(close string) []*program.Node {
	var args []*program.Node
	p.lines()
	for p.err == nil && !p.take(close) {
		value := p.expression(0)
		if p.take("=>") {
			object := &program.Node{Op: "object"}
			for p.err == nil {
				p.lines()
				object.Args = append(object.Args, value, p.expression(0))
				p.lines()
				if !p.take(",") {
					break
				}
				p.lines()
				if p.current.text == close {
					break
				}
				value = p.expression(0)
				p.require("=>")
			}
			args = append(args, object)
			p.require(close)
			return args
		}
		args = append(args, value)
		p.lines()
		if !p.take(",") {
			p.require(close)
			break
		}
		p.lines()
	}
	return args
}

func (p *hookParser) startsArgument() bool {
	return p.current.literal != nil || strings.HasPrefix(p.current.text, "@") || strings.HasPrefix(p.current.text, "$")
}
func (p *hookParser) endExpression() bool {
	switch p.current.text {
	case "\n", ";", "end", "else", "elsif", "if", "unless", "}", "eof":
		return true
	}
	return false
}

func nodeValue(value any) *program.Node {
	switch value := value.(type) {
	case nil:
		return &program.Node{Op: "nil"}
	case string:
		return &program.Node{Op: "string", Text: value}
	case int:
		return &program.Node{Op: "number", Number: float64(value)}
	case float64:
		return &program.Node{Op: "number", Number: value}
	case bool:
		result := &program.Node{Op: "bool"}
		if value {
			result.Number = 1
		}
		return result
	case map[string]any:
		if source, ok := value["regexp"].(string); ok {
			options, _ := value["options"].(int)
			return &program.Node{Op: "regex", Text: source, Number: float64(options)}
		}
	}
	return nil
}
