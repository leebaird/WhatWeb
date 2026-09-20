package migration

import (
	"fmt"
	"strings"

	"github.com/leebaird/WhatWeb/internal/program"
)

// literal lowers interpolation to explicit concatenation. The resulting data
// contains expressions, never source strings to evaluate at scan time.
func (p *hookParser) literal(open, close byte, regex bool) *program.Node {
	p.pos++
	start := p.pos
	depth := 1
	var parts []*program.Node
	appendPart := func(end int) {
		raw := p.source[start:end]
		if regex {
			parts = append(parts, &program.Node{Op: "string", Text: raw})
			return
		}
		decoder := literalParser{source: string(open) + raw + string(close)}
		value, err := decoder.quoted()
		if err != nil {
			p.err = err
			return
		}
		parts = append(parts, nodeValue(value))
	}
	for p.pos < len(p.source) && p.err == nil {
		c := p.source[p.pos]
		if c == '\\' {
			p.pos += 2
			continue
		}
		if (regex || open == '"') && strings.HasPrefix(p.source[p.pos:], "#{") {
			appendPart(p.pos)
			expression := &hookParser{source: p.source, pos: p.pos + 2}
			expression.next()
			part := expression.expression(0)
			if expression.err != nil {
				p.err = expression.err
				return nil
			}
			if expression.current.text != "}" {
				p.err = fmt.Errorf("byte %d: unterminated interpolation", expression.current.pos)
				return nil
			}
			p.pos = expression.pos
			parts = append(parts, part)
			start = p.pos
			continue
		}
		if regex && open != close && c == open {
			depth++
		}
		if c == close {
			depth--
			if depth == 0 {
				appendPart(p.pos)
				p.pos++
				value := &program.Node{Op: "interpolate", Args: parts}
				if len(parts) == 1 {
					value = parts[0]
				}
				if !regex {
					return value
				}
				options := 0
				for p.pos < len(p.source) {
					switch p.source[p.pos] {
					case 'i':
						options |= 1
					case 'x':
						options |= 2
					case 'm':
						options |= 4
					case 'o':
					default:
						if value.Op == "string" {
							return &program.Node{Op: "regex", Text: value.Text, Number: float64(options)}
						}
						return &program.Node{Op: "dynamic_regex", Args: []*program.Node{value}, Number: float64(options)}
					}
					p.pos++
				}
				p.fail("unterminated hook")
				return nil
			}
		}
		p.pos++
	}
	p.fail("unterminated literal")
	return nil
}
