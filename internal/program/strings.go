package program

import (
	"errors"
	"regexp"
	"strings"

	"github.com/leebaird/WhatWeb/internal/fingerprint"
)

func split(text string, args []*Value) (*Value, error) {
	if len(args) > 1 {
		return nil, errors.New("unsupported split arguments")
	}
	var parts []string
	switch {
	case len(args) == 0 || args[0].String() == " ":
		parts = strings.Fields(text)
	case args[0] != nil && args[0].Kind == "regex":
		offset := 0
		for _, pos := range args[0].Regex.FindAllIndex(text, 10_001) {
			if pos[0] == pos[1] {
				return nil, errors.New("empty split pattern")
			}
			parts = append(parts, text[offset:pos[0]])
			for i := 2; i < len(pos); i += 2 {
				if pos[i] >= 0 {
					parts = append(parts, text[pos[i]:pos[i+1]])
				}
			}
			offset = pos[1]
		}
		parts = append(parts, text[offset:])
	default:
		parts = strings.Split(text, args[0].String())
	}
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 10_000 {
		return nil, errors.New("split result limit exceeded")
	}
	values := make([]*Value, len(parts))
	for i, part := range parts {
		values[i] = Text(part)
	}
	return Array(values...), nil
}

func substitute(text string, args []*Value) (string, bool, error) {
	if len(args) != 2 || args[0] == nil || args[1] == nil || args[1].Kind != "string" {
		return "", false, errors.New("expected pattern and replacement")
	}
	pattern := args[0].Regex
	if args[0].Kind == "string" {
		var err error
		pattern, err = fingerprint.CompilePattern(regexp.QuoteMeta(args[0].Text), 0)
		if err != nil {
			return "", false, err
		}
	}
	if pattern == nil {
		return "", false, errors.New("invalid substitution pattern")
	}
	positions := pattern.FindAllIndex(text, 10_001)
	if len(positions) > 10_000 {
		return "", false, errors.New("substitution result limit exceeded")
	}
	var result strings.Builder
	offset := 0
	for _, pos := range positions {
		result.WriteString(text[offset:pos[0]])
		replacement := args[1].Text
		for i := 0; i < len(replacement); i++ {
			if replacement[i] != '\\' || i+1 == len(replacement) {
				result.WriteByte(replacement[i])
				continue
			}
			i++
			char := replacement[i]
			group := -1
			if char >= '0' && char <= '9' {
				group = int(char - '0')
			}
			if char == '&' {
				group = 0
			}
			switch {
			case group >= 0:
				if group*2+1 < len(pos) && pos[group*2] >= 0 {
					result.WriteString(text[pos[group*2]:pos[group*2+1]])
				}
			case char == '\\':
				result.WriteByte('\\')
			default:
				result.WriteByte('\\')
				result.WriteByte(char)
			}
		}
		offset = pos[1]
		if result.Len() > 32<<20 {
			return "", false, errors.New("substitution size limit exceeded")
		}
	}
	result.WriteString(text[offset:])
	return result.String(), len(positions) > 0, nil
}
