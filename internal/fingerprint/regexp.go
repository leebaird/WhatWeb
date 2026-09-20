package fingerprint

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// Pattern implements the regular-expression semantics used by bundled rules
// using Go's linear-time regexp engine. Source is retained for verbose output.
type Pattern struct {
	Source  string
	Options int
	expr    *regexp.Regexp
	after   *regexp.Regexp
	empty   *syntax.Regexp
}

func CompilePattern(source string, options int) (*Pattern, error) {
	if options & ^(1|2|4|16|32) != 0 {
		return nil, fmt.Errorf("unsupported regexp options %d", options)
	}
	pattern := &Pattern{Source: source, Options: options}
	if options&2 != 0 {
		source = extendedPattern(source)
	}
	flags := "(?m" // Ruby ^ and $ are line anchors, even without /m.
	if options&1 != 0 {
		flags += "i"
	}
	if options&4 != 0 { // Ruby /m means dot matches newline.
		flags += "s"
	}
	flags += ")"
	// These two bundled Proxmox rules use a terminal lookahead. Keep it as
	// a separate anchored condition so it neither consumes bytes nor changes
	// captures, unlike deleting it or replacing it with a consuming suffix.
	for _, suffix := range []string{`(?=[^}]*"release"\s*:\s*"[a-z])`, `(?=[^}]*"release"\s*:\s*"\d)`} {
		if strings.HasSuffix(source, suffix) {
			var err error
			pattern.after, err = regexp.Compile(flags + `\A(?:` + suffix[3:len(suffix)-1] + `)`)
			if err != nil {
				return nil, err
			}
			source = strings.TrimSuffix(source, suffix)
			break
		}
	}
	// Spiceworks uses a possessive modifier on an exact seven-digit
	// repetition. Its length cannot backtrack, so the modifier is redundant.
	source = strings.ReplaceAll(source, `([\d]{7}+)`, `([\d]{7})`)
	// Ruby treats an exact repetition followed by ? as optional, not lazy.
	// The two Rails asset rules are the bundled uses of this construct.
	source = strings.ReplaceAll(source, `\w{32}?`, `(?:\w{32})?`)
	expression, err := regexp.Compile(flags + source)
	if err != nil {
		return nil, fmt.Errorf("compile pattern: %w", err)
	}
	pattern.expr = expression
	pattern.empty, err = syntax.Parse(flags+source, syntax.Perl)
	if err != nil {
		return nil, err
	}
	return pattern, nil
}

func (p *Pattern) Match(text string) bool {
	if p.after == nil {
		return p.expr.MatchString(text)
	}
	return len(p.FindAll(text, 1)) != 0
}

// FindAll includes the full match in element zero. Unmatched groups are nil,
// which is distinct from a group that matched the empty string.
func (p *Pattern) FindAll(text string, limit int) [][]*string {
	var result [][]*string
	for _, positions := range p.FindAllIndex(text, limit) {
		groups := make([]*string, len(positions)/2)
		for i := range groups {
			start, end := positions[i*2], positions[i*2+1]
			if start >= 0 {
				value := text[start:end]
				groups[i] = &value
			}
		}
		result = append(result, groups)
	}
	return result
}

// FindAllIndex returns byte ranges, including each captured group's range.
func (p *Pattern) FindAllIndex(text string, limit int) [][]int {
	var result [][]int
	if limit == 0 {
		return result
	}
	count := limit
	if p.after != nil {
		count = -1
	}
	positionsList := p.expr.FindAllStringSubmatchIndex(text, count)
	for i, positions := range positionsList {
		if p.after != nil && !p.after.MatchString(text[positions[1]:]) {
			continue
		}
		result = append(result, positions)
		if limit >= 0 && len(result) >= limit {
			break
		}
		// Go omits an empty match immediately following a nonempty match;
		// Ruby's scan includes it. Restore it only at the original text offset,
		// retaining anchor and word-boundary context.
		end := positions[1]
		if positions[0] != end && (i+1 == len(positionsList) || positionsList[i+1][0] > end) {
			groups := make([]int, len(positions))
			for i := range groups {
				groups[i] = -1
			}
			before, after := rune(-1), rune(-1)
			if end > 0 {
				before, _ = utf8.DecodeLastRuneInString(text[:end])
			}
			if end < len(text) {
				after, _ = utf8.DecodeRuneInString(text[end:])
			}
			if emptyMatch(p.empty, syntax.EmptyOpContext(before, after), end, groups) && (p.after == nil || p.after.MatchString(text[end:])) {
				groups[0], groups[1] = end, end
				result = append(result, groups)
				if limit >= 0 && len(result) >= limit {
					break
				}
			}
		}
	}
	return result
}

func emptyMatch(node *syntax.Regexp, context syntax.EmptyOp, offset int, groups []int) bool {
	switch node.Op {
	case syntax.OpEmptyMatch:
		return true
	case syntax.OpBeginLine:
		return context&syntax.EmptyBeginLine != 0
	case syntax.OpEndLine:
		return context&syntax.EmptyEndLine != 0
	case syntax.OpBeginText:
		return context&syntax.EmptyBeginText != 0
	case syntax.OpEndText:
		return context&syntax.EmptyEndText != 0
	case syntax.OpWordBoundary:
		return context&syntax.EmptyWordBoundary != 0
	case syntax.OpNoWordBoundary:
		return context&syntax.EmptyNoWordBoundary != 0
	case syntax.OpCapture:
		if !emptyMatch(node.Sub[0], context, offset, groups) {
			return false
		}
		groups[node.Cap*2], groups[node.Cap*2+1] = offset, offset
		return true
	case syntax.OpConcat:
		for _, child := range node.Sub {
			if !emptyMatch(child, context, offset, groups) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, child := range node.Sub {
			candidate := append([]int(nil), groups...)
			if emptyMatch(child, context, offset, candidate) {
				copy(groups, candidate)
				return true
			}
		}
	case syntax.OpStar, syntax.OpQuest:
		if node.Flags&syntax.NonGreedy == 0 {
			candidate := append([]int(nil), groups...)
			if emptyMatch(node.Sub[0], context, offset, candidate) {
				copy(groups, candidate)
			}
		}
		return true
	case syntax.OpPlus:
		return emptyMatch(node.Sub[0], context, offset, groups)
	case syntax.OpRepeat:
		if node.Min == 0 {
			return true
		}
		return emptyMatch(node.Sub[0], context, offset, groups)
	}
	return false
}

func extendedPattern(source string) string {
	var result strings.Builder
	class := false
	for i := 0; i < len(source); i++ {
		c := source[i]
		if c == '\\' && i+1 < len(source) {
			result.WriteByte(c)
			i++
			result.WriteByte(source[i])
			continue
		}
		switch c {
		case '[':
			class = true
		case ']':
			class = false
		}
		if !class && c == '#' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if !class && strings.ContainsRune(" \t\r\n\f\v", rune(c)) {
			continue
		}
		result.WriteByte(c)
	}
	return result.String()
}
