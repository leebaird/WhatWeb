package migration

import (
	"context"
	"testing"

	"github.com/leebaird/WhatWeb/internal/program"
)

func TestHookPrograms(t *testing.T) {
	tests := []struct{ name, source, want string }{
		{"capture interpolation", `m=[]
if "CouchDB/1.2 (Erlang OTP/R14)" =~ /^CouchDB\/([^\s]+) \((Erlang OTP\/R[^\s^\)]+)\)$/
 m << {:version=>"#{$1}"}
 m << {:string=>"#{$2}"}
end
m
end`, `[{"version"=>"1.2"}, {"string"=>"Erlang OTP/R14"}]`},
		{"nested indexes and mutation", `m=[]
a="1234567".scan(/([0-9]{7})/)[0][0].insert(1,".").insert(3,".")
m << {:version=>a}
m
end`, `[{"version"=>"1.2.34567"}]`},
		{"table and destructure", `table=Hash["a"=>[["file","hash"]], "b"=>[["other","sum"]]]
m=[]
table.each do |key,value|
 m << key+value[0][0]
end
m
end`, `["afile", "bother"]`},
		{"regexp interpolation", `part="test"
a="match-test".scan(/match-(#{part})/)
a
end`, `[["test"]]`},
		{"postfix conditions", `m=[]
m << "yes" if 0
m << "no" unless false
m
end`, `["yes", "no"]`},
		{"nil capture", `"x" =~ /(x)(y)?/
[$1,$2,"#{$2}"]
end`, `["x", nil, ""]`},
		{"scope and iterators", `m=[]
(0..2).map {|x| m << x}
m
end`, `[0, 1, 2]`},
		{"substitution", `a="_a_".gsub(/_/,".")
b="abc".gsub!(/_/,".")
[a,b]
end`, `[".a.", nil]`},
		{"word list", `a=%w|a b c|
a.include?("b")
end`, `true`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, err := CompileHook(tt.source, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := program.Prepare(code); err != nil {
				t.Fatal(err)
			}
			state := program.State{Context: context.Background()}
			got, err := state.Run(code)
			if err != nil {
				t.Fatal(err)
			}
			if got.Inspect() != tt.want {
				t.Fatalf("got %s; want %s", got.Inspect(), tt.want)
			}
		})
	}
}

func FuzzCompileHook(f *testing.F) {
	for _, seed := range []string{"m=[]\nm\nend", "if true\n[1]\nend\nend", `["#{a}"]
end`, "a = %w|one two|\na\nend"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		code, err := CompileHook(source, 0)
		if err == nil {
			_ = program.Prepare(code)
		}
	})
}
