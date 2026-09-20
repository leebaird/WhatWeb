package migration

import "github.com/leebaird/WhatWeb/internal/program"

// repairHook applies the explicitly approved detector crash fixes. These are
// narrow transformations recorded alongside each original source digest.
func repairHook(name string, node *program.Node) *program.Node {
	if node == nil {
		return nil
	}
	for i, child := range node.Args {
		node.Args[i] = repairHook(name, child)
	}
	switch name {
	case "Spiceworks":
		if node.Op == "if" && len(node.Args) == 3 {
			condition := node.Args[0]
			if condition != nil && condition.Op == "unary" && condition.Text == "!" && len(condition.Args) == 1 {
				call := condition.Args[0]
				if call != nil && call.Op == "call" && call.Text == "nil?" && len(call.Args) == 1 && call.Args[0].Text == "version" {
					return node.Args[1]
				}
			}
		}
	case "Polycom-SoundPoint":
		if node.Op == "call" && node.Text == "to_s" && len(node.Args) == 1 && node.Args[0].Op == "call" && node.Args[0].Text == "scan" {
			return &program.Node{Op: "call", Text: "first", Args: []*program.Node{{Op: "call", Text: "flatten", Args: node.Args}}}
		}
	}
	switch name {
	case "Aruba-Mobility-Controller-Config-File", "EverFocus-CCTV", "Microsoft-Office-XML", "pcextreme", "Polycom-SoundPoint", "PROLiNK-Router", "SpinetiX-Hyper-Media-Player":
		if node.Op == "binary" && node.Text == "+" && len(node.Args) == 2 {
			right := node.Args[1]
			if (right.Op == "call" && right.Text == "flatten") || (name == "Aruba-Mobility-Controller-Config-File" && right.Op == "var" && right.Text == "accounts") || (name == "Microsoft-Office-XML" && right.Op == "var" && right.Text == "version") {
				return &program.Node{Op: "call", Text: "prefix", Args: []*program.Node{right, node.Args[0]}}
			}
		}
	}
	return node
}

func corrections(name string) []string {
	switch name {
	case "Sophos-Email-Appliance":
		return []string{"Extract the redirect hostname from parsed Server and Location headers without depending on wire order or casing."}
	case "phpFox":
		return []string{"Decode the Base64 generator value without relying on an unloaded module."}
	case "Spiceworks":
		return []string{"Extract the matched logo version without testing an undefined variable."}
	case "Aruba-Mobility-Controller-Config-File", "EverFocus-CCTV", "Microsoft-Office-XML", "pcextreme", "Polycom-SoundPoint", "PROLiNK-Router", "SpinetiX-Hyper-Media-Player":
		return []string{"Apply string prefixes to each captured value instead of concatenating a string and an array."}
	}
	return nil
}
