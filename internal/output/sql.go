package output

import (
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/leebaird/WhatWeb/internal/catalog"
)

// Hex literals retain arbitrary target strings without relying on MySQL's
// backslash escaping mode. No observed content becomes SQL syntax.
func sqlText(text string) string {
	return "CONVERT(X'" + hex.EncodeToString([]byte(text)) + "' USING utf8mb4)"
}
func sqlSchema(definitions []catalog.Plugin) string {
	var out strings.Builder
	out.WriteString(`CREATE TABLE plugins (plugin_id int NOT NULL AUTO_INCREMENT, name varchar(255) NOT NULL, PRIMARY KEY (plugin_id), UNIQUE (name));
CREATE TABLE targets (target_id int NOT NULL AUTO_INCREMENT, target varchar(2048) NOT NULL, status varchar(10), PRIMARY KEY (target_id), UNIQUE (target, status));
CREATE TABLE scans (scan_id int NOT NULL AUTO_INCREMENT, config_id int NOT NULL, plugin_id int NOT NULL, target_id int NOT NULL, version varchar(255), os varchar(255), string varchar(1024), account varchar(1024), model varchar(1024), firmware varchar(1024), module varchar(1024), filepath varchar(1024), certainty varchar(10), PRIMARY KEY (scan_id));
CREATE TABLE request_configs (config_id int NOT NULL AUTO_INCREMENT, value TEXT NOT NULL, PRIMARY KEY (config_id));
`)
	names := []string{"Custom-Plugin", "Grep"}
	for _, definition := range definitions {
		names = append(names, definition.Name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	for _, name := range names {
		out.WriteString("INSERT IGNORE INTO plugins (name) VALUES (" + sqlText(name) + ");\n")
	}
	return out.String()
}
func sqlRecord(record Record) string {
	var out strings.Builder
	target, status := sqlText(record.Target), sqlText(statusNumber(record))
	out.WriteString("INSERT IGNORE INTO targets (status,target) VALUES (" + status + "," + target + ");\n")
	for _, name := range slices.Sorted(maps.Keys(record.Plugins)) {
		plugin := sqlText(name)
		out.WriteString("INSERT IGNORE INTO plugins (name) VALUES (" + plugin + ");\n")
		values := []string{"(SELECT target_id FROM targets WHERE target = " + target + " AND status = " + status + ")", "@whatweb_config_id", "(SELECT plugin_id FROM plugins WHERE name = " + plugin + ")"}
		for _, field := range append(slices.Clone(Fields), "certainty") {
			values = append(values, sqlText(joined(record.Plugins[name][field])))
		}
		out.WriteString("INSERT INTO scans (target_id,config_id,plugin_id,version,os,string,account,model,firmware,module,filepath,certainty) VALUES (" + strings.Join(values, ",") + ");\n")
	}
	return out.String()
}
