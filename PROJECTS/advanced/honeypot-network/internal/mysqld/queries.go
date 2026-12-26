/*
©AngelaMos | 2026
queries.go

Answers to the queries that attackers send first

A SELECT without a table is answered expression by expression from what
the server knows about itself and its client. A system variable that is
not listed has an empty value, as many real ones do. Every statement
without an answer of its own succeeds and returns no rows. That includes
a very long SELECT, because each expression costs memory for its column.
*/

package mysqld

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	systemDatabase  = "mysql"
	variablePrefix  = "@@"
	statementEnd    = "; \t\r\n"
	maxSelectLength = 4 << 10
)

var (
	selectList = regexp.MustCompile(
		`(?is)^SELECT\s+(.+?)(?:\s+LIMIT\s+\d+)?$`,
	)
	variableScope = regexp.MustCompile(`^@@(?:global|session)\.`)
)

type queryResult struct {
	columns []string
	rows    [][]string
}

func knownValues(version, hostname, client string) map[string]string {
	return map[string]string{
		"1":                         "1",
		"database()":                systemDatabase,
		"user()":                    client,
		"version()":                 version,
		"@@datadir":                 "/var/lib/mysql/",
		"@@hostname":                hostname,
		"@@port":                    "3306",
		"@@version":                 version,
		"@@version_comment":         "MySQL Community Server (GPL)",
		"@@version_compile_machine": "x86_64",
		"@@version_compile_os":      "Linux",
	}
}

func handleQuery(query string, known map[string]string) *queryResult {
	query = strings.Trim(query, statementEnd)
	if result := selectKnown(query, known); result != nil {
		return result
	}

	upper := strings.ToUpper(query)
	switch {
	case upper == "SHOW DATABASES":
		return &queryResult{
			columns: []string{"Database"},
			rows: [][]string{
				{"information_schema"},
				{systemDatabase},
				{"performance_schema"},
				{"sys"},
			},
		}

	case upper == "SHOW TABLES":
		return &queryResult{
			columns: []string{"Tables_in_mysql"},
			rows: [][]string{
				{"columns_priv"},
				{"db"},
				{"event"},
				{"func"},
				{"general_log"},
				{"help_category"},
				{"user"},
			},
		}

	case strings.Contains(upper, "INFORMATION_SCHEMA"):
		return &queryResult{
			columns: []string{"TABLE_NAME"},
			rows:    [][]string{},
		}

	case strings.HasPrefix(upper, "SHOW VARIABLES"):
		return &queryResult{
			columns: []string{"Variable_name", "Value"},
			rows:    variableRows(known),
		}
	}

	return nil
}

func selectKnown(
	query string, known map[string]string,
) *queryResult {
	if len(query) > maxSelectLength {
		return nil
	}
	list := selectList.FindStringSubmatch(query)
	if list == nil {
		return nil
	}

	var columns, row []string
	for expression := range strings.SplitSeq(list[1], ",") {
		expression = strings.TrimSpace(expression)
		name := variableScope.ReplaceAllString(
			strings.ToLower(expression), variablePrefix,
		)

		value, ok := known[name]
		if !ok && !strings.HasPrefix(name, variablePrefix) {
			return nil
		}
		columns = append(columns, expression)
		row = append(row, value)
	}
	return &queryResult{columns: columns, rows: [][]string{row}}
}

func variableRows(known map[string]string) [][]string {
	var rows [][]string
	for _, name := range slices.Sorted(maps.Keys(known)) {
		variable, ok := strings.CutPrefix(name, variablePrefix)
		if ok {
			rows = append(rows, []string{variable, known[name]})
		}
	}
	return rows
}
