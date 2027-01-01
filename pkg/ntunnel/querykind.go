package ntunnel

import (
	"strings"
	"unicode"
)

// firstKeyword returns the upper-cased first SQL keyword of q, skipping
// leading whitespace and comments ("-- ...", "# ...", "/* ... */"). It
// returns "" when no keyword is found.
func firstKeyword(q string) string {
	i := 0
	n := len(q)
	for i < n {
		c := q[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v' {
			i++
			continue
		}
		// Line comments: -- ... or # ...
		if c == '#' || (c == '-' && i+1 < n && q[i+1] == '-') {
			if c == '-' {
				i += 2
			} else {
				i++
			}
			for i < n && q[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment /* ... */
		if c == '/' && i+1 < n && q[i+1] == '*' {
			i += 2
			for i+1 < n && !(q[i] == '*' && q[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			continue
		}
		break
	}
	start := i
	for i < n && (unicode.IsLetter(rune(q[i])) || q[i] == '_') {
		i++
	}
	return strings.ToUpper(q[start:i])
}

// isQuerySQL reports whether stmt should be executed through Query (returns
// rows) rather than Exec (returns affected rows / last insert id).
// withReturning forces Query so PostgreSQL INSERT/UPDATE/DELETE ... RETURNING
// rows are not discarded by lib/pq's simpleExec.
func isQuerySQL(stmt string, withReturning bool) bool {
	kw := firstKeyword(stmt)
	switch kw {
	case "SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH", "VALUES", "TABLE", "CALL", "FETCH":
		return true
	case "PRAGMA":
		// SQLite: PRAGMA can both return rows (PRAGMA table_info) and set
		// values. Query works for both; readRows simply yields none for setters.
		return true
	}
	if withReturning && strings.Contains(strings.ToUpper(stmt), "RETURNING") {
		return kw != "BEGIN" && kw != "COMMIT" && kw != "ROLLBACK" && kw != "SAVEPOINT" && kw != "RELEASE"
	}
	return false
}
