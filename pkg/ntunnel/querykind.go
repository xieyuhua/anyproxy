package ntunnel

import (
	"strings"
	"unicode"
)

// firstKeyword 返回 q 中首个大写 SQL 关键字，跳过前导空白与注释
// （"-- ..."、"# ..."、"/* ... */"）；找不到关键字时返回 ""。
// firstKeyword returns the upper-cased first SQL keyword of q, skipping
// leading whitespace and comments ("-- ...", "# ...", "/* ... */"). It
// returns "" when no keyword is found.
func firstKeyword(q string) string {
	i := 0
	n := len(q)
	// 跳过前导空白与各类注释，定位到语句正文起点。
	for i < n {
		c := q[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v' {
			i++
			continue
		}
		// 行注释：-- ... 或 # ...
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
		// 块注释 /* ... */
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
	// 关键字只由字母与下划线组成。
	for i < n && (unicode.IsLetter(rune(q[i])) || q[i] == '_') {
		i++
	}
	return strings.ToUpper(q[start:i])
}

// isQuerySQL 判断 stmt 应通过 Query（返回结果行）还是 Exec（返回影响行数/
// 最后插入 ID）执行。
// withReturning 为真时，含 RETURNING 的语句强制走 Query，避免 PostgreSQL 的
// INSERT/UPDATE/DELETE ... RETURNING 结果行被 lib/pq 的 simpleExec 丢弃。
// isQuerySQL reports whether stmt should be executed through Query (returns
// rows) rather than Exec (returns affected rows / last insert id).
// withReturning forces Query so PostgreSQL INSERT/UPDATE/DELETE ... RETURNING
// rows are not discarded by lib/pq's simpleExec.
func isQuerySQL(stmt string, withReturning bool) bool {
	// 根据首关键字判断是否为会返回结果集的语句。
	kw := firstKeyword(stmt)
	switch kw {
	case "SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH", "VALUES", "TABLE", "CALL", "FETCH":
		return true
	case "PRAGMA":
		// SQLite：PRAGMA 既可能返回行（PRAGMA table_info）也可能设置值。
		// 走 Query 两者都可行；设置型 PRAGMA 在 readRows 中自然得到 0 行。
		// SQLite: PRAGMA can both return rows (PRAGMA table_info) and set
		// values. Query works for both; readRows simply yields none for setters.
		return true
	}
	// PostgreSQL 的 RETURNING 子句需要返回行，但事务控制语句除外。
	if withReturning && strings.Contains(strings.ToUpper(stmt), "RETURNING") {
		return kw != "BEGIN" && kw != "COMMIT" && kw != "ROLLBACK" && kw != "SAVEPOINT" && kw != "RELEASE"
	}
	return false
}
