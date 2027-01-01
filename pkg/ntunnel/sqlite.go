package ntunnel

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/wzshiming/anyproxy/internal/config"
)

// Database file signatures used to classify the target file, matching
// ntunnel_sqlite.php.
const (
	sqlite2Signature = "** This file contains an SQLite 2.1 database **"
	sqlite3Signature = "SQLite format 3"
)

// DetectFileStatus results, mirroring the PHP script's FileDoesNotExist etc.
const (
	fileDoesNotExist   = iota // missing or not a regular file
	fileCannotBeOpened        // exists but unreadable
	fileIsSQLite2             // SQLite 2 format (unsupported)
	fileIsSQLite3             // SQLite 3 format
	fileIsInvalid             // encrypted or not a SQLite database
)

func statusName(status int) string {
	switch status {
	case fileDoesNotExist:
		return "does not exist"
	case fileCannotBeOpened:
		return "cannot be opened"
	case fileIsSQLite2:
		return "SQLite 2 file"
	case fileIsSQLite3:
		return "SQLite 3 file"
	case fileIsInvalid:
		return "invalid or encrypted"
	default:
		return "unknown"
	}
}

// detectFileStatus classifies path by its first bytes.
func detectFileStatus(path string) int {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fileDoesNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return fileCannotBeOpened
	}
	defer f.Close()

	buf := make([]byte, len(sqlite2Signature))
	n, _ := io.ReadFull(f, buf)
	buf = buf[:n]

	switch {
	case bytes.HasPrefix(buf, []byte(sqlite2Signature)):
		return fileIsSQLite2
	case len(buf) == 0 || bytes.HasPrefix(buf, []byte(sqlite3Signature)):
		return fileIsSQLite3
	default:
		return fileIsInvalid
	}
}

// sqlitePathToDSN builds a modernc.org/sqlite DSN for a plain filesystem
// path. The driver splits the DSN on the first '?' (unless it starts with
// "file:"), so a path containing '?' has to go through a file: URI.
func sqlitePathToDSN(path string) string {
	if strings.ContainsAny(path, "?#%") {
		p := strings.ReplaceAll(path, "\\", "/")
		p = strings.ReplaceAll(p, "%", "%25")
		p = strings.ReplaceAll(p, "#", "%23")
		p = strings.ReplaceAll(p, "?", "%3F")
		return "file:" + p
	}
	return path
}

// handleSQLite serves one ntunnel_sqlite.php request. It writes the full
// response payload into p.
func handleSQLite(ctx context.Context, p *protoWriter, logger *log.Logger, form map[string][]string, cfg *config.NTunnelConfig) {
	get := func(key string) string {
		if v := form[key]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	has := func(key string) bool {
		_, ok := form[key]
		return ok
	}
	queries := formQueries(form)

	fail := func(errno int, msg string) {
		logger.Printf("sqlite: error %d: %s", errno, msg)
		p.errorResponse(versionSQLite, errno, msg)
	}

	action := get("actn")
	if (action == "2" || action == "3") && !has("version") {
		fail(202, "invalid parameters")
		return
	}
	if action == "Q" && len(queries) == 0 {
		fail(202, "invalid parameters")
		return
	}
	decodeQueries(queries, get("encodeBase64") == "1")

	file := get("dbfile")
	if err := cfg.CheckSQLitePath(file); err != nil {
		fail(202, err.Error())
		return
	}
	status := detectFileStatus(file)
	logger.Printf("sqlite: action=%q file=%q status=%s queries=%d", action, file, statusName(status), len(queries))

	if action == "2" || action == "3" {
		if status != fileDoesNotExist {
			fail(202, "Datbase file exists already") // original script typo kept on purpose
			return
		}
		if action == "2" {
			fail(203, "SQLite2 is not supported on the server")
			return
		}
		serveSQLite3(ctx, p, logger, action, file, queries)
		return
	}

	switch status {
	case fileDoesNotExist:
		fail(202, "Database file does not exist")
	case fileCannotBeOpened:
		fail(202, "Database file cannot be opened")
	case fileIsSQLite2:
		fail(203, "SQLite2 is not supported on the server")
	case fileIsSQLite3:
		serveSQLite3(ctx, p, logger, action, file, queries)
	case fileIsInvalid:
		fail(202, "Database file is encrypted or invalid")
	}
}

// serveSQLite3 opens dbfile on a single *sql.Conn (so changes(),
// last_insert_rowid() and transactions behave like the PHP script) and
// serves actn C / 3 / Q.
func serveSQLite3(ctx context.Context, p *protoWriter, logger *log.Logger, action, path string, queries []string) {
	db, err := sql.Open("sqlite", sqlitePathToDSN(path))
	if err != nil {
		logger.Printf("sqlite: open %q: %v", path, err)
		p.errorResponse(versionSQLite, 202, err.Error())
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		logger.Printf("sqlite: connect %q: %v", path, err)
		p.errorResponse(versionSQLite, 202, err.Error())
		return
	}
	defer conn.Close()

	switch action {
	case "C":
		version, err := sqliteVersion(ctx, conn)
		if err != nil {
			logger.Printf("sqlite: sqlite_version(): %v", err)
			p.errorResponse(versionSQLite, 202, err.Error())
			return
		}
		logger.Printf("sqlite: connected, version %s", version)
		p.header(versionSQLite, 0)
		p.connInfo(version, version, version)
	case "3":
		if _, err := conn.ExecContext(ctx, "VACUUM"); err != nil {
			logger.Printf("sqlite: VACUUM on new database failed: %v", err)
		}
		version, err := sqliteVersion(ctx, conn)
		if err != nil {
			logger.Printf("sqlite: sqlite_version(): %v", err)
			p.errorResponse(versionSQLite, 202, err.Error())
			return
		}
		logger.Printf("sqlite: created database, version %s", version)
		p.header(versionSQLite, 0)
		p.connInfo(version, version, version)
	case "Q":
		p.header(versionSQLite, 0)
		runSQLiteQueries(ctx, p, logger, conn, queries)
	default:
		logger.Printf("sqlite: unknown action %q, returning empty header", action)
		p.header(versionSQLite, 0)
	}
}

func sqliteVersion(ctx context.Context, conn *sql.Conn) (string, error) {
	var version string
	if err := conn.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		return "", err
	}
	return version, nil
}

func runSQLiteQueries(ctx context.Context, p *protoWriter, logger *log.Logger, conn *sql.Conn, queries []string) {
	for i, query := range queries {
		if query == "" {
			logger.Printf("sqlite: query #%d skipped (empty)", i+1)
			continue
		}
		logger.Printf("sqlite: query #%d: %s", i+1, sqlForLog(query))
		start := time.Now()

		errno := 0
		errMsg := ""
		var columns []string
		var data [][]cell

		rows, err := conn.QueryContext(ctx, query)
		if err != nil {
			errno = sqliteErrCode(err)
			errMsg = err.Error()
		} else {
			columns, err = rows.Columns()
			if err != nil {
				errno = sqliteErrCode(err)
				errMsg = err.Error()
			} else if len(columns) > 0 {
				data, err = readSQLiteRows(rows, len(columns))
				if err != nil {
					errno = sqliteErrCode(err)
					errMsg = err.Error()
				}
			}
			rows.Close()
		}

		affectedRows, insertID := sqliteChanges(ctx, conn)

		p.resultSetHeader(int64(errno), affectedRows, insertID, int64(len(columns)), int64(len(data)))
		if errno != 0 {
			p.blockString(errMsg)
		} else if len(columns) > 0 {
			fields := make([]field, 0, len(columns))
			for _, name := range columns {
				fields = append(fields, field{
					name:   name,
					table:  "",
					typ:    typeNull, // PHP script hardcodes SQLITE3_NULL here
					flags:  0,
					length: 0,
				})
			}
			p.fieldsHeader(fields)
			p.data(data, true)
		} else {
			p.blockString("")
		}
		if i < len(queries)-1 {
			p.w.WriteByte(0x01)
		} else {
			p.w.WriteByte(0x00)
		}
		if errno != 0 {
			logger.Printf("sqlite: query #%d errno=%d: %s (%s)", i+1, errno, errMsg, time.Since(start).Round(time.Microsecond))
		} else {
			logger.Printf("sqlite: query #%d fields=%d rows=%d affected=%d insertid=%d (%s)",
				i+1, len(columns), len(data), affectedRows, insertID, time.Since(start).Round(time.Microsecond))
		}
	}
}

func readSQLiteRows(rows *sql.Rows, numFields int) ([][]cell, error) {
	data := make([][]cell, 0, 16)
	values := make([]any, numFields)
	ptrs := make([]any, numFields)
	for i := range values {
		ptrs[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return data, err
		}
		row := make([]cell, numFields)
		for i, v := range values {
			row[i] = makeCell(v)
		}
		data = append(data, row)
	}
	return data, rows.Err()
}

// makeCell maps a driver value to its wire bytes and SQLite storage class:
// NULL->5, int64->INTEGER(1), float64->FLOAT(2), string/time->TEXT(3),
// []byte->BLOB(4).
func makeCell(v any) cell {
	switch x := v.(type) {
	case nil:
		return cell{typ: typeNull, isNull: true}
	case int64:
		return cell{typ: typeInteger, value: []byte(strconv.FormatInt(x, 10))}
	case float64:
		return cell{typ: typeFloat, value: []byte(strconv.FormatFloat(x, 'g', -1, 64))}
	case bool:
		if x {
			return cell{typ: typeInteger, value: []byte("1")}
		}
		return cell{typ: typeInteger, value: []byte("0")}
	case string:
		return cell{typ: typeText, value: []byte(x)}
	case []byte:
		return cell{typ: typeBlob, value: x}
	case time.Time:
		return cell{typ: typeText, value: []byte(x.Format("2006-01-02 15:04:05.999999999-07:00"))}
	default:
		return cell{typ: typeText, value: []byte(fmt.Sprint(x))}
	}
}

// sqliteChanges returns the connection's changes() and last_insert_rowid().
// Even after a failed statement they keep the previous values, matching the
// PHP SQLite3::changes()/lastInsertRowID() behavior.
func sqliteChanges(ctx context.Context, conn *sql.Conn) (int64, int64) {
	var affected, insertID int64
	if err := conn.QueryRowContext(ctx, "SELECT changes(), last_insert_rowid()").Scan(&affected, &insertID); err != nil {
		return 0, 0
	}
	return affected, insertID
}

// sqliteErrCode extracts the SQLite error code (modernc's error implements
// Code() int); falls back to 1 (SQLITE_ERROR).
func sqliteErrCode(err error) int {
	var coder interface{ Code() int }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	return 1
}

func sqlForLog(query string) string {
	if len(query) <= 400 {
		return query
	}
	return query[:400] + fmt.Sprintf(" ...(%d bytes total)", len(query))
}
