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

// 用于判定目标文件类型的数据库文件签名，与 ntunnel_sqlite.php 一致。
// Database file signatures used to classify the target file, matching
// ntunnel_sqlite.php.
const (
	sqlite2Signature = "** This file contains an SQLite 2.1 database **"
	sqlite3Signature = "SQLite format 3"
)

// 文件检测结果，对应 PHP 脚本中的 FileDoesNotExist 等常量。
// DetectFileStatus results, mirroring the PHP script's FileDoesNotExist etc.
const (
	fileDoesNotExist   = iota // 文件不存在或不是普通文件（missing or not a regular file）
	fileCannotBeOpened        // 文件存在但无法读取（exists but unreadable）
	fileIsSQLite2             // SQLite 2 格式（不支持）（SQLite 2 format (unsupported)）
	fileIsSQLite3             // SQLite 3 格式（SQLite 3 format）
	fileIsInvalid             // 已加密或不是 SQLite 数据库（encrypted or not a SQLite database）
)

// statusName 返回文件检测状态的英文描述，用于日志输出。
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

// detectFileStatus 通过文件头几个字节判定 path 的类型：匹配 SQLite 2 签名、
// 空文件或匹配 "SQLite format 3" 签名分别归类，其余视为无效/加密文件。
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
	// 空文件也当作 SQLite 3（驱动打开时会新建库文件）。
	case len(buf) == 0 || bytes.HasPrefix(buf, []byte(sqlite3Signature)):
		return fileIsSQLite3
	default:
		return fileIsInvalid
	}
}

// sqlitePathToDSN 为普通文件系统路径构造 modernc.org/sqlite 的 DSN。
// 驱动会在第一个 '?' 处切分 DSN（除非以 "file:" 开头），因此路径中含有
// '?'、'#'、'%' 时必须转成 file: URI 并对这些字符做百分号编码。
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

// handleSQLite 处理一次 ntunnel_sqlite.php 请求，并把完整响应负载写入 p。
// SQLite 后端直接访问服务器上的数据库文件，路径受配置 SQLiteDir 限制。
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

	// 动作：2 创建 SQLite2（不支持）、3 创建 SQLite3、C 连接测试、Q 查询。
	action := get("actn")
	// 建库动作必须带 version 参数，查询动作必须带查询列表。
	if (action == "2" || action == "3") && !has("version") {
		fail(202, "invalid parameters")
		return
	}
	if action == "Q" && len(queries) == 0 {
		fail(202, "invalid parameters")
		return
	}
	decodeQueries(queries, get("encodeBase64") == "1")

	// 路径白名单/目录限制校验，防止访问 SQLiteDir 之外的文件。
	file := get("dbfile")
	if err := cfg.CheckSQLitePath(file); err != nil {
		fail(202, err.Error())
		return
	}
	status := detectFileStatus(file)
	logger.Printf("sqlite: action=%q file=%q status=%s queries=%d", action, file, statusName(status), len(queries))

	// 建库动作要求文件尚不存在，且只支持 SQLite3。
	if action == "2" || action == "3" {
		if status != fileDoesNotExist {
			fail(202, "Datbase file exists already") // 保留原脚本的拼写错误（original script typo kept on purpose）
			return
		}
		if action == "2" {
			fail(203, "SQLite2 is not supported on the server")
			return
		}
		serveSQLite3(ctx, p, logger, action, file, queries)
		return
	}

	// 其余动作根据文件状态处理。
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

// serveSQLite3 在单条 *sql.Conn 上打开 dbfile（使 changes()、
// last_insert_rowid() 与事务行为与 PHP 脚本一致），并服务 actn C / 3 / Q。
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
	// 每个请求只保持一条连接，保证会话级状态（changes() 等）正确。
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
		// SQLite 的连接信息三个 block 都填库版本。
		p.connInfo(version, version, version)
	case "3":
		// 新建数据库后执行 VACUUM 初始化文件头。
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

// sqliteVersion 返回连接上的 SQLite 库版本（SELECT sqlite_version()）。
func sqliteVersion(ctx context.Context, conn *sql.Conn) (string, error) {
	var version string
	if err := conn.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		return "", err
	}
	return version, nil
}

// runSQLiteQueries 依次执行每个查询：一律走 Query（SQLite 的 Exec 也会返回
// 结果），每个值随后附带 u32 存储类型码；changes()/last_insert_rowid()
// 提供影响行数与最后插入 ID。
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

// readSQLiteRows 把查询的全部行读入带存储类型码的 cell。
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

// makeCell 把驱动值映射为线格式字节与 SQLite 存储类型：
// NULL->5、int64->INTEGER(1)、float64->FLOAT(2)、string/time->TEXT(3)、
// []byte->BLOB(4)。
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

// sqliteChanges 返回连接上的 changes() 与 last_insert_rowid()。即使语句失败
// 它们也保留之前的值，与 PHP 的 SQLite3::changes()/lastInsertRowID() 行为一致。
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

// sqliteErrCode 提取 SQLite 错误码（modernc 的错误实现了 Code() int）；
// 取不到时回退为 1（SQLITE_ERROR）。
// sqliteErrCode extracts the SQLite error code (modernc's error implements
// Code() int); falls back to 1 (SQLITE_ERROR).
func sqliteErrCode(err error) int {
	var coder interface{ Code() int }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	return 1
}

// sqlForLog 截断过长的 SQL（超过 400 字节）用于日志输出，避免日志刷屏。
func sqlForLog(query string) string {
	if len(query) <= 400 {
		return query
	}
	return query[:400] + fmt.Sprintf(" ...(%d bytes total)", len(query))
}
