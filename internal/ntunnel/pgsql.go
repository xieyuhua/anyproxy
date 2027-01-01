package ntunnel

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"github.com/wzshiming/anyproxy/internal/config"
)

// handlePgsql serves one ntunnel_pgsql.php request. Its POST fields and wire
// format are identical to the MySQL tunnel; only the backend differs.
func handlePgsql(ctx context.Context, p *protoWriter, logger *log.Logger, form map[string][]string, cfg *config.NTunnelConfig) {
	get := func(key string) string {
		if v := form[key]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	queries := formQueries(form)
	action := get("actn")
	decodeQueries(queries, get("encodeBase64") == "1")

	host := strings.TrimSpace(get("host"))
	if host == "" {
		host = "localhost"
	}
	port := strings.TrimSpace(get("port"))
	user := get("login")
	pass := get("password")
	dbName := get("db")

	if !cfg.HostAllowed(host) {
		logger.Printf("pgsql: host %q not allowed", host)
		p.errorResponse(versionPgsql, 202, fmt.Sprintf("host %q is not allowed", host))
		return
	}
	infoHost := host
	if port == "" {
		port = "5432"
	}
	if dbName == "" {
		dbName = "template1"
	}

	dsn := pgDSN(host, port, user, pass, dbName, cfg.ConnectTimeoutSec)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		logger.Printf("pgsql: open %s:%s failed: %v", host, port, err)
		p.errorResponse(versionPgsql, 202, err.Error())
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		logger.Printf("pgsql: connect %s:%s failed: %v", host, port, err)
		p.errorResponse(versionPgsql, 202, err.Error())
		return
	}
	defer conn.Close()

	switch action {
	case "C":
		info := pgConnInfo(ctx, conn, infoHost)
		p.header(versionPgsql, 0)
		p.connInfo(info.host, info.proto, info.version)
	case "Q":
		p.header(versionPgsql, 0)
		runPgsqlQueries(ctx, p, logger, conn, queries)
	default:
		logger.Printf("pgsql: unknown action %q, returning empty header", action)
		p.header(versionPgsql, 0)
	}
}

// pgDSN builds a lib/pq key=value connection string. Values are single
// quoted with backslash escaping so spaces and special characters survive.
func pgDSN(host, port, user, pass, dbName string, connectTimeoutSec int) string {
	q := func(v string) string {
		v = strings.ReplaceAll(v, `\`, `\\`)
		v = strings.ReplaceAll(v, `'`, `\'`)
		return "'" + v + "'"
	}
	parts := []string{
		"host=" + q(host),
		"port=" + q(port),
		"user=" + q(user),
		"password=" + q(pass),
		"dbname=" + q(dbName),
		"sslmode=disable",
	}
	if connectTimeoutSec > 0 {
		parts = append(parts, "connect_timeout="+strconv.Itoa(connectTimeoutSec))
	}
	return strings.Join(parts, " ")
}

type pgConnInfoData struct {
	host    string
	proto   string
	version string
}

// pgConnInfo reproduces the PHP script's EchoConnInfo: host, protocol "3",
// and the numeric server version. current_setting('server_version_num')
// is the exact number the PHP script derives from pg_version()["server"];
// older servers fall back to parsing SHOW server_version.
func pgConnInfo(ctx context.Context, conn *sql.Conn, host string) pgConnInfoData {
	out := pgConnInfoData{host: pgHostForInfo(host), proto: "3", version: "0"}
	var num string
	if err := conn.QueryRowContext(ctx, "SELECT current_setting('server_version_num')").Scan(&num); err == nil {
		if n := strings.TrimSpace(num); n != "" {
			out.version = n
			return out
		}
	}
	var server string
	if err := conn.QueryRowContext(ctx, "SHOW server_version").Scan(&server); err == nil && strings.TrimSpace(server) != "" {
		if v := pgVersionInt(server); v > 0 {
			out.version = strconv.Itoa(v)
		}
	}
	return out
}

// pgVersionInt converts a PostgreSQL version string like "15.3" or "9.6.24"
// into server_version_num form: major*10000+minor since PostgreSQL 10,
// major*10000+minor*100+patch before. Returns 0 when unparsable.
func pgVersionInt(server string) int {
	s := strings.TrimSpace(server)
	s = strings.TrimPrefix(s, "PostgreSQL ")
	major, rest, ok := cutVersion(s)
	if !ok {
		return 0
	}
	minor, rest2, ok2 := cutVersion(rest)
	if major >= 10 {
		return major*10000 + minor
	}
	if !ok2 {
		return major*10000 + minor*100
	}
	patch := 0
	if p, _, ok3 := cutVersion(rest2); ok3 {
		patch = p
	}
	return major*10000 + minor*100 + patch
}

func cutVersion(s string) (int, string, bool) {
	s = strings.TrimPrefix(s, ".")
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, s, false
	}
	n, _ := strconv.Atoi(s[:i])
	return n, s[i:], true
}

func runPgsqlQueries(ctx context.Context, p *protoWriter, logger *log.Logger, conn *sql.Conn, queries []string) {
	for i, query := range queries {
		if query == "" {
			logger.Printf("pgsql: query #%d skipped (empty)", i+1)
			continue
		}
		logger.Printf("pgsql: query #%d: %s", i+1, sqlForLog(query))
		start := time.Now()

		errno := 0
		errMsg := ""
		var affectedRows int64
		var columns []string
		var fields []field
		var data [][]cell

		if isQuerySQL(query, true) {
			rows, err := conn.QueryContext(ctx, query)
			if err != nil {
				errno = 1
				errMsg = err.Error()
			} else {
				columns, err = rows.Columns()
				if err != nil {
					errno = 1
					errMsg = err.Error()
				} else if len(columns) > 0 {
					colTypes, _ := rows.ColumnTypes()
					fields = pgFields(columns, colTypes)
					data, err = readPgsqlRows(rows, columns, colTypes)
					if err != nil {
						errno = 1
						errMsg = err.Error()
					}
				}
				rows.Close()
				affectedRows = int64(len(data))
			}
		} else {
			res, err := conn.ExecContext(ctx, query)
			if err != nil {
				errno = 1
				errMsg = err.Error()
			} else if res != nil {
				if n, e := res.RowsAffected(); e == nil {
					affectedRows = n
				}
			}
		}

		p.resultSetHeader(int64(errno), affectedRows, 0, int64(len(fields)), int64(len(data)))
		if errno != 0 {
			p.blockString(errMsg)
		} else if len(fields) > 0 {
			p.fieldsHeader(fields)
			p.data(data, false)
		} else {
			p.blockString("")
		}
		if i < len(queries)-1 {
			p.w.WriteByte(0x01)
		} else {
			p.w.WriteByte(0x00)
		}
		if errno != 0 {
			logger.Printf("pgsql: query #%d errno=%d: %s (%s)", i+1, errno, errMsg, time.Since(start).Round(time.Microsecond))
		} else {
			logger.Printf("pgsql: query #%d fields=%d rows=%d affected=%d (%s)",
				i+1, len(fields), len(data), affectedRows, time.Since(start).Round(time.Microsecond))
		}
	}
}

// pgTypeInfo maps a PostgreSQL type name (lib/pq returns the lower-case
// pg_type.typname) to the OID-based type code and field size used by the
// PHP script's EchoFieldsHeader.
func pgTypeInfo(name string) (typ uint32, length uint32) {
	switch strings.ToLower(name) {
	case "bool", "boolean":
		typ, length = 16, 1
	case "bytea":
		typ, length = 17, math.MaxUint32
	case "bit":
		typ, length = 1560, math.MaxUint32
	case "varbit":
		typ, length = 1562, math.MaxUint32
	case "char":
		typ, length = 18, 1
	case "name":
		typ, length = 19, 64
	case "int2vector":
		typ, length = 22, math.MaxUint32
	case "oidvector":
		typ, length = 30, math.MaxUint32
	case "int8":
		typ, length = 20, 8
	case "tid":
		typ, length = 27, 6
	case "int2":
		typ, length = 21, 2
	case "int4":
		typ, length = 23, 4
	case "oid":
		typ, length = 26, 4
	case "xid":
		typ, length = 28, 4
	case "cid":
		typ, length = 29, 4
	case "text":
		typ, length = 25, math.MaxUint32
	case "money":
		typ, length = 790, 8
	case "numeric":
		typ, length = 1700, math.MaxUint32
	case "point":
		typ, length = 600, 16
	case "lseg":
		typ, length = 601, 32
	case "path":
		typ, length = 602, math.MaxUint32
	case "box":
		typ, length = 603, 32
	case "polygon":
		typ, length = 604, math.MaxUint32
	case "line":
		typ, length = 628, 24
	case "circle":
		typ, length = 718, 24
	case "float4":
		typ, length = 700, 4
	case "float8":
		typ, length = 701, 8
	case "abstime":
		typ, length = 702, 4
	case "tinterval":
		typ, length = 704, 12
	case "timestamp":
		typ, length = 1114, 8
	case "timestamptz":
		typ, length = 1184, 8
	case "interval":
		typ, length = 1186, 16
	case "timetz":
		typ, length = 1266, 12
	case "unknown":
		typ, length = 705, math.MaxUint32
	case "macaddr":
		typ, length = 829, 6
	case "inet":
		typ, length = 869, math.MaxUint32
	case "cidr":
		typ, length = 650, math.MaxUint32
	case "bpchar":
		typ, length = 1042, math.MaxUint32
	case "varchar":
		typ, length = 1043, math.MaxUint32
	case "date":
		typ, length = 1082, 4
	case "time":
		typ, length = 1083, 8
	case "regproc":
		typ, length = 24, 4
	case "refcursor":
		typ, length = 1790, math.MaxUint32
	case "regprocedure":
		typ, length = 2202, 4
	case "regoper":
		typ, length = 2203, 4
	case "regoperator":
		typ, length = 2204, 4
	case "regclass":
		typ, length = 2205, 4
	case "regtype":
		typ, length = 2206, 4
	default:
		typ, length = 0, math.MaxUint32
	}
	return typ, length
}

func pgFields(names []string, types []*sql.ColumnType) []field {
	out := make([]field, len(names))
	for i, name := range names {
		f := field{name: name, table: ""}
		if i < len(types) && types[i] != nil {
			typ, length := pgTypeInfo(types[i].DatabaseTypeName())
			if l, ok := types[i].Length(); ok && typ == 0 {
				if l < 0 || l == math.MaxInt64 {
					length = math.MaxUint32
				} else {
					length = uint32(l)
				}
			}
			f.typ = typ
			f.length = length
		}
		out[i] = f
	}
	return out
}

// readPgsqlRows reads rows and converts each value to the text representation
// a PHP client (pg_fetch_row) would see, which is what Navicat expects.
func readPgsqlRows(rows *sql.Rows, names []string, types []*sql.ColumnType) ([][]cell, error) {
	numFields := len(names)
	typeNames := make([]string, numFields)
	for i := range names {
		if i < len(types) && types[i] != nil {
			typeNames[i] = strings.ToLower(types[i].DatabaseTypeName())
		}
	}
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
			row[i] = pgValueToCell(v, typeNames[i])
		}
		data = append(data, row)
	}
	return data, rows.Err()
}

func pgValueToCell(v any, typeName string) cell {
	switch x := v.(type) {
	case nil:
		return cell{isNull: true}
	case bool:
		if x {
			return cell{value: []byte("t")}
		}
		return cell{value: []byte("f")}
	case int64:
		return cell{value: []byte(strconv.FormatInt(x, 10))}
	case float64:
		return cell{value: []byte(strconv.FormatFloat(x, 'g', -1, 64))}
	case string:
		if typeName == "bytea" {
			return cell{value: []byte(`\x` + hex.EncodeToString([]byte(x)))}
		}
		return cell{value: []byte(x)}
	case []byte:
		if typeName == "bytea" {
			return cell{value: []byte(`\x` + hex.EncodeToString(x))}
		}
		return cell{value: x}
	case time.Time:
		return cell{value: []byte(pgFormatTime(x, typeName))}
	default:
		return cell{value: []byte(fmt.Sprint(x))}
	}
}

// pgFormatTime formats a time.Time in PostgreSQL's text output style for the
// given column type.
func pgFormatTime(t time.Time, typeName string) string {
	switch typeName {
	case "date":
		return t.Format("2006-01-02")
	case "time":
		return t.Format("15:04:05.999999999")
	case "timetz":
		return t.Format("15:04:05.999999999-07:00")
	case "timestamptz":
		return t.Format("2006-01-02 15:04:05.999999999-07:00")
	default:
		return t.Format("2006-01-02 15:04:05.999999999")
	}
}

// pgHostForInfo trims an IPv6 bracket if present.
func pgHostForInfo(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}
