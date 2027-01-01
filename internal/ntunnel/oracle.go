package ntunnel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	go_ora "github.com/sijms/go-ora/v2"
	"github.com/sijms/go-ora/v2/network"

	"github.com/wzshiming/anyproxy/internal/config"
)

// defaultOracleService is used when a request does not carry a service name
// or SID; it matches Oracle's usual default service.
const defaultOracleService = "ORCL"

// handleOracle serves one /ntunnel_ora.php request (an anyproxy extension;
// Navicat itself has no Oracle HTTP tunnel). The POST fields and wire format
// match the MySQL/PostgreSQL tunnel; "db" holds the Oracle service name (or
// SID when the value is prefixed with "sid:").
func handleOracle(ctx context.Context, p *protoWriter, logger *log.Logger, form map[string][]string, cfg *config.NTunnelConfig) {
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
	service := strings.TrimSpace(get("db"))

	if !cfg.HostAllowed(host) {
		logger.Printf("oracle: host %q not allowed", host)
		p.errorResponse(versionOracle, 202, fmt.Sprintf("host %q is not allowed", host))
		return
	}
	infoHost := host
	if port == "" {
		port = "1521"
	}
	if service == "" {
		service = defaultOracleService
	}

	dsn, err := oraDSN(host, port, service, user, pass, cfg.ConnectTimeoutSec)
	if err != nil {
		logger.Printf("oracle: build dsn %s:%s failed: %v", host, port, err)
		p.errorResponse(versionOracle, 202, err.Error())
		return
	}
	db, err := sql.Open("oracle", dsn)
	if err != nil {
		logger.Printf("oracle: open %s:%s failed: %v", host, port, err)
		p.errorResponse(versionOracle, 202, err.Error())
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		logger.Printf("oracle: connect %s:%s failed: %v", host, port, err)
		p.errorResponse(versionOracle, oraErrno(err), err.Error())
		return
	}
	defer conn.Close()

	switch action {
	case "C":
		info := oraConnInfo(ctx, conn, infoHost, port)
		p.header(versionOracle, 0)
		p.connInfo(info.host, info.proto, info.version)
	case "Q":
		p.header(versionOracle, 0)
		runOracleQueries(ctx, p, logger, conn, queries)
	default:
		logger.Printf("oracle: unknown action %q, returning empty header", action)
		p.header(versionOracle, 0)
	}
}

// oraDSN builds a go-ora connection URL. The service may be prefixed with
// "sid:" to connect through an Oracle SID instead of a service name.
func oraDSN(host, port, service, user, pass string, connectTimeoutSec int) (string, error) {
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("invalid port %q", port)
	}
	p, _ := strconv.Atoi(port)
	opts := map[string]string{}
	if connectTimeoutSec > 0 {
		opts["TIMEOUT"] = strconv.Itoa(connectTimeoutSec)
	}
	// Options must be built per request because BuildUrl iterates a map; the
	// URL is deterministic enough for a single connection.
	if strings.HasPrefix(strings.ToLower(service), "sid:") {
		sid := strings.TrimSpace(service[4:])
		if sid == "" {
			return "", errors.New("empty SID")
		}
		u := go_ora.BuildUrl(host, p, "", user, pass, opts)
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		return u + sep + "SID=" + sid, nil
	}
	return go_ora.BuildUrl(host, p, service, user, pass, opts), nil
}

type oraConnInfoData struct {
	host    string
	proto   string
	version string
}

// oraConnInfo returns the connection info blocks of actn=C: the host:port,
// the Oracle protocol version ("1") and the database banner when available.
func oraConnInfo(ctx context.Context, conn *sql.Conn, host, port string) oraConnInfoData {
	out := oraConnInfoData{host: net.JoinHostPort(host, port), proto: "1", version: "0"}
	var banner string
	if err := conn.QueryRowContext(ctx, "SELECT banner FROM v$version WHERE ROWNUM = 1").Scan(&banner); err == nil {
		if v := strings.TrimSpace(banner); v != "" {
			out.version = v
			return out
		}
	}
	if err := conn.QueryRowContext(ctx, "SELECT version FROM v$instance").Scan(&banner); err == nil {
		if v := strings.TrimSpace(banner); v != "" {
			out.version = v
		}
	}
	return out
}

// oraErrno extracts the Oracle error code (ORA-nnnnn), defaulting to 202 for
// transport or other errors.
func oraErrno(err error) int {
	var oe *network.OracleError
	if errors.As(err, &oe) && oe.ErrCode > 0 {
		return oe.ErrCode
	}
	if err == nil {
		return 0
	}
	return 202
}

func runOracleQueries(ctx context.Context, p *protoWriter, logger *log.Logger, conn *sql.Conn, queries []string) {
	for i, query := range queries {
		if query == "" {
			logger.Printf("oracle: query #%d skipped (empty)", i+1)
			continue
		}
		logger.Printf("oracle: query #%d: %s", i+1, sqlForLog(query))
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
				errno = oraErrno(err)
				errMsg = err.Error()
			} else {
				columns, err = rows.Columns()
				if err != nil {
					errno = oraErrno(err)
					errMsg = err.Error()
				} else if len(columns) > 0 {
					colTypes, _ := rows.ColumnTypes()
					fields = oraFields(columns, colTypes)
					data, err = readOracleRows(rows, len(columns), colTypes)
					if err != nil {
						errno = oraErrno(err)
						errMsg = err.Error()
					}
				}
				rows.Close()
				affectedRows = int64(len(data))
			}
		} else {
			res, err := conn.ExecContext(ctx, query)
			if err != nil {
				errno = oraErrno(err)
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
			logger.Printf("oracle: query #%d errno=%d: %s (%s)", i+1, errno, errMsg, time.Since(start).Round(time.Microsecond))
		} else {
			logger.Printf("oracle: query #%d fields=%d rows=%d affected=%d (%s)",
				i+1, len(fields), len(data), affectedRows, time.Since(start).Round(time.Microsecond))
		}
	}
}

// oraFields converts database/sql column metadata to protocol fields. The
// Oracle endpoint is an anyproxy extension so the type codes are the
// Oracle internal type identifiers (TNSType values), which keeps the wire
// format self-describing.
func oraFields(names []string, types []*sql.ColumnType) []field {
	out := make([]field, len(names))
	for i, name := range names {
		f := field{name: name, table: ""}
		if i >= len(types) || types[i] == nil {
			f.length = 1<<32 - 1
			out[i] = f
			continue
		}
		ct := types[i]
		typ, length := oraTypeInfo(ct.DatabaseTypeName())
		if l, ok := ct.Length(); ok && l > 0 {
			if l >= int64(1<<32-1) {
				length = 1<<32 - 1
			} else {
				length = uint32(l)
			}
		}
		f.typ = typ
		f.length = length
		out[i] = f
	}
	return out
}

// oraTypeInfo maps an Oracle database type name (as reported by go-ora's
// ColumnTypeDatabaseTypeName, which uses TNS type names such as VARCHAR,
// NUMBER or TIMESTAMPTZ_DTY) to an Oracle internal type code and display
// length. SQL-level aliases are accepted too.
func oraTypeInfo(name string) (typ uint32, length uint32) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "NCHAR", "NVARCHAR2", "NCHARACTER":
		typ, length = 1, 1<<32-1
	case "NUMBER", "INTEGER", "DECIMAL", "NUMERIC":
		typ, length = 2, 22
	case "FLOAT":
		typ, length = 4, 22
	case "LONG", "LONG VARCHAR":
		typ, length = 8, 1<<32-1
	case "VARCHAR", "VARCHAR2", "VARCHARC":
		typ, length = 9, 1<<32-1
	case "ROWID":
		typ, length = 11, 128
	case "DATE":
		typ, length = 12, 7
	case "VARRAW":
		typ, length = 15, 1<<32-1
	case "BFLOAT":
		typ, length = 21, 4
	case "BDOUBLE":
		typ, length = 22, 8
	case "RAW":
		typ, length = 23, 1<<32-1
	case "LONGRAW", "LONG RAW":
		typ, length = 24, 1<<32-1
	case "UINT":
		typ, length = 68, 22
	case "LONGVARCHAR", "LONG VARCHAR2", "KITTEN":
		typ, length = 94, 1<<32-1
	case "LONGVARRAW", "LONG RAW2":
		typ, length = 95, 1<<32-1
	case "CHAR", "CHARACTER":
		typ, length = 96, 1<<32-1
	case "CHARZ":
		typ, length = 97, 1<<32-1
	case "IBFLOAT":
		typ, length = 100, 4
	case "IBDOUBLE":
		typ, length = 101, 8
	case "REFCURSOR", "CURSOR":
		typ, length = 102, 0
	case "OCIXMLTYPE", "XMLTYPE":
		typ, length = 109, 1<<32-1
	case "OCICLOBLOCATOR", "CLOB", "NCLOB", "NCLOBLOCATOR":
		typ, length = 112, 1<<32-1
	case "OCIBLOBLOCATOR", "BLOB", "BFILE":
		typ, length = 113, 1<<32-1
	case "JSON":
		typ, length = 119, 1<<32-1
	case "OCISTRING":
		typ, length = 155, 1<<32-1
	case "OCIDATE":
		typ, length = 156, 11
	case "TIMESTAMPDTY", "TIMESTAMP WITH LOCAL TIME ZONE", "TIMESTAMPLTZ_DTY", "TIMESTAMPLTZ":
		typ, length = 180, 11
	case "TIMESTAMPTZ_DTY", "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE":
		typ, length = 181, 13
	case "INTERVALYM_DTY", "INTERVALYM", "INTERVAL YEAR TO MONTH":
		typ, length = 182, 5
	case "INTERVALDS_DTY", "INTERVALDS", "INTERVAL DAY TO SECOND":
		typ, length = 183, 11
	case "TIMETZ":
		typ, length = 186, 13
	case "TIMESTAMP", "TIMESTAMP(6)":
		typ, length = 187, 11
	case "UROWID":
		typ, length = 208, 128
	default:
		typ, length = 0, 1<<32-1
	}
	return typ, length
}

// readOracleRows reads rows and converts each value to the text representation
// a Navicat-style client expects.
func readOracleRows(rows *sql.Rows, numFields int, types []*sql.ColumnType) ([][]cell, error) {
	typeNames := make([]string, numFields)
	for i := range typeNames {
		if i < len(types) && types[i] != nil {
			typeNames[i] = strings.ToUpper(types[i].DatabaseTypeName())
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
			row[i] = oraValueToCell(v, typeNames[i])
		}
		data = append(data, row)
	}
	return data, rows.Err()
}

// oraValueToCell converts one scanned value to a wire cell. go-ora may
// return NVarChar, Clob, NClob and Blob values for character/binary columns
// in addition to the standard string/int64/float64/time.Time/[]byte types.
func oraValueToCell(v any, typeName string) cell {
	switch x := v.(type) {
	case nil:
		return cell{isNull: true}
	case bool:
		if x {
			return cell{value: []byte("1")}
		}
		return cell{value: []byte("0")}
	case int64:
		return cell{value: []byte(strconv.FormatInt(x, 10))}
	case uint64:
		return cell{value: []byte(strconv.FormatUint(x, 10))}
	case float64:
		return cell{value: []byte(strconv.FormatFloat(x, 'g', -1, 64))}
	case float32:
		return cell{value: []byte(strconv.FormatFloat(float64(x), 'g', -1, 32))}
	case string:
		return cell{value: []byte(x)}
	case go_ora.NVarChar:
		return cell{value: []byte(x)}
	case []byte:
		return cell{value: x}
	case time.Time:
		return cell{value: []byte(oraFormatTime(x, typeName))}
	case go_ora.Clob:
		if !x.Valid {
			return cell{isNull: true}
		}
		return cell{value: []byte(x.String)}
	case go_ora.NClob:
		if !x.Valid {
			return cell{isNull: true}
		}
		return cell{value: []byte(x.String)}
	case go_ora.Blob:
		if !x.Valid {
			return cell{isNull: true}
		}
		return cell{value: x.Data}
	case *go_ora.Clob:
		if x == nil || !x.Valid {
			return cell{isNull: true}
		}
		return cell{value: []byte(x.String)}
	case *go_ora.Blob:
		if x == nil || !x.Valid {
			return cell{isNull: true}
		}
		return cell{value: x.Data}
	default:
		return cell{value: []byte(fmt.Sprint(x))}
	}
}

// oraFormatTime formats a time.Time using the Oracle text style for the
// column type: DATE and plain TIMESTAMP have no time zone, TIMESTAMPTZ
// carries the offset.
func oraFormatTime(t time.Time, typeName string) string {
	switch strings.ToUpper(typeName) {
	case "DATE":
		return t.Format("2006-01-02 15:04:05")
	case "TIMESTAMPTZ", "TIMESTAMPTZ_DTY", "TIMESTAMP WITH TIME ZONE":
		return t.Format("2006-01-02 15:04:05.999999999-07:00")
	default:
		return t.Format("2006-01-02 15:04:05.999999999")
	}
}
