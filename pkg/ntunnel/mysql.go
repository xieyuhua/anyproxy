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

	"github.com/go-sql-driver/mysql"

	"github.com/wzshiming/anyproxy/internal/config"
)

// handleMySQL serves one ntunnel_mysql.php request.
func handleMySQL(ctx context.Context, p *protoWriter, logger *log.Logger, form map[string][]string, cfg *config.NTunnelConfig) {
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
		logger.Printf("mysql: host %q not allowed", host)
		p.errorResponse(versionMySQL, 202, fmt.Sprintf("host %q is not allowed", host))
		return
	}

	if port == "" {
		port = "3306"
	}
	addr := net.JoinHostPort(host, port)

	mcfg := mysql.NewConfig()
	mcfg.User = user
	mcfg.Passwd = pass
	mcfg.Net = "tcp"
	mcfg.Addr = addr
	mcfg.DBName = dbName
	mcfg.AllowNativePasswords = true
	mcfg.Timeout = time.Duration(cfg.ConnectTimeoutSec) * time.Second
	mcfg.Params = map[string]string{"charset": "utf8mb4"}

	connector, err := mysql.NewConnector(mcfg)
	if err != nil {
		logger.Printf("mysql: config %s failed: %v", addr, err)
		p.errorResponse(versionMySQL, 202, err.Error())
		return
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	db.SetMaxOpenConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		errno := mysqlErrno(err)
		logger.Printf("mysql: connect %s failed: errno=%d %v", addr, errno, err)
		p.errorResponse(versionMySQL, errno, err.Error())
		return
	}
	defer conn.Close()

	switch action {
	case "C":
		info, err := mysqlConnInfo(ctx, conn, addr)
		if err != nil {
			logger.Printf("mysql: connection info: %v", err)
			p.errorResponse(versionMySQL, mysqlErrno(err), err.Error())
			return
		}
		p.header(versionMySQL, 0)
		p.connInfo(info.hostInfo, info.proto, info.version)
	case "Q":
		p.header(versionMySQL, 0)
		runMySQLQueries(ctx, p, logger, conn, queries)
	default:
		logger.Printf("mysql: unknown action %q, returning empty header", action)
		p.header(versionMySQL, 0)
	}
}

type mysqlConnInfoData struct {
	hostInfo string
	proto    string
	version  string
}

func mysqlConnInfo(ctx context.Context, conn *sql.Conn, addr string) (mysqlConnInfoData, error) {
	out := mysqlConnInfoData{
		hostInfo: addr + " via TCP/IP",
		proto:    "10",
		version:  "0",
	}
	var version string
	if err := conn.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err == nil && version != "" {
		out.version = version
	}
	var proto string
	if err := conn.QueryRowContext(ctx, "SELECT @@protocol_version").Scan(&proto); err == nil && proto != "" {
		out.proto = proto
	}
	return out, nil
}

func runMySQLQueries(ctx context.Context, p *protoWriter, logger *log.Logger, conn *sql.Conn, queries []string) {
	for i, query := range queries {
		if query == "" {
			logger.Printf("mysql: query #%d skipped (empty)", i+1)
			continue
		}
		logger.Printf("mysql: query #%d: %s", i+1, sqlForLog(query))
		start := time.Now()

		errno := 0
		errMsg := ""
		var affectedRows, insertID int64
		var columns []string
		var fields []field
		var data [][]cell

		if isQuerySQL(query, false) {
			rows, err := conn.QueryContext(ctx, query)
			if err != nil {
				errno = mysqlErrno(err)
				errMsg = err.Error()
			} else {
				columns, err = rows.Columns()
				if err != nil {
					errno = mysqlErrno(err)
					errMsg = err.Error()
				} else if len(columns) > 0 {
					colTypes, _ := rows.ColumnTypes()
					fields = mysqlFields(columns, colTypes)
					data, err = readSQLRows(rows, len(columns))
					if err != nil {
						errno = mysqlErrno(err)
						errMsg = err.Error()
					}
				}
				rows.Close()
				affectedRows = int64(len(data))
			}
		} else {
			res, err := conn.ExecContext(ctx, query)
			if err != nil {
				errno = mysqlErrno(err)
				errMsg = err.Error()
			} else if res != nil {
				if n, e := res.RowsAffected(); e == nil {
					affectedRows = n
				}
				if id, e := res.LastInsertId(); e == nil {
					insertID = id
				}
			}
		}

		p.resultSetHeader(int64(errno), affectedRows, insertID, int64(len(fields)), int64(len(data)))
		if errno != 0 {
			p.blockString(errMsg)
		} else if len(fields) > 0 {
			p.fieldsHeader(fields)
			p.data(data, false)
		} else {
			p.blockString(mysqlInfo(errno))
		}
		if i < len(queries)-1 {
			p.w.WriteByte(0x01)
		} else {
			p.w.WriteByte(0x00)
		}
		if errno != 0 {
			logger.Printf("mysql: query #%d errno=%d: %s (%s)", i+1, errno, errMsg, time.Since(start).Round(time.Microsecond))
		} else {
			logger.Printf("mysql: query #%d fields=%d rows=%d affected=%d insertid=%d (%s)",
				i+1, len(fields), len(data), affectedRows, insertID, time.Since(start).Round(time.Microsecond))
		}
	}
}

// mysqlInfo returns the informational block of a statement without a result
// set. The PHP script sends mysqli_info() there; go-sql-driver does not
// expose that string, so an empty block (the pre-4.3 PHP behavior) is sent.
func mysqlInfo(int) string { return "" }

// mysqlErrno extracts the MySQL error number, defaulting to 2002 (CR_CONN)
// for transport errors.
func mysqlErrno(err error) int {
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number > 0 {
		return int(me.Number)
	}
	if err == nil {
		return 0
	}
	return 2002
}

// mysqlFields converts database/sql column metadata to protocol fields.
func mysqlFields(names []string, types []*sql.ColumnType) []field {
	out := make([]field, len(names))
	for i, name := range names {
		f := field{name: name, table: ""}
		if i >= len(types) || types[i] == nil {
			f.typ = mysqlTypeBLOB
			out[i] = f
			continue
		}
		ct := types[i]
		dbType := strings.ToUpper(ct.DatabaseTypeName())
		typ, flags, length := mysqlTypeInfo(dbType)
		if nullable, ok := ct.Nullable(); ok && !nullable {
			flags |= 1 // NOT_NULL_FLAG
		}
		if precision, scale, ok := ct.DecimalSize(); ok && precision > 0 && (typ == mysqlTypeNewDecimal || typ == mysqlTypeDecimal) {
			length = uint32(precision) + 2
			flags |= uint32(scale) << 8 // DECIMAL decimals packed in flags (approximation)
		}
		f.typ = uint32(typ)
		f.flags = flags
		f.length = length
		out[i] = f
	}
	return out
}

// MySQL protocol type codes (enum_field_types).
const (
	mysqlTypeDecimal    = 0
	mysqlTypeTiny       = 1
	mysqlTypeShort      = 2
	mysqlTypeLong       = 3
	mysqlTypeFloat      = 4
	mysqlTypeDouble     = 5
	mysqlTypeNull       = 6
	mysqlTypeTimestamp  = 7
	mysqlTypeLongLong   = 8
	mysqlTypeInt24      = 9
	mysqlTypeDate       = 10
	mysqlTypeTime       = 11
	mysqlTypeDateTime   = 12
	mysqlTypeYear       = 13
	mysqlTypeBit        = 16
	mysqlTypeJSON       = 245
	mysqlTypeNewDecimal = 246
	mysqlTypeEnum       = 247
	mysqlTypeSet        = 248
	mysqlTypeTinyBLOB   = 249
	mysqlTypeMediumBLOB = 250
	mysqlTypeLongBLOB   = 251
	mysqlTypeBLOB       = 252
	mysqlTypeVarString  = 253
	mysqlTypeString     = 254
	mysqlTypeGeometry   = 255
)

// mysqlTypeInfo maps go-sql-driver's DatabaseTypeName to the MySQL protocol
// type code, column flags and display length.
func mysqlTypeInfo(name string) (typ int, flags uint32, length uint32) {
	unsigned := strings.Contains(name, "UNSIGNED")
	switch name {
	case "TINYINT", "UNSIGNED TINYINT":
		typ, length = mysqlTypeTiny, 4
	case "SMALLINT", "UNSIGNED SMALLINT":
		typ, length = mysqlTypeShort, 6
	case "MEDIUMINT", "UNSIGNED MEDIUMINT":
		typ, length = mysqlTypeInt24, 9
	case "INT", "UNSIGNED INT", "INTEGER":
		typ, length = mysqlTypeLong, 11
	case "BIGINT", "UNSIGNED BIGINT":
		typ, length = mysqlTypeLongLong, 20
	case "FLOAT":
		typ, length = mysqlTypeFloat, 12
	case "DOUBLE":
		typ, length = mysqlTypeDouble, 22
	case "DECIMAL":
		typ, length = mysqlTypeNewDecimal, 11
	case "BIT":
		typ, length = mysqlTypeBit, 1
	case "DATE":
		typ, length = mysqlTypeDate, 10
	case "TIME":
		typ, length = mysqlTypeTime, 10
	case "DATETIME":
		typ, length = mysqlTypeDateTime, 19
	case "TIMESTAMP":
		typ, length, flags = mysqlTypeTimestamp, 19, 1024
	case "YEAR":
		typ, length = mysqlTypeYear, 4
	case "TINYTEXT":
		typ, length = mysqlTypeTinyBLOB, 255
	case "TEXT":
		typ, length = mysqlTypeBLOB, 65535
	case "MEDIUMTEXT":
		typ, length = mysqlTypeMediumBLOB, 16777215
	case "LONGTEXT":
		typ, length = mysqlTypeLongBLOB, 4294967295
	case "TINYBLOB":
		typ, length, flags = mysqlTypeTinyBLOB, 255, 128
	case "BLOB":
		typ, length, flags = mysqlTypeBLOB, 65535, 128
	case "MEDIUMBLOB":
		typ, length, flags = mysqlTypeMediumBLOB, 16777215, 128
	case "LONGBLOB":
		typ, length, flags = mysqlTypeLongBLOB, 4294967295, 128
	case "VARCHAR":
		typ, length = mysqlTypeVarString, 255
	case "VARBINARY":
		typ, length, flags = mysqlTypeVarString, 255, 128
	case "CHAR":
		typ, length = mysqlTypeString, 255
	case "BINARY":
		typ, length, flags = mysqlTypeString, 255, 128
	case "ENUM":
		typ, length, flags = mysqlTypeEnum, 255, 256
	case "SET":
		typ, length, flags = mysqlTypeSet, 255, 2048
	case "JSON":
		typ, length = mysqlTypeJSON, 0
	case "GEOMETRY":
		typ, length, flags = mysqlTypeGeometry, 0, 128
	case "NULL":
		typ = mysqlTypeNull
	default:
		typ, length = mysqlTypeBLOB, 0
	}
	if unsigned {
		flags |= 32
	}
	return typ, flags, length
}

// valueToCell converts one scanned MySQL value to a wire cell.
func valueToCell(v any) cell {
	switch x := v.(type) {
	case nil:
		return cell{isNull: true}
	case int64:
		return cell{value: []byte(strconv.FormatInt(x, 10))}
	case uint64:
		return cell{value: []byte(strconv.FormatUint(x, 10))}
	case float64:
		return cell{value: []byte(strconv.FormatFloat(x, 'g', -1, 64))}
	case float32:
		return cell{value: []byte(strconv.FormatFloat(float64(x), 'g', -1, 32))}
	case bool:
		if x {
			return cell{value: []byte("1")}
		}
		return cell{value: []byte("0")}
	case string:
		return cell{value: []byte(x)}
	case []byte:
		return cell{value: x}
	case time.Time:
		return cell{value: []byte(x.Format("2006-01-02 15:04:05.999999"))}
	default:
		return cell{value: []byte(fmt.Sprint(x))}
	}
}

// readSQLRows reads all rows of a query into wire cells. It is shared by the
// MySQL and PostgreSQL backends (SQLite has its own typed reader).
func readSQLRows(rows *sql.Rows, numFields int) ([][]cell, error) {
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
			row[i] = valueToCell(v)
		}
		data = append(data, row)
	}
	return data, rows.Err()
}
