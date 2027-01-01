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

// defaultOracleService 是请求未携带 service name 或 SID 时使用的默认服务名，
// 与 Oracle 常见的默认服务一致。
// defaultOracleService is used when a request does not carry a service name
// or SID; it matches Oracle's usual default service.
const defaultOracleService = "ORCL"

// handleOracle 处理一次 /ntunnel_ora.php 请求（anyproxy 扩展；Navicat 本身
// 没有 Oracle HTTP 隧道）。POST 字段与线格式与 MySQL/PostgreSQL 隧道一致；
// "db" 字段存放 Oracle service name，若带 "sid:" 前缀则按 SID 连接。
// 驱动使用纯 Go 的 sijms/go-ora。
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

	// 连接参数取自 Navicat 的 POST 字段，host 缺省为 localhost。
	host := strings.TrimSpace(get("host"))
	if host == "" {
		host = "localhost"
	}
	port := strings.TrimSpace(get("port"))
	user := get("login")
	pass := get("password")
	service := strings.TrimSpace(get("db"))

	// 主机白名单校验，拒绝不在 AllowedHosts 中的目标。
	if !cfg.HostAllowed(host) {
		logger.Printf("oracle: host %q not allowed", host)
		p.errorResponse(versionOracle, 202, fmt.Sprintf("host %q is not allowed", host))
		return
	}
	infoHost := host
	// Oracle 监听器默认端口 1521；未指定 service 时使用 ORCL。
	if port == "" {
		port = "1521"
	}
	if service == "" {
		service = defaultOracleService
	}

	// 构造 go-ora 连接 URL，连接超时取自 ConnectTimeoutSec（默认 15s）。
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
	// 每个请求只保持一条连接，保证会话级状态一致。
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

// oraDSN 构造 go-ora 连接 URL：service 默认作为 Oracle Service Name 传给
// BuildUrl；若带 "sid:" 前缀（大小写不敏感），则改为在 URL 上附加 SID 参数，
// 以 Oracle SID 方式连接。端口必须先校验为整数，超时通过 TIMEOUT 选项传入。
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
	// 选项需按请求构建，因为 BuildUrl 会遍历 map；对单条连接而言 URL 足够确定。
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

// oraConnInfoData 是 Oracle 连接信息（actn=C）的三个 block 内容。
type oraConnInfoData struct {
	host    string
	proto   string
	version string
}

// oraConnInfo 返回 actn=C 的连接信息 block：host:port、Oracle 协议版本 "1"，
// 以及可用时的数据库 banner（先查 v$version，失败再查 v$instance）。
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

// oraErrno 提取 Oracle 错误码（ORA-nnnnn）；传输层等其他错误统一按 202 处理。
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

// runOracleQueries 依次执行每个查询并写入 resultset：返回行的语句走 Query，
// 其余走 Exec；错误码来自 oraErrno；查询之间以 0x01/0x00 字节分隔。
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

// oraFields 把 database/sql 列元数据转换为协议 field。Oracle 端点是 anyproxy
// 扩展，因此类型码使用 Oracle 内部类型标识（TNSType 值），使线格式自描述；
// 驱动给出的列长度优先于默认长度，超长按 2^32-1 处理。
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

// oraTypeInfo 把 Oracle 数据库类型名（go-ora 的 ColumnTypeDatabaseTypeName
// 使用 TNS 类型名，如 VARCHAR、NUMBER 或 TIMESTAMPTZ_DTY）映射为 Oracle 内部
// 类型码与显示长度；SQL 层面的别名也一并接受，未知类型返回 0 与最大长度。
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

// readOracleRows 读取所有行，并把每个值转换为 Navicat 风格客户端期望的
// 文本表示；列类型名用于时间格式的渲染。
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

// oraValueToCell 把单个扫描值转换为线格式 cell。除标准的
// string/int64/float64/time.Time/[]byte 外，go-ora 对字符/二进制列还可能返回
// NVarChar、Clob、NClob、Blob（值或指针）类型，无效值均按 NULL 处理。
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

// oraFormatTime 按 Oracle 文本风格格式化 time.Time：DATE 与普通 TIMESTAMP
// 不带时区，TIMESTAMPTZ 携带偏移量。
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
