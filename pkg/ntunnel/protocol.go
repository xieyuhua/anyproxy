// 包级说明见 handler.go。
//
// 本文件负责 Navicat 隧道协议的二进制编解码：所有整数均为大端，响应以
// 16 字节头部开始，随后是长度前缀的 block 以及 resultset 相关结构。
package ntunnel

import (
	"bytes"
	"encoding/binary"
	"io"
)

// 响应头部上报的隧道脚本版本号，与 PHP 脚本（ntunnel_mysql.php /
// ntunnel_pgsql.php / ntunnel_sqlite.php 中的 $versionNum）一致：
// MySQL 为 206，PostgreSQL、SQLite 与 Oracle 均为 203。
//
// Tunnel script versions reported in the header, matching the PHP scripts
// ($versionNum in ntunnel_mysql.php / ntunnel_pgsql.php / ntunnel_sqlite.php).
const (
	versionMySQL  = 206
	versionPgsql  = 203
	versionSQLite = 203
	// versionOracle 是 anyproxy 扩展：Navicat 官方没有 Oracle 隧道脚本，
	// 因此 Oracle 端点沿用 pgsql/sqlite 的版本号（203）。
	// versionOracle is an anyproxy extension: Navicat ships no Oracle tunnel
	// script, so the Oracle endpoint reuses the pgsql/sqlite version numbering.
	versionOracle = 203
)

// SQLite 值的存储类型码（对应 SQLite3Result::columnType）。
// SQLite value type codes (SQLite3Result::columnType).
const (
	typeInteger = 1
	typeFloat   = 2
	typeText    = 3
	typeBlob    = 4
	typeNull    = 5
)

// protoWriter 是所有后端共用的二进制协议写入器，负责把结构编码进 bytes.Buffer。
// protoWriter is the binary protocol writer shared by all backends.
type protoWriter struct {
	w *bytes.Buffer
}

// newProtoWriter 创建一个空的协议写入器。
func newProtoWriter() *protoWriter {
	return &protoWriter{w: &bytes.Buffer{}}
}

// Bytes 返回已缓冲的响应负载。
// Bytes returns the buffered response payload.
func (p *protoWriter) Bytes() []byte { return p.w.Bytes() }

// Len 返回已缓冲的字节数。
// Len returns the number of buffered bytes.
func (p *protoWriter) Len() int { return p.w.Len() }

// writeU32 以大端写入一个 uint32。
func (p *protoWriter) writeU32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	p.w.Write(b[:])
}

// writeU16 以大端写入一个 uint16。
func (p *protoWriter) writeU16(v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	p.w.Write(b[:])
}

// writeDummy 写入 n 个零字节，用作协议保留字段填充。
func (p *protoWriter) writeDummy(n int) {
	p.w.Write(make([]byte, n))
}

// block 写入长度前缀的字节串：负载小于 254 字节时用 1 字节长度，
// 否则先写 0xFE 再写 u32 长度。
// block writes a length-prefixed byte string: one length byte when the
// payload is shorter than 254 bytes, otherwise 0xFE + u32 length.
func (p *protoWriter) block(val []byte) {
	if len(val) < 254 {
		p.w.WriteByte(byte(len(val)))
	} else {
		p.w.WriteByte(0xFE)
		p.writeU32(uint32(len(val)))
	}
	p.w.Write(val)
}

// blockString 与 block 相同，但接收字符串。
func (p *protoWriter) blockString(val string) {
	p.block([]byte(val))
}

// header 写入 16 字节隧道响应头：u32 魔数 1111、u16 隧道脚本版本、
// u32 errno（负数同样按位写出），以及 6 字节保留字段。
// header writes the 16-byte tunnel response header.
func (p *protoWriter) header(version uint16, errno int) {
	p.writeU32(1111)
	p.writeU16(version)
	p.writeU32(uint32(int32(errno)))
	p.writeDummy(6)
}

// errorResponse 写入错误头部，后跟错误消息 block。
// errorResponse writes an error header followed by the error message block.
func (p *protoWriter) errorResponse(version uint16, errno int, message string) {
	p.header(version, errno)
	p.blockString(message)
}

// connInfo 写入 actn=C（以及 SQLite actn=3 建库响应）的三个连接信息 block：
// 主机信息、协议版本、数据库版本。SQLite 的 PHP 脚本会把库版本重复写三次。
// connInfo writes the three connection info blocks of actn=C (and of the
// sqlite actn=3 creation response). For sqlite the PHP scripts repeat the
// library version three times.
func (p *protoWriter) connInfo(a, b, c string) {
	p.blockString(a)
	p.blockString(b)
	p.blockString(c)
}

// resultSetHeader 写入 36 字节的单个查询 resultset 头：errno、影响行数、
// 自增 ID、字段数、行数，再加 12 字节保留字段。
// resultSetHeader writes the 36-byte per-query resultset header.
func (p *protoWriter) resultSetHeader(errno, affectRows, insertID, numFields, numRows int64) {
	p.writeU32(uint32(int32(errno)))
	p.writeU32(uint32(affectRows))
	p.writeU32(uint32(insertID))
	p.writeU32(uint32(numFields))
	p.writeU32(uint32(numRows))
	p.writeDummy(12)
}

// field 表示一列的元数据，由列头写入。
// field is the per-column metadata written by a field header.
type field struct {
	name   string
	table  string
	typ    uint32
	flags  uint32
	length uint32
}

// fieldsHeader 写入所有列的元数据 block：列名、表名、类型码、标志位与显示长度。
// fieldsHeader writes the per-column metadata block: name, table name,
// type code, flags and display length.
func (p *protoWriter) fieldsHeader(fields []field) {
	for _, f := range fields {
		p.blockString(f.name)
		p.blockString(f.table)
		p.writeU32(f.typ)
		p.writeU32(f.flags)
		p.writeU32(f.length)
	}
}

// cell 表示一个结果值：线格式的原始字节，或 NULL。
// cell is one result value: raw bytes for the wire, or NULL.
type cell struct {
	value  []byte
	isNull bool
	// typ 是 SQLite 每个值的存储类型（typeInteger、typeFloat、typeText、
	// typeBlob 或 typeNull）；mysql 与 pgsql 的结果从不下发该字段。
	// typ is the SQLite per-value storage class (typeInteger, typeFloat,
	// typeText, typeBlob or typeNull). mysql and pgsql results never send it.
	typ uint32
}

// data 写入结果行。MySQL/PGSQL 的行是扁平的 block 序列（NULL 为单个 0xFF
// 字节）；SQLite 在每个值之后追加一个 u32 存储类型码。
// data writes result rows. MySQL/PGSQL rows are a flat sequence of blocks
// (NULL as a single 0xFF byte); SQLite appends a u32 storage class after
// every value.
func (p *protoWriter) data(rows [][]cell, withTypes bool) {
	for _, row := range rows {
		for _, c := range row {
			if c.isNull {
				p.w.WriteByte(0xFF)
			} else {
				p.block(c.value)
			}
			if withTypes {
				p.writeU32(c.typ)
			}
		}
	}
}

// writeTo 把已缓冲的响应一次性写入 io.Writer。
// writeTo writes the buffered response to an io.Writer.
func (p *protoWriter) writeTo(w io.Writer) error {
	_, err := w.Write(p.w.Bytes())
	return err
}
