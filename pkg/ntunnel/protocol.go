// Package ntunnel implements Navicat's HTTP tunnel protocol on top of the
// admin HTTP listener, compatible with Navicat's own server scripts
// (ntunnel_mysql.php, ntunnel_pgsql.php and ntunnel_sqlite.php) plus an
// anyproxy-specific Oracle endpoint (/ntunnel_ora.php) that reuses the same
// wire format.
//
// All integers in the protocol are big-endian. A response starts with a
// 16-byte header (u32 magic 1111, u16 tunnel script version, u32 errno,
// 6 reserved bytes) followed by length-prefixed blocks and, for actn=Q,
// one resultset per query.
package ntunnel

import (
	"bytes"
	"encoding/binary"
	"io"
)

// Tunnel script versions reported in the header, matching the PHP scripts
// ($versionNum in ntunnel_mysql.php / ntunnel_pgsql.php / ntunnel_sqlite.php).
const (
	versionMySQL  = 206
	versionPgsql  = 203
	versionSQLite = 203
	// versionOracle is an anyproxy extension: Navicat ships no Oracle tunnel
	// script, so the Oracle endpoint reuses the pgsql/sqlite version numbering.
	versionOracle = 203
)

// SQLite value type codes (SQLite3Result::columnType).
const (
	typeInteger = 1
	typeFloat   = 2
	typeText    = 3
	typeBlob    = 4
	typeNull    = 5
)

// protoWriter is the binary protocol writer shared by all backends.
type protoWriter struct {
	w *bytes.Buffer
}

func newProtoWriter() *protoWriter {
	return &protoWriter{w: &bytes.Buffer{}}
}

// Bytes returns the buffered response payload.
func (p *protoWriter) Bytes() []byte { return p.w.Bytes() }

// Len returns the number of buffered bytes.
func (p *protoWriter) Len() int { return p.w.Len() }

func (p *protoWriter) writeU32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	p.w.Write(b[:])
}

func (p *protoWriter) writeU16(v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	p.w.Write(b[:])
}

func (p *protoWriter) writeDummy(n int) {
	p.w.Write(make([]byte, n))
}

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

func (p *protoWriter) blockString(val string) {
	p.block([]byte(val))
}

// header writes the 16-byte tunnel response header.
func (p *protoWriter) header(version uint16, errno int) {
	p.writeU32(1111)
	p.writeU16(version)
	p.writeU32(uint32(int32(errno)))
	p.writeDummy(6)
}

// errorResponse writes an error header followed by the error message block.
func (p *protoWriter) errorResponse(version uint16, errno int, message string) {
	p.header(version, errno)
	p.blockString(message)
}

// connInfo writes the three connection info blocks of actn=C (and of the
// sqlite actn=3 creation response). For sqlite the PHP scripts repeat the
// library version three times.
func (p *protoWriter) connInfo(a, b, c string) {
	p.blockString(a)
	p.blockString(b)
	p.blockString(c)
}

// resultSetHeader writes the 36-byte per-query resultset header.
func (p *protoWriter) resultSetHeader(errno, affectRows, insertID, numFields, numRows int64) {
	p.writeU32(uint32(int32(errno)))
	p.writeU32(uint32(affectRows))
	p.writeU32(uint32(insertID))
	p.writeU32(uint32(numFields))
	p.writeU32(uint32(numRows))
	p.writeDummy(12)
}

// field is the per-column metadata written by a field header.
type field struct {
	name   string
	table  string
	typ    uint32
	flags  uint32
	length uint32
}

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

// cell is one result value: raw bytes for the wire, or NULL.
type cell struct {
	value  []byte
	isNull bool
	// typ is the SQLite per-value storage class (typeInteger, typeFloat,
	// typeText, typeBlob or typeNull). mysql and pgsql results never send it.
	typ uint32
}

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

// writeAll writes the buffered response to an io.Writer.
func (p *protoWriter) writeTo(w io.Writer) error {
	_, err := w.Write(p.w.Bytes())
	return err
}
