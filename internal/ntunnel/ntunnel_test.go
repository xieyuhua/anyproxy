package ntunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	go_ora "github.com/sijms/go-ora/v2"
	"github.com/sijms/go-ora/v2/network"

	"github.com/wzshiming/anyproxy/internal/config"
)

// ---- protocol unit tests ----

func TestBlockEncoding(t *testing.T) {
	p := newProtoWriter()
	p.blockString("abc")
	want := []byte{3, 'a', 'b', 'c'}
	if !bytes.Equal(p.Bytes(), want) {
		t.Fatalf("short block = %v", p.Bytes())
	}

	p = newProtoWriter()
	val := bytes.Repeat([]byte{'x'}, 254)
	p.block(val)
	got := p.Bytes()
	if got[0] != 0xFE || binary.BigEndian.Uint32(got[1:5]) != 254 || !bytes.Equal(got[5:], val) {
		t.Fatalf("long block prefix = %v", got[:5])
	}

	p = newProtoWriter()
	p.block(nil)
	if !bytes.Equal(p.Bytes(), []byte{0}) {
		t.Fatalf("empty block = %v", p.Bytes())
	}
}

func TestHeaderEncoding(t *testing.T) {
	p := newProtoWriter()
	p.header(versionMySQL, 2002)
	b := p.Bytes()
	if len(b) != 16 {
		t.Fatalf("header len = %d", len(b))
	}
	if binary.BigEndian.Uint32(b[0:4]) != 1111 {
		t.Fatalf("magic = %d", binary.BigEndian.Uint32(b[0:4]))
	}
	if binary.BigEndian.Uint16(b[4:6]) != versionMySQL {
		t.Fatalf("version = %d", binary.BigEndian.Uint16(b[4:6]))
	}
	if binary.BigEndian.Uint32(b[6:10]) != 2002 {
		t.Fatalf("errno = %d", binary.BigEndian.Uint32(b[6:10]))
	}
	if !bytes.Equal(b[10:], make([]byte, 6)) {
		t.Fatalf("reserved bytes = %v", b[10:])
	}
}

func TestErrorResponse(t *testing.T) {
	p := newProtoWriter()
	p.errorResponse(versionSQLite, 202, "bad")
	b := p.Bytes()
	if len(b) != 16+1+3 {
		t.Fatalf("len = %d", len(b))
	}
	if b[16] != 3 || string(b[17:]) != "bad" {
		t.Fatalf("message block = %v", b[16:])
	}
}

func TestResultSetHeaderAndFields(t *testing.T) {
	p := newProtoWriter()
	p.resultSetHeader(0, 2, 7, 1, 2)
	if p.Len() != 32 {
		t.Fatalf("resultSetHeader len = %d want 32", p.Len())
	}
	b := p.Bytes()
	if binary.BigEndian.Uint32(b[0:4]) != 0 ||
		binary.BigEndian.Uint32(b[4:8]) != 2 ||
		binary.BigEndian.Uint32(b[8:12]) != 7 ||
		binary.BigEndian.Uint32(b[12:16]) != 1 ||
		binary.BigEndian.Uint32(b[16:20]) != 2 {
		t.Fatalf("resultSetHeader values = %x", b)
	}

	p = newProtoWriter()
	p.fieldsHeader([]field{{name: "id", table: "t", typ: 3, flags: 1, length: 11}})
	b = p.Bytes()
	r := newReader(b)
	if got := r.block(t); got != "id" {
		t.Fatalf("field name = %q", got)
	}
	if got := r.block(t); got != "t" {
		t.Fatalf("field table = %q", got)
	}
	if r.u32(t) != 3 || r.u32(t) != 1 || r.u32(t) != 11 {
		t.Fatalf("field meta mismatch")
	}
}

func TestDataEncoding(t *testing.T) {
	p := newProtoWriter()
	p.data([][]cell{
		{{value: []byte("a")}, {isNull: true}},
		{{value: []byte("bc")}, {value: []byte(""), typ: typeText}},
	}, false)
	want := []byte{1, 'a', 0xFF, 2, 'b', 'c', 0}
	if !bytes.Equal(p.Bytes(), want) {
		t.Fatalf("mysql/pg data = %v", p.Bytes())
	}

	p = newProtoWriter()
	p.data([][]cell{{{typ: typeInteger, value: []byte("5")}, {typ: typeNull, isNull: true}}}, true)
	b := p.Bytes()
	r := newReader(b)
	if r.block(t) != "5" {
		t.Fatal("sqlite int cell")
	}
	if r.u32(t) != typeInteger {
		t.Fatal("sqlite int type")
	}
	if b[r.pos] != 0xFF {
		t.Fatal("sqlite null marker")
	}
	r.pos++
	if r.u32(t) != typeNull {
		t.Fatal("sqlite null type")
	}
	if r.pos != len(b) {
		t.Fatalf("trailing bytes: %d of %d", r.pos, len(b))
	}
}

// ---- form parsing ----

func TestFormQueries(t *testing.T) {
	cases := []struct {
		name string
		form url.Values
		want []string
	}{
		{"none", url.Values{}, nil},
		{"q", url.Values{"q": {"SELECT 1"}}, []string{"SELECT 1"}},
		{"q multiple", url.Values{"q": {"a", "b"}}, []string{"a", "b"}},
		{"q array", url.Values{"q[]": {"a", "b"}}, []string{"a", "b"}},
		{"q indexed order", url.Values{"q[2]": {"c"}, "q[0]": {"a"}, "q[1]": {"b"}}, []string{"a", "b", "c"}},
	}
	for _, tc := range cases {
		got := formQueries(tc.form)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
				break
			}
		}
	}
}

func TestDecodeQueries(t *testing.T) {
	queries := []string{
		base64.StdEncoding.EncodeToString([]byte("SELECT 1")),
		base64.RawStdEncoding.EncodeToString([]byte("SELECT 2")),
		"not base64!!",
	}
	decodeQueries(queries, false)
	if !strings.HasPrefix(queries[0], "U0VMR") {
		t.Fatal("disabled decode changed queries")
	}
	decodeQueries(queries, true)
	if queries[0] != "SELECT 1" || queries[1] != "SELECT 2" || queries[2] != "not base64!!" {
		t.Fatalf("decoded = %q", queries)
	}
}

// ---- SQL classification ----

func TestFirstKeywordAndIsQuerySQL(t *testing.T) {
	kwCases := map[string]string{
		"SELECT 1":                             "SELECT",
		"  \n\tselect * from t":                "SELECT",
		"-- comment\nUPDATE t SET a=1":         "UPDATE",
		"# hash\nINSERT INTO t VALUES(1)":      "INSERT",
		"/* c */  Delete FROM t":               "DELETE",
		"/* unterminated":                      "",
		"":                                     "",
		"with x as (select 1) select * from x": "WITH",
	}
	for q, want := range kwCases {
		if got := firstKeyword(q); got != want {
			t.Errorf("firstKeyword(%q) = %q want %q", q, got, want)
		}
	}

	queryCases := []struct {
		stmt      string
		returning bool
		want      bool
	}{
		{"SELECT 1", false, true},
		{"show tables", false, true},
		{"EXPLAIN SELECT 1", false, true},
		{"WITH x AS (SELECT 1) SELECT * FROM x", false, true},
		{"INSERT INTO t VALUES (1)", false, false},
		{"INSERT INTO t VALUES (1) RETURNING id", false, false},
		{"INSERT INTO t VALUES (1) RETURNING id", true, true},
		{"UPDATE t SET a = 1", true, false},
		{"BEGIN", true, false},
		{"COMMIT", false, false},
		{"PRAGMA table_info(t)", false, true},
	}
	for _, tc := range queryCases {
		if got := isQuerySQL(tc.stmt, tc.returning); got != tc.want {
			t.Errorf("isQuerySQL(%q, %v) = %v want %v", tc.stmt, tc.returning, got, tc.want)
		}
	}
}

// ---- type mapping ----

func TestMySQLTypeInfo(t *testing.T) {
	typ, flags, length := mysqlTypeInfo("UNSIGNED INT")
	if typ != mysqlTypeLong || flags&32 == 0 || length != 11 {
		t.Fatalf("UNSIGNED INT = %d %d %d", typ, flags, length)
	}
	typ, flags, length = mysqlTypeInfo("LONGBLOB")
	if typ != mysqlTypeLongBLOB || flags&128 == 0 || length != 4294967295 {
		t.Fatalf("LONGBLOB = %d %d %d", typ, flags, length)
	}
	typ, _, _ = mysqlTypeInfo("VARCHAR")
	if typ != mysqlTypeVarString {
		t.Fatalf("VARCHAR = %d", typ)
	}
	typ, _, _ = mysqlTypeInfo("TIMESTAMP")
	if typ != mysqlTypeTimestamp {
		t.Fatalf("TIMESTAMP = %d", typ)
	}
	typ, _, _ = mysqlTypeInfo("WAT")
	if typ != mysqlTypeBLOB {
		t.Fatalf("unknown = %d", typ)
	}
}

func TestPgTypeInfoAndFormat(t *testing.T) {
	if typ, _ := pgTypeInfo("INT4"); typ != 23 {
		t.Fatalf("int4 = %d", typ)
	}
	if typ, _ := pgTypeInfo("int8"); typ != 20 {
		t.Fatalf("int8 = %d", typ)
	}
	if typ, _ := pgTypeInfo("VARCHAR"); typ != 1043 {
		t.Fatalf("varchar = %d", typ)
	}
	if typ, _ := pgTypeInfo("custom_type"); typ != 0 {
		t.Fatalf("unknown = %d", typ)
	}
	if typ, _ := pgTypeInfo("bytea"); typ != 17 {
		t.Fatalf("bytea = %d", typ)
	}
	if typ, _ := pgTypeInfo("timestamptz"); typ != 1184 {
		t.Fatalf("timestamptz = %d", typ)
	}

	ts := time.Date(2024, 5, 6, 7, 8, 9, 123000000, time.UTC)
	if got := pgFormatTime(ts, "date"); got != "2024-05-06" {
		t.Fatalf("date = %q", got)
	}
	if got := pgFormatTime(ts, "timestamp"); got != "2024-05-06 07:08:09.123" {
		t.Fatalf("timestamp = %q", got)
	}

	if got := pgValueToCell(true, "bool"); string(got.value) != "t" {
		t.Fatalf("bool = %q", got.value)
	}
	if got := pgValueToCell([]byte{0xDE, 0xAD}, "bytea"); string(got.value) != `\xdead` {
		t.Fatalf("bytea = %q", got.value)
	}
	if got := pgValueToCell("raw", "bytea"); string(got.value) != `\x726177` {
		t.Fatalf("bytea string = %q", got.value)
	}
	if got := pgValueToCell(nil, "int4"); !got.isNull {
		t.Fatal("nil should be null")
	}
}

func TestPgVersionInt(t *testing.T) {
	cases := map[string]int{
		"15.3":            150003,
		"15.3.1":          150003,
		"16":              160000,
		"9.6.24":          90624,
		"PostgreSQL 14.2": 140002,
		"14.2 (Debian)":   140002,
		"10.1":            100001,
		"":                0,
		"nonsense":        0,
	}
	for in, want := range cases {
		if got := pgVersionInt(in); got != want {
			t.Errorf("pgVersionInt(%q) = %d want %d", in, got, want)
		}
	}
}

func TestMakeCell(t *testing.T) {
	if c := makeCell(nil); !c.isNull || c.typ != typeNull {
		t.Fatalf("nil cell = %+v", c)
	}
	if c := makeCell(int64(42)); c.typ != typeInteger || string(c.value) != "42" {
		t.Fatalf("int cell = %+v", c)
	}
	if c := makeCell(float64(1.5)); c.typ != typeFloat || string(c.value) != "1.5" {
		t.Fatalf("float cell = %+v", c)
	}
	if c := makeCell(true); c.typ != typeInteger || string(c.value) != "1" {
		t.Fatalf("bool cell = %+v", c)
	}
	if c := makeCell("hi"); c.typ != typeText || string(c.value) != "hi" {
		t.Fatalf("text cell = %+v", c)
	}
	if c := makeCell([]byte{1, 2}); c.typ != typeBlob || !bytes.Equal(c.value, []byte{1, 2}) {
		t.Fatalf("blob cell = %+v", c)
	}
	ts := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	if c := makeCell(ts); c.typ != typeText || string(c.value) != "2024-01-02 03:04:05+00:00" {
		t.Fatalf("time cell = %q", c.value)
	}
}

// ---- handler tests ----

type testHandler struct {
	h   http.Handler
	cfg *config.NTunnelConfig
}

func newTestHandler(b Backend, cfg *config.NTunnelConfig) *testHandler {
	if cfg == nil {
		cfg = &config.NTunnelConfig{TimeoutSec: 60, ConnectTimeoutSec: 2}
	}
	th := &testHandler{cfg: cfg}
	th.h = NewHTTPHandler(b, Options{
		Config: func() *config.NTunnelConfig { return th.cfg },
		Logger: log.New(io.Discard, "", 0),
	})
	return th
}

func (th *testHandler) post(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	th.h.ServeHTTP(rec, req)
	return rec
}

func (th *testHandler) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	th.h.ServeHTTP(rec, req)
	return rec
}

// binReader decodes protocol responses for assertions.
type binReader struct {
	b   []byte
	pos int
	t   *testing.T
}

func newReader(b []byte) *binReader { return &binReader{b: b} }

func (r *binReader) remaining() int { return len(r.b) - r.pos }

func (r *binReader) bytes(n int, t *testing.T) []byte {
	t.Helper()
	if r.pos+n > len(r.b) {
		t.Fatalf("read %d past end (%d of %d)", n, r.pos, len(r.b))
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out
}

func (r *binReader) u32(t *testing.T) uint32 {
	t.Helper()
	return binary.BigEndian.Uint32(r.bytes(4, t))
}

func (r *binReader) block(t *testing.T) string {
	t.Helper()
	if r.remaining() < 1 {
		t.Fatal("block past end")
	}
	n := int(r.b[r.pos])
	r.pos++
	if n == 0xFE {
		n = int(r.u32(t))
	}
	return string(r.bytes(n, t))
}

type parsedHeader struct {
	magic   uint32
	version uint16
	errno   uint32
}

func parseHeader(t *testing.T, b []byte) parsedHeader {
	t.Helper()
	if len(b) < 16 {
		t.Fatalf("response too short: %d bytes", len(b))
	}
	h := parsedHeader{
		magic:   binary.BigEndian.Uint32(b[0:4]),
		version: binary.BigEndian.Uint16(b[4:6]),
		errno:   binary.BigEndian.Uint32(b[6:10]),
	}
	if h.magic != 1111 {
		t.Fatalf("bad magic %d", h.magic)
	}
	return h
}

func parseErrorResponse(t *testing.T, b []byte) (uint32, string) {
	t.Helper()
	h := parseHeader(t, b)
	r := newReader(b[16:])
	msg := r.block(t)
	return h.errno, msg
}

func TestSQLiteTestPage(t *testing.T) {
	th := newTestHandler(SQLite, nil)
	rec := th.get(t, "/ntunnel_sqlite.php")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type = %q", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("csp = %q", csp)
	}
	body := rec.Body.String()
	for _, want := range []string{"SQLite HTTP Tunnel Tester", "TestServerForm", `id="dbfile"`, "doServerTest"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	// A POST missing required fields also renders the test page.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"C"}})
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("missing-field content-type = %q", ct)
	}
}

func TestSQLiteDisabled(t *testing.T) {
	off := false
	th := newTestHandler(SQLite, &config.NTunnelConfig{Enabled: &off})
	rec := th.get(t, "/ntunnel_sqlite.php")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("code = %d want 404", rec.Code)
	}
}

func TestSQLiteLifecycle(t *testing.T) {
	th := newTestHandler(SQLite, nil)
	dbPath := filepath.Join(t.TempDir(), "test.db")

	// Connecting to a missing file is an error.
	rec := th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"C"}, "dbfile": {dbPath}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || msg != "Database file does not exist" {
		t.Fatalf("missing file: errno=%d msg=%q", errno, msg)
	}

	// Creating requires the version field.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"3"}, "dbfile": {dbPath}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || msg != "invalid parameters" {
		t.Fatalf("no version: errno=%d msg=%q", errno, msg)
	}

	// SQLite2 creation is refused.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"2"}, "dbfile": {dbPath}, "version": {"1"}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 203 || !strings.Contains(msg, "SQLite2") {
		t.Fatalf("actn=2: errno=%d msg=%q", errno, msg)
	}

	// Create a fresh database (actn=3): header 0 + sqlite version three times.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"3"}, "dbfile": {dbPath}, "version": {"1"}})
	body := rec.Body.Bytes()
	h := parseHeader(t, body)
	if h.version != versionSQLite || h.errno != 0 {
		t.Fatalf("create header = %+v", h)
	}
	r := newReader(body[16:])
	v1, v2, v3 := r.block(t), r.block(t), r.block(t)
	if v1 == "" || v1 != v2 || v2 != v3 || !strings.Contains(v1, ".") {
		t.Fatalf("create version blocks = %q %q %q", v1, v2, v3)
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("db file not created: %v", err)
	}
	if st := detectFileStatus(dbPath); st != fileIsSQLite3 {
		t.Fatalf("created file status = %s", statusName(st))
	}

	// Creating again on an existing file is refused.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"3"}, "dbfile": {dbPath}, "version": {"1"}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || msg != "Datbase file exists already" {
		t.Fatalf("exists: errno=%d msg=%q", errno, msg)
	}

	// Connect test.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"C"}, "dbfile": {dbPath}})
	body = rec.Body.Bytes()
	h = parseHeader(t, body)
	if h.errno != 0 || h.version != versionSQLite {
		t.Fatalf("connect header = %+v", h)
	}
	r = newReader(body[16:])
	if a, b, c := r.block(t), r.block(t), r.block(t); a != v1 || b != v1 || c != v1 || r.remaining() != 0 {
		t.Fatalf("connect version blocks = %q %q %q remaining=%d", a, b, c, r.remaining())
	}

	// Queries require at least one q.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"Q"}, "dbfile": {dbPath}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || msg != "invalid parameters" {
		t.Fatalf("no q: errno=%d msg=%q", errno, msg)
	}

	// Execute a batch: create table, insert, select with mixed types.
	queries := []string{
		"CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL, data BLOB, note TEXT)",
		"INSERT INTO items (name, price, data, note) VALUES ('apple', 1.5, x'0102', NULL)",
		"SELECT id, name, price, data, note FROM items",
	}
	form := url.Values{"actn": {"Q"}, "dbfile": {dbPath}}
	for _, q := range queries {
		form.Add("q", q)
	}
	rec = th.post(t, "/ntunnel_sqlite.php", form)
	body = rec.Body.Bytes()
	h = parseHeader(t, body)
	if h.errno != 0 {
		t.Fatalf("query header errno = %d", h.errno)
	}
	r = newReader(body[16:])

	// #1 CREATE TABLE: resultset header + empty block + separator 0x01.
	rs := parseResultSetHeader(t, r)
	if rs.errno != 0 || rs.numFields != 0 || rs.numRows != 0 {
		t.Fatalf("create resultset = %+v", rs)
	}
	if msg := r.block(t); msg != "" {
		t.Fatalf("create block = %q", msg)
	}
	if sep := r.bytes(1, t)[0]; sep != 0x01 {
		t.Fatalf("separator = %#x want 0x01", sep)
	}

	// #2 INSERT: affected rows and insert id reflect changes()/last_insert_rowid().
	rs = parseResultSetHeader(t, r)
	if rs.errno != 0 || rs.affected != 1 || rs.insertID != 1 || rs.numFields != 0 {
		t.Fatalf("insert resultset = %+v", rs)
	}
	r.block(t)
	if sep := r.bytes(1, t)[0]; sep != 0x01 {
		t.Fatalf("separator = %#x want 0x01", sep)
	}

	// #3 SELECT: one row, five fields.
	rs = parseResultSetHeader(t, r)
	if rs.errno != 0 || rs.numFields != 5 || rs.numRows != 1 || rs.affected != 1 {
		t.Fatalf("select resultset = %+v", rs)
	}
	names := make([]string, 5)
	for i := range names {
		names[i] = r.block(t)
		if tbl := r.block(t); tbl != "" {
			t.Fatalf("field table = %q", tbl)
		}
		if typ := r.u32(t); typ != typeNull {
			t.Fatalf("field type = %d", typ)
		}
		r.u32(t) // flags
		r.u32(t) // length
	}
	wantNames := []string{"id", "name", "price", "data", "note"}
	for i := range wantNames {
		if names[i] != wantNames[i] {
			t.Fatalf("field names = %q", names)
		}
	}
	// Cell 0: integer 1.
	if v := r.block(t); v != "1" {
		t.Fatalf("id = %q", v)
	}
	if typ := r.u32(t); typ != typeInteger {
		t.Fatalf("id type = %d", typ)
	}
	// Cell 1: text "apple".
	if v := r.block(t); v != "apple" {
		t.Fatalf("name = %q", v)
	}
	if typ := r.u32(t); typ != typeText {
		t.Fatalf("name type = %d", typ)
	}
	// Cell 2: float 1.5.
	if v := r.block(t); v != "1.5" {
		t.Fatalf("price = %q", v)
	}
	if typ := r.u32(t); typ != typeFloat {
		t.Fatalf("price type = %d", typ)
	}
	// Cell 3: blob 0x0102.
	if v := r.block(t); v != "\x01\x02" {
		t.Fatalf("data = %q", v)
	}
	if typ := r.u32(t); typ != typeBlob {
		t.Fatalf("data type = %d", typ)
	}
	// Cell 4: NULL marker + typeNull.
	if b := r.bytes(1, t)[0]; b != 0xFF {
		t.Fatalf("note marker = %#x", b)
	}
	if typ := r.u32(t); typ != typeNull {
		t.Fatalf("note type = %d", typ)
	}
	if sep := r.bytes(1, t)[0]; sep != 0x00 {
		t.Fatalf("final separator = %#x want 0x00", sep)
	}
	if r.remaining() != 0 {
		t.Fatalf("trailing %d bytes", r.remaining())
	}

	// Failed query reports the SQLite error code and message.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{
		"actn": {"Q"}, "dbfile": {dbPath}, "q": {"SELECT * FROM missing_table"},
	})
	body = rec.Body.Bytes()
	parseHeader(t, body)
	r = newReader(body[16:])
	rs = parseResultSetHeader(t, r)
	if rs.errno == 0 {
		t.Fatal("expected errno for missing table")
	}
	if msg := r.block(t); !strings.Contains(msg, "missing_table") {
		t.Fatalf("error message = %q", msg)
	}
}

func TestSQLiteBase64AndUnknownAction(t *testing.T) {
	th := newTestHandler(SQLite, nil)
	dbPath := filepath.Join(t.TempDir(), "b64.db")
	th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"3"}, "dbfile": {dbPath}, "version": {"1"}})

	q := base64.StdEncoding.EncodeToString([]byte("SELECT 41 + 1 AS answer"))
	rec := th.post(t, "/ntunnel_sqlite.php", url.Values{
		"actn": {"Q"}, "dbfile": {dbPath}, "q": {q}, "encodeBase64": {"1"},
	})
	body := rec.Body.Bytes()
	parseHeader(t, body)
	r := newReader(body[16:])
	rs := parseResultSetHeader(t, r)
	if rs.errno != 0 || rs.numFields != 1 || rs.numRows != 1 {
		t.Fatalf("base64 resultset = %+v", rs)
	}
	r.block(t) // name
	r.block(t) // table
	r.u32(t)
	r.u32(t)
	r.u32(t)
	if v := r.block(t); v != "42" {
		t.Fatalf("answer = %q", v)
	}

	// Unknown action returns a bare success header.
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"X"}, "dbfile": {dbPath}})
	body = rec.Body.Bytes()
	h := parseHeader(t, body)
	if h.errno != 0 || len(body) != 16 {
		t.Fatalf("unknown action: errno=%d len=%d", h.errno, len(body))
	}
}

func TestSQLiteInvalidAndSQLite2Files(t *testing.T) {
	th := newTestHandler(SQLite, nil)
	dir := t.TempDir()

	invalid := filepath.Join(dir, "bad.db")
	if err := os.WriteFile(invalid, []byte("not a database at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"C"}, "dbfile": {invalid}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || !strings.Contains(msg, "encrypted or invalid") {
		t.Fatalf("invalid file: errno=%d msg=%q", errno, msg)
	}

	old := filepath.Join(dir, "old.db")
	if err := os.WriteFile(old, []byte("** This file contains an SQLite 2.1 database ** more"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"C"}, "dbfile": {old}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 203 || !strings.Contains(msg, "SQLite2") {
		t.Fatalf("sqlite2 file: errno=%d msg=%q", errno, msg)
	}
}

func TestSQLiteDirRestriction(t *testing.T) {
	dir := t.TempDir()
	th := newTestHandler(SQLite, &config.NTunnelConfig{SQLiteDir: dir, TimeoutSec: 30})
	outside := filepath.Join(filepath.Dir(dir), "outside.db")
	rec := th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"3"}, "dbfile": {outside}, "version": {"1"}})
	if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || !strings.Contains(msg, "outside sqliteDir") {
		t.Fatalf("outside dir: errno=%d msg=%q", errno, msg)
	}
	inside := filepath.Join(dir, "inside.db")
	rec = th.post(t, "/ntunnel_sqlite.php", url.Values{"actn": {"3"}, "dbfile": {inside}, "version": {"1"}})
	if h := parseHeader(t, rec.Body.Bytes()); h.errno != 0 {
		t.Fatalf("inside dir errno = %d", h.errno)
	}
}

func TestMySQLAndPgsqlHostRestriction(t *testing.T) {
	for _, tc := range []struct {
		name string
		b    Backend
		port string
	}{
		{"mysql", MySQL, "3306"},
		{"pgsql", Pgsql, "5432"},
		{"ora", Oracle, "1521"},
	} {
		th := newTestHandler(tc.b, &config.NTunnelConfig{
			AllowedHosts:      []string{"db.internal.example"},
			TimeoutSec:        10,
			ConnectTimeoutSec: 1,
		})
		rec := th.post(t, "/ntunnel_"+tc.name+".php", url.Values{
			"actn": {"C"}, "host": {"127.0.0.1"}, "port": {tc.port}, "login": {"u"}, "password": {"p"},
		})
		if errno, msg := parseErrorResponse(t, rec.Body.Bytes()); errno != 202 || !strings.Contains(msg, "not allowed") {
			t.Fatalf("%s host restriction: errno=%d msg=%q", tc.name, errno, msg)
		}
	}
}

func TestMySQLAndPgsqlTestPagesAndConnectFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		b         Backend
		wantVer   uint16
		wantErrno uint32
	}{
		{"mysql", MySQL, versionMySQL, 2002},
		{"pgsql", Pgsql, versionPgsql, 202},
		{"ora", Oracle, versionOracle, 202},
	} {
		th := newTestHandler(tc.b, &config.NTunnelConfig{TimeoutSec: 10, ConnectTimeoutSec: 1})

		// GET renders the test page with backend-specific fields.
		rec := th.get(t, "/ntunnel_"+tc.name+".php")
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s GET code=%d ct=%q", tc.name, rec.Code, rec.Header().Get("Content-Type"))
		}
		body := rec.Body.String()
		if !strings.Contains(body, `id="host"`) || !strings.Contains(body, `id="login"`) {
			t.Errorf("%s test page missing host/login inputs", tc.name)
		}
		if tc.b == Pgsql && !strings.Contains(body, `id="db"`) {
			t.Errorf("pgsql test page missing db input")
		}
		if tc.b == Oracle {
			if !strings.Contains(body, `id="db"`) {
				t.Errorf("oracle test page missing service name input")
			}
			if !strings.Contains(body, `placeholder="1521"`) {
				t.Errorf("oracle test page missing default port 1521")
			}
			if !strings.Contains(body, "Oracle HTTP Tunnel Tester") {
				t.Errorf("oracle test page title missing")
			}
		}
		if tc.b == MySQL && strings.Contains(body, `id="db"`) {
			t.Errorf("mysql test page should not have db input")
		}

		// Missing fields POST renders the test page.
		rec = th.post(t, "/ntunnel_"+tc.name+".php", url.Values{"actn": {"C"}})
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s missing fields ct=%q", tc.name, rec.Header().Get("Content-Type"))
		}

		// Connecting to a closed port yields the backend error header.
		rec = th.post(t, "/ntunnel_"+tc.name+".php", url.Values{
			"actn": {"C"}, "host": {"127.0.0.1"}, "port": {"1"}, "login": {"u"}, "password": {"p"},
		})
		body2 := rec.Body.Bytes()
		h := parseHeader(t, body2)
		if h.version != tc.wantVer {
			t.Fatalf("%s version = %d want %d", tc.name, h.version, tc.wantVer)
		}
		if h.errno != tc.wantErrno {
			t.Fatalf("%s errno = %d want %d", tc.name, h.errno, tc.wantErrno)
		}
		r := newReader(body2[16:])
		if msg := r.block(t); msg == "" {
			t.Fatalf("%s expected non-empty error message", tc.name)
		}
	}
}

func TestOracleDSN(t *testing.T) {
	dsn, err := oraDSN("db.example.com", "1521", "ORCL", "scott", "tiger", 15)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"oracle://scott:tiger@db.example.com:1521/ORCL", "TIMEOUT=15"} {
		if !strings.Contains(dsn, want) {
			t.Errorf("service dsn %q missing %q", dsn, want)
		}
	}

	// A "sid:" prefix selects SID based connections.
	dsn, err = oraDSN("127.0.0.1", "1521", "sid:XE", "scott", "tiger", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "SID=XE") || strings.Contains(dsn, "TIMEOUT=") {
		t.Errorf("sid dsn = %q", dsn)
	}

	if _, err := oraDSN("127.0.0.1", "not-a-port", "ORCL", "u", "p", 0); err == nil {
		t.Error("invalid port should fail")
	}
	if _, err := oraDSN("127.0.0.1", "1521", "sid:  ", "u", "p", 0); err == nil {
		t.Error("empty sid should fail")
	}
}

func TestOracleTypeInfo(t *testing.T) {
	cases := []struct {
		name string
		typ  uint32
	}{
		{"NUMBER", 2},
		{"VARCHAR", 9},
		{"VARCHAR2", 9},
		{"NVARCHAR2", 1},
		{"DATE", 12},
		{"TIMESTAMP", 187},
		{"TIMESTAMPTZ_DTY", 181},
		{"CLOB", 112},
		{"BLOB", 113},
		{"RAW", 23},
		{"ROWID", 11},
		{"unknown_type", 0},
	}
	for _, tc := range cases {
		if typ, _ := oraTypeInfo(tc.name); typ != tc.typ {
			t.Errorf("oraTypeInfo(%q) = %d want %d", tc.name, typ, tc.typ)
		}
	}
}

func TestOracleValueToCell(t *testing.T) {
	if c := oraValueToCell(nil, "VARCHAR"); !c.isNull {
		t.Error("nil should be null")
	}
	if c := oraValueToCell(int64(42), "NUMBER"); string(c.value) != "42" {
		t.Errorf("int = %q", c.value)
	}
	if c := oraValueToCell(1.5, "NUMBER"); string(c.value) != "1.5" {
		t.Errorf("float = %q", c.value)
	}
	if c := oraValueToCell("hi", "VARCHAR"); string(c.value) != "hi" {
		t.Errorf("string = %q", c.value)
	}
	if c := oraValueToCell([]byte{0x01, 0x02}, "RAW"); !bytes.Equal(c.value, []byte{0x01, 0x02}) {
		t.Errorf("raw = %v", c.value)
	}
	if c := oraValueToCell(go_ora.Clob{String: "clob", Valid: true}, "CLOB"); string(c.value) != "clob" {
		t.Errorf("clob = %q", c.value)
	}
	if c := oraValueToCell(go_ora.NClob{String: "nclob", Valid: true}, "NCLOB"); string(c.value) != "nclob" {
		t.Errorf("nclob = %q", c.value)
	}
	if c := oraValueToCell(go_ora.Blob{Data: []byte{9}, Valid: true}, "BLOB"); !bytes.Equal(c.value, []byte{9}) {
		t.Errorf("blob = %v", c.value)
	}
	if c := oraValueToCell(go_ora.Clob{Valid: false}, "CLOB"); !c.isNull {
		t.Error("invalid clob should be null")
	}
	if c := oraValueToCell(go_ora.NVarChar("nv"), "NVARCHAR2"); string(c.value) != "nv" {
		t.Errorf("nvarchar = %q", c.value)
	}
	ts := time.Date(2024, 5, 6, 7, 8, 9, 123000000, time.UTC)
	if c := oraValueToCell(ts, "DATE"); string(c.value) != "2024-05-06 07:08:09" {
		t.Errorf("date = %q", c.value)
	}
	if c := oraValueToCell(ts, "TIMESTAMP"); string(c.value) != "2024-05-06 07:08:09.123" {
		t.Errorf("timestamp = %q", c.value)
	}
	if c := oraValueToCell(ts, "TIMESTAMPTZ"); string(c.value) != "2024-05-06 07:08:09.123+00:00" {
		t.Errorf("timestamptz = %q", c.value)
	}
}

func TestOracleErrno(t *testing.T) {
	if got := oraErrno(nil); got != 0 {
		t.Fatalf("nil errno = %d", got)
	}
	if got := oraErrno(&network.OracleError{ErrCode: 942}); got != 942 {
		t.Fatalf("oracle errno = %d", got)
	}
	if got := oraErrno(io.ErrUnexpectedEOF); got != 202 {
		t.Fatalf("generic errno = %d", got)
	}
}

func TestSQLitePathToDSN(t *testing.T) {
	if got := sqlitePathToDSN("plain.db"); got != "plain.db" {
		t.Fatalf("plain = %q", got)
	}
	got := sqlitePathToDSN("C:\\dir\\a?b#c%d.db")
	if !strings.HasPrefix(got, "file:") || strings.Contains(got, "?") || strings.Contains(got, "#") {
		t.Fatalf("special = %q", got)
	}
	if !strings.Contains(got, "%3F") || !strings.Contains(got, "%23") || !strings.Contains(got, "%25") {
		t.Fatalf("special encoding = %q", got)
	}
}

type parsedResultSetHeader struct {
	errno     uint32
	affected  uint32
	insertID  uint32
	numFields uint32
	numRows   uint32
}

func parseResultSetHeader(t *testing.T, r *binReader) parsedResultSetHeader {
	t.Helper()
	rs := parsedResultSetHeader{
		errno:     r.u32(t),
		affected:  r.u32(t),
		insertID:  r.u32(t),
		numFields: r.u32(t),
		numRows:   r.u32(t),
	}
	if pad := r.bytes(12, t); !bytes.Equal(pad, make([]byte, 12)) {
		t.Fatalf("resultset reserved bytes = %v", pad)
	}
	return rs
}
