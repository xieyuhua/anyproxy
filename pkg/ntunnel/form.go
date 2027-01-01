package ntunnel

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// parseForm 把请求体解析到 r.PostForm，同时支持
// application/x-www-form-urlencoded 与 multipart/form-data，因为 Navicat
// 两种格式都可能发送。
// parseForm parses the request body into r.PostForm, supporting both
// application/x-www-form-urlencoded and multipart/form-data as Navicat may
// send either.
func parseForm(r *http.Request) error {
	// 内存中最多保留 64MB 的表单数据，剩余部分由标准库写入临时文件。
	err := r.ParseMultipartForm(64 << 20)
	if err == nil || errors.Is(err, http.ErrNotMultipart) {
		return nil
	}
	return err
}

// formQueries 按 PHP 中 $_POST["q"] 的语义提取查询列表。
// Navicat 使用 multipart/form-data，字段名可能是 "q"、"q[]" 或
// "q[0]"、"q[1]"……；PHP 会把后者折叠为数组，而 Go 的 url.Values 保留原始
// 字段名，因此这里收集方括号形式，按索引排序后依次拼接。
// formQueries extracts the query list following PHP's $_POST["q"] semantics.
// Navicat sends multipart/form-data where the fields may be named "q",
// "q[]" or "q[0]", "q[1]", ... PHP folds the latter into an array; Go's
// url.Values keeps the raw field names, so the bracket forms are collected,
// sorted by index and concatenated in order.
func formQueries(form url.Values) []string {
	// 优先使用普通字段名 "q"（可能有多个同名值）。
	if values, ok := form["q"]; ok {
		return append([]string(nil), values...)
	}

	type queryField struct {
		index int    // q[N] 中的 N（q[N]'s N）；q[] 使用 len(form) 使其排在编号项之后（so it sorts after numbered entries）
		key   string // 原始字段名（original field name）
	}
	var fields []queryField
	for key := range form {
		if !strings.HasPrefix(key, "q[") || !strings.HasSuffix(key, "]") {
			continue
		}
		index := len(form)
		// q[N] 取 N 作为序号；q[] 没有编号，排在所有编号项之后。
		if inner := key[2 : len(key)-1]; inner != "" {
			if n, err := strconv.Atoi(inner); err == nil {
				index = n
			}
		}
		fields = append(fields, queryField{index: index, key: key})
	}
	if len(fields) == 0 {
		return nil
	}
	// 按索引排序，索引相同再按字段名排序，保证拼接顺序稳定。
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].index != fields[j].index {
			return fields[i].index < fields[j].index
		}
		return fields[i].key < fields[j].key
	})
	var queries []string
	for _, f := range fields {
		queries = append(queries, form[f.key]...)
	}
	return queries
}

// decodeQueries 在 enableBase64 为真时对查询就地做 base64 解码：先尝试带填充
// 的标准编码，再尝试无填充形式；仍然解码失败的查询保持原样（与参考的 Go 移植
// 实现一致）。
// decodeQueries base64-decodes the queries in place when enableBase64 is
// set. Standard padding is tried first, then the unpadded form; a query that
// still fails to decode is left untouched (matching the reference Go port).
func decodeQueries(queries []string, enableBase64 bool) {
	if !enableBase64 {
		return
	}
	for i, q := range queries {
		decoded, err := base64.StdEncoding.DecodeString(q)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(q)
		}
		if err != nil {
			continue
		}
		queries[i] = string(decoded)
	}
}
