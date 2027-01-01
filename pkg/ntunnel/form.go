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

// parseForm parses the request body into r.PostForm, supporting both
// application/x-www-form-urlencoded and multipart/form-data as Navicat may
// send either.
func parseForm(r *http.Request) error {
	err := r.ParseMultipartForm(64 << 20)
	if err == nil || errors.Is(err, http.ErrNotMultipart) {
		return nil
	}
	return err
}

// formQueries extracts the query list following PHP's $_POST["q"] semantics.
// Navicat sends multipart/form-data where the fields may be named "q",
// "q[]" or "q[0]", "q[1]", ... PHP folds the latter into an array; Go's
// url.Values keeps the raw field names, so the bracket forms are collected,
// sorted by index and concatenated in order.
func formQueries(form url.Values) []string {
	if values, ok := form["q"]; ok {
		return append([]string(nil), values...)
	}

	type queryField struct {
		index int    // q[N]'s N; q[] uses len(form) so it sorts after numbered entries
		key   string // original field name
	}
	var fields []queryField
	for key := range form {
		if !strings.HasPrefix(key, "q[") || !strings.HasSuffix(key, "]") {
			continue
		}
		index := len(form)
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
