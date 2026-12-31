package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/google/licensecheck"
	"golang.org/x/mod/module"
)

// These are observations of a committed vendor tree, not the result of MVS
// or evidence of the packages selected by any particular build.
type vendorModule struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Line     int    `json:"line"`
	Replaced bool   `json:"replaced"`
}

func observeVendor(content []byte) (any, error) {
	if len(content) > maxInput || !utf8.Valid(content) {
		return nil, errors.New("go-source-input-refused")
	}
	rows := []vendorModule{}
	seen := map[string]bool{}
	current := ""
	for n, line := range strings.Split(string(content), "\n") {
		if n >= maxRecords {
			return nil, errors.New("go-source-record-budget-exceeded")
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "##" {
			continue // Explicit/go-version metadata does not select a build.
		}
		if fields[0] == "#" {
			current = ""
			if len(fields) < 3 || module.CheckImportPath(fields[1]) != nil {
				return nil, errors.New("invalid-go-source-syntax")
			}
			// Trailing replacement-only records carry no versioned occurrence.
			if fields[2] == "=>" {
				continue
			}
			if module.Check(fields[1], fields[2]) != nil || seen[fields[1]] {
				return nil, errors.New("invalid-go-source-syntax")
			}
			replaced := len(fields) > 3
			if replaced && (len(fields) < 5 || fields[3] != "=>") {
				return nil, errors.New("invalid-go-source-syntax")
			}
			seen[fields[1]] = true
			current = fields[1]
			rows = append(rows, vendorModule{fields[1], fields[2], n + 1, replaced})
			continue
		}
		if current == "" || len(fields) != 1 || module.CheckImportPath(fields[0]) != nil ||
			(fields[0] != current && !strings.HasPrefix(fields[0], current+"/")) {
			return nil, errors.New("invalid-go-source-syntax")
		}
	}
	sum := sha256.Sum256(content)
	return map[string]any{"source_sha256": hex.EncodeToString(sum[:]), "modules": rows}, nil
}

func observeLicense(content []byte) (any, error) {
	if len(content) > maxInput || !utf8.Valid(content) {
		return nil, errors.New("go-source-input-refused")
	}
	result := licensecheck.Scan(content)
	// Never turn an identifying URL, partial match, concatenated licenses or
	// added terms into a verified expression. Keep those explicitly unassessed.
	expression := "NOASSERTION"
	if result.Percent == 100 && len(result.Match) == 1 && !result.Match[0].IsURL {
		expression = result.Match[0].ID
	}
	sum := sha256.Sum256(content)
	return map[string]any{
		"source_sha256": hex.EncodeToString(sum[:]),
		"classifier":    "github.com/google/licensecheck@v0.3.1",
		"expression":    expression,
	}, nil
}

func observeLicenses(content []byte) (any, error) {
	var files map[string]string
	if len(content) > maxInput || json.Unmarshal(content, &files) != nil || len(files) > 100000 {
		return nil, errors.New("go-source-input-refused")
	}
	results := map[string]any{}
	for digest, text := range files {
		sum := sha256.Sum256([]byte(text))
		if digest != hex.EncodeToString(sum[:]) {
			return nil, errors.New("go-source-input-refused")
		}
		value, err := observeLicense([]byte(text))
		if err != nil {
			return nil, err
		}
		results[digest] = value
	}
	sum := sha256.Sum256(content)
	return map[string]any{"source_sha256": hex.EncodeToString(sum[:]), "files": results}, nil
}
