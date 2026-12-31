package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVendorVersionsAndReplacements(t *testing.T) {
	value, err := observeVendor([]byte("# example.org/a v1.2.3\n## explicit; go 1.24\nexample.org/a/pkg\n# example.org/b v1.0.0 => ../private\nexample.org/b\n# example.org/b => ../private\n"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(value)
	if strings.Contains(string(raw), "private") {
		t.Fatal("replacement path disclosed")
	}
	rows := value.(map[string]any)["modules"].([]vendorModule)
	if len(rows) != 2 || rows[0].Version != "v1.2.3" || rows[0].Replaced || !rows[1].Replaced {
		t.Fatalf("wrong vendor observations: %s", raw)
	}
}

func TestInvalidVendorInputRefused(t *testing.T) {
	for _, content := range []string{
		"# ../../escape v1.2.3\n", "# example.org/a v1.0.0\n# example.org/a v2.0.0\n",
		"# example.org/a v1.0.0\nexample.org/b\n", "# example.org/a latest\n",
		"# example.org/a v1.0.0 unknown\n",
	} {
		if _, err := observeVendor([]byte(content)); err == nil {
			t.Fatalf("accepted invalid vendor input: %q", content)
		}
	}
}

const mit = `Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.`

func TestOnlyWholeSingleLicenseTextIsClassified(t *testing.T) {
	for _, test := range []struct{ text, expected string }{
		{mit, "MIT"},
		{mit + "\nCommercial use prohibited.", "NOASSERTION"},
		{mit + "\n" + mit, "NOASSERTION"},
		{"https://opensource.org/license/mit/", "NOASSERTION"},
		{"An unknown private license", "NOASSERTION"},
	} {
		result, err := observeLicense([]byte(test.text))
		if err != nil || result.(map[string]any)["expression"] != test.expected {
			t.Fatalf("classification: %v %v", result, err)
		}
	}
	if _, err := observeLicenses([]byte(`{"unbound":"text"}`)); err == nil {
		t.Fatal("unbound batch accepted")
	}
}
