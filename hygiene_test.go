// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// This file treats LICENSING and PUBLICATION HYGIENE as tested artifacts.
//
// Both are the kind of thing that is correct on the day it is done and quietly rots
// afterwards: a new file lands without a licence header, a comment explains the code by
// referring to a revision nobody outside this repository can see, or a term that only
// means something internally leaks into published documentation. A test is cheaper than
// remembering.

// licensedExtensions are the file kinds that make up the published source, documentation
// and automation, and that therefore must carry an SPDX identifier. The set is
// deliberately explicit rather than "everything": data files and the licence itself do
// not take comments.
var licensedExtensions = map[string]bool{
	".go":   true,
	".md":   true,
	".yml":  true,
	".yaml": true,
}

// licenseSPDX is the one identifier every licensed file must carry.
const licenseSPDX = "Apache-2.0"

// repoFiles walks the repository from the root package directory (where `go test` runs)
// and returns every file whose extension is in exts. Version-control metadata and build
// output are skipped; nothing else is.
func repoFiles(t *testing.T, exts map[string]bool) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata":
				return fs.SkipDir
			}
			return nil
		}
		if exts[strings.ToLower(filepath.Ext(path))] {
			out = append(out, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the repository: %v", err)
	}
	if len(out) < 10 {
		t.Fatalf("only found %d files to check (%v) — the walk is not seeing the repository", len(out), out)
	}
	return out
}

// TestEveryPublishedFileCarriesTheLicense: a file without an SPDX identifier is a file
// whose licence a redistributor has to guess at.
func TestEveryPublishedFileCarriesTheLicense(t *testing.T) {
	want := "SPDX-License-Identifier: " + licenseSPDX
	for _, path := range repoFiles(t, licensedExtensions) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s does not carry %q", path, want)
		}
	}
}

// TestLicenseFileIsApache2: the SPDX identifiers above are a claim about THIS file. It
// has to be the licence they name.
//
// LICENSE itself is deliberately exempt from the SPDX-header rule: the canonical Apache
// text is reproduced verbatim, and prepending anything to it would make it a modified
// copy of a document that is meant to be byte-for-byte standard.
func TestLicenseFileIsApache2(t *testing.T) {
	b, err := os.ReadFile("LICENSE")
	if err != nil {
		t.Fatalf("read LICENSE: %v", err)
	}
	text := string(b)
	for _, want := range []string{
		"Apache License",
		"Version 2.0, January 2004",
		"http://www.apache.org/licenses/",
		"TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
		"Grant of Patent License",
		"END OF TERMS AND CONDITIONS",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("LICENSE does not contain %q — it is not the canonical Apache License 2.0", want)
		}
	}
	if _, err := os.Stat("NOTICE"); err == nil {
		t.Error("a NOTICE file exists but nothing in this repository requires attribution " +
			"beyond the single copyright holder; either remove it or document why it is needed")
	}
}

// hygieneExempt is the ONE file the prose scan skips: this one. It has to name the terms
// it forbids in order to forbid them, and a rule that cannot state itself is not worth
// having. The exemption is bounded and self-checking — TestForbiddenProsePatternsMatch
// and TestForbiddenProsePatternsDoNotOverreach prove the rules below still do what they
// claim, from inside the exempted file.
const hygieneExempt = "hygiene_test.go"

// forbiddenProse is what may not appear in any published file.
//
// Two categories, for two different reasons:
//
//   - LICENSING residue. The SPDX identifiers say Apache-2.0; a stray reference to a
//     reciprocal licence would contradict every one of them.
//   - HISTORY and INTERNAL vocabulary. Published code is read by people who have never
//     seen this repository's development. A comment that explains the present by
//     contrasting it with a revision they cannot look at explains nothing, and a role
//     name that exists only in private notes is worse than no name at all. Invariants
//     are timeless; describe those instead.
var forbiddenProse = []struct {
	name string
	re   *regexp.Regexp
	why  string
}{
	{
		name: "licence residue",
		re:   regexp.MustCompile(`(?i)\b(GPL|LGPL|copyleft)\b`),
		why:  "this project is " + licenseSPDX + "; such a reference contradicts every SPDX header",
	},
	{
		name: "unpublished protocol archaeology",
		re:   regexp.MustCompile(`(?i)\b(v1|v2)\b`),
		why:  "no reader can see a revision that was never published; state the invariant instead",
	},
	{
		name: "review process vocabulary",
		re:   regexp.MustCompile(`(?i)(review finding|review round|\bround[- ]?[0-9])`),
		why:  "review bookkeeping is not part of the published artifact",
	},
	{
		name: "before/after-the-fix commentary",
		re:   regexp.MustCompile(`(?i)(pre-fix|post-fix|before the fix|the old design|used to be)`),
		why:  "describe what the code guarantees now, not what an earlier revision did",
	},
	{
		name: "superseded-design vocabulary",
		re:   regexp.MustCompile(`(?i)\blegacy\b`),
		why:  "there is no superseded version for anything here to be relative to",
	},
	{
		name: "internal role vocabulary",
		re:   regexp.MustCompile(`(?i)\b(sandbox|browsers?)\b`),
		why:  "the published roles are CONSUMER and BOX; peers of a relayed conn are clients",
	},
	{
		name: "a change log this repository does not publish",
		re:   regexp.MustCompile(`(?i)\bCHANGELOG\b`),
		why:  "the public history is a single initial commit; a change log would describe nothing",
	},
	{
		name: "the superseded package path",
		re:   regexp.MustCompile(`revlnhttp\b`),
		why:  "the HTTP carrier is github.com/cwedgwood/revln/http, imported as the revhttp alias",
	},
}

// TestNoForbiddenProse scans every published file. It is deliberately
// whole-repository: the documentation tests cover README and the package docs, and these
// terms leak most easily into the places nobody re-reads — test comments and workflow
// files.
func TestNoForbiddenProse(t *testing.T) {
	exts := map[string]bool{".go": true, ".md": true, ".yml": true, ".yaml": true}
	files := repoFiles(t, exts)
	sawExempt := false
	for _, path := range files {
		if filepath.Base(path) == hygieneExempt {
			sawExempt = true
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for lineNo, line := range strings.Split(string(b), "\n") {
			for _, f := range forbiddenProse {
				if loc := f.re.FindString(line); loc != "" {
					t.Errorf("%s:%d: %s (%q): %s", path, lineNo+1, f.name, loc, f.why)
				}
			}
		}
	}
	if !sawExempt {
		t.Errorf("the %s exemption no longer applies to any file; remove it", hygieneExempt)
	}
}

// TestNoChangeLogIsPublished: this repository's public history is a single commit, so a
// change log could only describe something no reader can verify.
func TestNoChangeLogIsPublished(t *testing.T) {
	for _, name := range []string{"CHANGELOG.md", "CHANGELOG", "CHANGES.md", "HISTORY.md"} {
		if _, err := os.Stat(name); err == nil {
			t.Errorf("%s must not be part of the public repository", name)
		}
	}
}

// TestForbiddenProsePatternsMatch guards the guard: a pattern that matches nothing would
// pass the scan above forever while enforcing nothing.
func TestForbiddenProsePatternsMatch(t *testing.T) {
	for _, s := range []string{
		"licensed under the GPL",
		"this is LGPL code",
		"strong copyleft, chosen deliberately",
		"v2 documented Reset as carrying a reason",
		"see v1 of the protocol",
		"Review finding G",
		"round 3 of the review",
		"pre-fix this raced the async flush",
		"post-fix Close already got the ACK",
		"the old design was synchronous",
		"the legacy prompt close",
		"the sandbox side echoes",
		"a browser on the box",
		"see CHANGELOG.md",
		"github.com/cwedgwood/revlnhttp",
	} {
		matched := false
		for _, f := range forbiddenProse {
			if f.re.MatchString(s) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("no forbidden pattern matches %q, so that class of prose is not actually guarded", s)
		}
	}
}

// TestForbiddenProsePatternsDoNotOverreach guards the other direction: a pattern that
// fires on ordinary technical writing would make the scan something people route around
// instead of something they trust.
func TestForbiddenProsePatternsDoNotOverreach(t *testing.T) {
	for _, s := range []string{
		"IPv4 and IPv6 loopback are both bound",
		"tcp4, tcp6 and unixpacket are all networks",
		"the v4 bind is performed first",
		"TLS 1.2 is the minimum version",
		"a rounded value in whole seconds",
		"import revhttp \"github.com/cwedgwood/revln/http\"",
		"go doc github.com/cwedgwood/revln/http",
		"prefix and suffix handling",
		"a fixed staging buffer for the in-flight bytes",
		"golden path: the address was bound",
		"the client on the box connects to the bound address",
	} {
		for _, f := range forbiddenProse {
			if loc := f.re.FindString(s); loc != "" {
				t.Errorf("pattern %q fires on ordinary text %q (matched %q)", f.name, s, loc)
			}
		}
	}
}
