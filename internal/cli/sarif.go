package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/explain"
)

// SARIF 2.1.0, the subset GitHub code scanning reads. Only fail, warn and
// unknown results become SARIF results (error, warning, note); pass and info
// are not findings. A result points at the file the report came from (the
// line of the -i target file that lists the host, or the wg-quick config);
// --sarif-file names a file for reports that have none. A result with no file
// still carries the target as a logical location, which other SARIF readers
// show, but GitHub does not display it.
const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	sarifInfoURI = "https://github.com/admiralhr99/pqprobe"
	sarifDocs    = "https://github.com/admiralhr99/pqprobe/blob/main/docs/reference.md"
	// sarifFingerprint is the partialFingerprints key; bump the suffix if the
	// fingerprint input ever changes, so old alerts close instead of matching
	// new ones wrongly.
	sarifFingerprint = "pqprobeFinding/v1"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string        `json:"id"`
	Name             string        `json:"name"`
	ShortDescription sarifText     `json:"shortDescription"`
	FullDescription  *sarifText    `json:"fullDescription,omitempty"`
	Help             *sarifText    `json:"help,omitempty"`
	HelpURI          string        `json:"helpUri"`
	Properties       sarifRuleProp `json:"properties"`
}

type sarifRuleProp struct {
	Tags []string `json:"tags"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          sarifResultProp   `json:"properties"`
}

type sarifResultProp struct {
	Target  string `json:"target"`
	Service string `json:"service"`
	Status  string `json:"pqprobeStatus"`
	Posture string `json:"posture"`
	Subject string `json:"subject,omitempty"`
}

type sarifLocation struct {
	Physical *sarifPhysical `json:"physicalLocation,omitempty"`
	Logical  []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	Artifact sarifArtifact `json:"artifactLocation"`
	Region   *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// sarifLevel maps a result status to a SARIF level; ok is false for statuses
// that are not findings.
func sarifLevel(s check.Status) (string, bool) {
	switch s {
	case check.Fail:
		return "error", true
	case check.Warn:
		return "warning", true
	case check.Unknown:
		return "note", true
	}
	return "", false
}

// sarifURI turns a file name as the user gave it into the relative,
// forward-slash path GitHub matches against the repository. A path outside
// the working directory stays absolute and is written as a file URI.
func sarifURI(file, wd string) string {
	p := filepath.Clean(file)
	if filepath.IsAbs(p) && wd != "" {
		if rel, err := filepath.Rel(wd, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			p = rel
		}
	}
	p = filepath.ToSlash(p)
	if filepath.IsAbs(filepath.FromSlash(p)) || strings.HasPrefix(p, "/") {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p // Windows drive path
		}
		return "file://" + p
	}
	return p
}

// sarifRuleFor builds a rule from the explain catalog, falling back to the
// result's title for an ID the catalog does not have.
func sarifRuleFor(id, title string) sarifRule {
	r := sarifRule{ID: id, Name: id, HelpURI: sarifDocs,
		Properties: sarifRuleProp{Tags: []string{"security", "cryptography", "post-quantum"}}}
	e, ok := explain.Lookup(id)
	if !ok {
		r.ShortDescription = sarifText{Text: clip(title, 1024)}
		return r
	}
	r.ShortDescription = sarifText{Text: clip(firstSentence(e.Why), 1024)}
	r.FullDescription = &sarifText{Text: clip(e.Why, 1024)}
	help := e.Why
	if e.Fix != "" {
		help += "\n\nFix: " + e.Fix
	}
	if e.Notes != "" {
		help += "\n\nNotes: " + e.Notes
	}
	r.Help = &sarifText{Text: help}
	return r
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 3
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// sarifFingerprintOf identifies a finding across runs: the same check on the
// same target and subject keeps its alert; a fixed one closes.
func sarifFingerprintOf(r *check.Report, res check.Result) string {
	h := sha256.Sum256([]byte(strings.Join([]string{r.Service, r.StartTLS, r.Target, r.IP, res.ID, res.Subject}, "\x00")))
	return hex.EncodeToString(h[:16])
}

func sarifMessage(r *check.Report, res check.Result) string {
	var b strings.Builder
	b.WriteString(r.Target)
	if r.IP != "" {
		b.WriteString(" (" + r.IP + ")")
	}
	b.WriteString(": " + res.Title)
	if res.Detail != "" {
		b.WriteString(": " + res.Detail)
	}
	if res.Fix != "" {
		b.WriteString("\nFix: " + res.Fix)
	}
	return b.String()
}

// writeSARIF writes one run with a rule per result ID that has a finding.
// wd is the working directory, for relative file paths.
func writeSARIF(w io.Writer, version string, reps []*check.Report, wd string) error {
	run := sarifRun{Tool: sarifTool{Driver: sarifDriver{Name: "pqprobe", Version: version, InformationURI: sarifInfoURI, Rules: []sarifRule{}}},
		Results: []sarifResult{}}
	type pending struct {
		rep *check.Report
		res check.Result
		lvl string
	}
	var found []pending
	titles := map[string]string{}
	for _, r := range reps {
		for _, res := range r.Results {
			lvl, ok := sarifLevel(res.Status)
			if !ok {
				continue
			}
			found = append(found, pending{r, res, lvl})
			if _, seen := titles[res.ID]; !seen {
				titles[res.ID] = res.Title
			}
		}
	}
	ids := make([]string, 0, len(titles))
	for id := range titles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := make(map[string]int, len(ids))
	for i, id := range ids {
		index[id] = i
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRuleFor(id, titles[id]))
	}
	for _, f := range found {
		loc := sarifLocation{Logical: []sarifLogical{{Name: f.rep.Target, FullyQualifiedName: f.rep.Service + "://" + f.rep.Target, Kind: "resource"}}}
		if o := f.rep.Origin; o != nil && o.File != "" {
			loc.Physical = &sarifPhysical{Artifact: sarifArtifact{URI: sarifURI(o.File, wd)}}
			line := o.Line
			if line < 1 {
				line = 1
			}
			loc.Physical.Region = &sarifRegion{StartLine: line}
		}
		run.Results = append(run.Results, sarifResult{
			RuleID: f.res.ID, RuleIndex: index[f.res.ID], Level: f.lvl,
			Message:             sarifText{Text: sarifMessage(f.rep, f.res)},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{sarifFingerprint: sarifFingerprintOf(f.rep, f.res)},
			Properties: sarifResultProp{Target: f.rep.Target, Service: f.rep.Service, Status: string(f.res.Status),
				Posture: string(f.rep.Posture), Subject: f.res.Subject},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

// sarifUnanchored counts the SARIF findings with no file to point at.
func sarifUnanchored(reps []*check.Report) int {
	n := 0
	for _, r := range reps {
		if r.Origin != nil && r.Origin.File != "" {
			continue
		}
		for _, res := range r.Results {
			if _, ok := sarifLevel(res.Status); ok {
				n++
			}
		}
	}
	return n
}
