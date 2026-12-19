// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type p31ErrWriter struct {
	err error
}

func (w p31ErrWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

func p31ReadValidAnswers(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "answers", "testdata", "cloud-init.json"))
	if err != nil {
		t.Fatalf("read testdata cloud-init.json: %v", err)
	}
	return data
}

func TestRunUsageErrorsP31(t *testing.T) {
	cases := [][]string{
		nil,
		{"validate"},
		{"plan", "--input"},
		{"apply", "--input", "-"},
		{"validate", "--file", "-"},
		{"plan", "--input", ""},
		{"validate", "--input", "-", "extra"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := run(args, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
		if stdout.Len() != 0 {
			t.Errorf("run(%q) wrote to stdout: %q", args, stdout.String())
		}
		if !strings.Contains(stderr.String(), "usage: appliance-answers") {
			t.Errorf("run(%q) stderr = %q, want usage", args, stderr.String())
		}
	}
}

func TestRunMissingFileAndDirectoryErrorP31(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	if code := run([]string{"validate", "--input", missing}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("missing file exit %d, want 2", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "cannot open answers input") {
		t.Fatalf("missing file stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	dir := t.TempDir()
	if code := run([]string{"plan", "--input", dir}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("directory input exit %d, want 2 (stderr=%q)", code, stderr.String())
	}
	if stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("directory input stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunValidateAndPlanFromStdinP31(t *testing.T) {
	valid := p31ReadValidAnswers(t)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate", "--input", "-"}, bytes.NewReader(valid), &stdout, &stderr); code != 0 {
		t.Fatalf("validate exit %d: %s", code, stderr.String())
	}
	if stdout.String() != "valid appliance answers; no installation performed\n" || stderr.Len() != 0 {
		t.Fatalf("validate stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"plan", "--input", "-"}, bytes.NewReader(valid), &stdout, &stderr); code != 0 {
		t.Fatalf("plan exit %d: %s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("plan stderr = %q, want empty", stderr.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("plan stdout is not valid JSON: %v", err)
	}
	if execVal, ok := decoded["executable"].(bool); !ok || execVal {
		t.Fatalf("plan executable = %v (present=%t), want false", decoded["executable"], ok)
	}
}

func TestRunValidationErrorExitsOneP31(t *testing.T) {
	invalid := `{"schema":"appliance-answers/v999"}`
	for _, cmd := range []string{"validate", "plan"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{cmd, "--input", "-"}, strings.NewReader(invalid), &stdout, &stderr)
		if code != 1 {
			t.Errorf("%s invalid doc exit %d, want 1 (stderr=%q)", cmd, code, stderr.String())
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("%s invalid doc stdout=%q stderr=%q", cmd, stdout.String(), stderr.String())
		}
	}
}

func TestRunStdoutWriteFailureExitsTwoP31(t *testing.T) {
	valid := p31ReadValidAnswers(t)
	for _, cmd := range []string{"validate", "plan"} {
		var stderr bytes.Buffer
		code := run([]string{cmd, "--input", "-"}, bytes.NewReader(valid), p31ErrWriter{err: errors.New("broken pipe")}, &stderr)
		if code != 2 {
			t.Errorf("%s write failure exit %d, want 2", cmd, code)
		}
		if !strings.Contains(stderr.String(), "cannot write result") {
			t.Errorf("%s write failure stderr = %q, want cannot write result", cmd, stderr.String())
		}
	}
}
