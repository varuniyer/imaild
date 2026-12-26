// Command check runs the checks that docs/builds.md describes.
package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// repositoryName names the copy of the checkout in the work directory.
const repositoryName = "repository"

// unprivilegedFlag starts the process that runs the checks as nobody.
const unprivilegedFlag = "-unprivileged"

func unprivilegedChecks(work string) error {
	repository := filepath.Join(work, repositoryName)
	solomail, clientTests := work+"/solomail", work+"/client-tests"
	packages := []string{".", "./report-server"}
	for _, arguments := range [][]string{
		{"get", "-u", "-t", "./..."},
		{"mod", "tidy"},
		{"build", "-o", solomail, "."},
		{"build", "-o", clientTests, "./client-tests"},
	} {
		if err := run(os.Stdout, repository, nil, "go", arguments...); err != nil {
			return err
		}
	}
	runClientTest := func(log io.Writer, name string) error {
		return run(log, repository, nil, clientTests, name, solomail)
	}
	checks := []check{
		{"static_checks", func(log io.Writer) error {
			if err := gofmt(log, repository); err != nil {
				return err
			}
			if err := run(log, repository, nil, "go", "vet", "./..."); err != nil {
				return err
			}
			imported, err := capturedOutput(log, repository, nil, "go", append([]string{"list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}"}, packages...)...)
			if err != nil {
				return err
			}
			if imported != "SoloMail\nSoloMail/report-server" {
				return errors.New("The builds import packages from outside the standard library: " + imported)
			}
			return run(log, repository, nil, "go", "run", "golang.org/x/vuln/cmd/govulncheck@latest", "./...")
		}},
		{"go test ./...", func(log io.Writer) error { return run(log, repository, nil, "go", "test", "./...") }},
		{"client-tests pebble", func(log io.Writer) error { return runClientTest(log, "pebble") }},
		{"client-tests every-request", func(log io.Writer) error { return runClientTest(log, "every-request") }},
		{"client-tests wkd", func(log io.Writer) error { return runClientTest(log, "wkd") }},
		{"cross_builds", func(log io.Writer) error {
			for _, architecture := range architectures {
				for _, program := range packages {
					if err := run(log, repository, []string{"GOARCH=" + architecture}, "go", "build", "-o", os.DevNull, program); err != nil {
						return err
					}
				}
			}
			return nil
		}},
	}
	// By default Go may spend the whole fuzz time minimizing one new input, so each gets one execution.
	for _, program := range packages {
		listing, err := capturedOutput(os.Stdout, repository, nil, "go", "test", "-list", ".", program)
		if err != nil {
			return err
		}
		// The list also names the other tests and ends with the package's result line.
		for _, target := range strings.Fields(listing) {
			if !strings.HasPrefix(target, "Fuzz") {
				continue
			}
			checks = append(checks, check{"fuzz " + target, func(log io.Writer) error {
				return run(log, repository, nil, "go", "test", "-run", "^$", "-fuzz", "^"+target+"$", "-fuzztime", "60s", "-fuzzminimizetime", "1x", program)
			}})
		}
	}
	return inParallel(checks)
}

func main() {
	exitOnFailure(func() error {
		if len(os.Args) == 3 && os.Args[1] == unprivilegedFlag {
			return unprivilegedChecks(os.Args[2])
		}
		work, err := workDirectory(map[string]string{repositoryName: "."})
		if work != "" {
			defer os.RemoveAll(work)
		}
		if err != nil {
			return err
		}
		return runUnprivileged(work, unprivilegedFlag, work)
	})
}
