package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// dkimDomainsField heads each stored message and names the domains whose DKIM signatures SoloMail
// verified, separated by spaces.
const dkimDomainsField = "Solomail-Dkim-Domains"

type storedReport struct {
	report
	name     string
	received time.Time
}

// A reportStore keeps the newest reports, newest first, each as the file of its message.
type reportStore struct {
	directory string
	capacity  int
	mutex     sync.Mutex
	reports   []storedReport
}

func openReportStore(directory string, capacity int) (*reportStore, error) {
	opened := &reportStore{directory: directory, capacity: capacity}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		// A name with a dot is a file that a stopped run left half written.
		if strings.Contains(entry.Name(), ".") {
			if err := os.Remove(path); err != nil {
				return nil, err
			}
			continue
		}
		information, err := entry.Info()
		if err != nil {
			return nil, err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if found, err := readMessage(content); err == nil {
			opened.reports = append(opened.reports, storedReport{found, entry.Name(), information.ModTime()})
		}
	}
	slices.SortFunc(opened.reports, func(a, b storedReport) int { return cmp.Compare(b.received.UnixNano(), a.received.UnixNano()) })
	return opened, opened.evict()
}

// add stores the message and returns once the disk holds it. A message that arrives again, as after
// a lost reply, keeps its one file.
func (reports *reportStore) add(content []byte, dkimDomains string) error {
	stored := append([]byte(dkimDomainsField+": "+dkimDomains+"\r\n"), content...)
	found, err := readMessage(stored)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(content)
	name := hex.EncodeToString(digest[:])
	reports.mutex.Lock()
	defer reports.mutex.Unlock()
	if slices.ContainsFunc(reports.reports, func(earlier storedReport) bool { return earlier.name == name }) {
		return nil
	}
	file, err := os.CreateTemp(reports.directory, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(stored); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(reports.directory, name)); err != nil {
		return err
	}
	directory, err := os.Open(reports.directory)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return err
	}
	reports.reports = slices.Insert(reports.reports, 0, storedReport{found, name, time.Now()})
	return reports.evict()
}

// evict removes the oldest reports past the capacity or past keptBytes.
func (reports *reportStore) evict() error {
	kept, total := 0, 0
	for kept < len(reports.reports) && kept < reports.capacity && total+reports.reports[kept].size <= keptBytes {
		total += reports.reports[kept].size
		kept++
	}
	for len(reports.reports) > kept {
		if err := os.Remove(filepath.Join(reports.directory, reports.reports[len(reports.reports)-1].name)); err != nil {
			return err
		}
		reports.reports = reports.reports[:len(reports.reports)-1]
	}
	return nil
}

// newestFirst returns the reports as they are now.
func (reports *reportStore) newestFirst() []storedReport {
	reports.mutex.Lock()
	defer reports.mutex.Unlock()
	return slices.Clone(reports.reports)
}
