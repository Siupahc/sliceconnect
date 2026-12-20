// Package logfile persists timestamped application logs to daily files with retention.
package logfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	filePrefix = "sliceconnect-"
	fileSuffix = ".log"
	dateLayout = "2006-01-02"

	// TimeLayout is the timestamp prefix written before every line in log files.
	TimeLayout = "2006-01-02 15:04:05.000"
)

// Writer appends lines to <dir>/sliceconnect-YYYY-MM-DD.log, switching file at midnight
// and keeping only the most recent files. It is safe for concurrent use; a nil *Writer
// discards everything so callers do not need to guard against setup failures.
type Writer struct {
	mu      sync.Mutex
	dir     string
	keep    int
	now     func() time.Time
	day     string
	f       *os.File
	lastErr error
}

// Open creates dir if needed, removes log files beyond the keep most recent ones,
// and returns a Writer appending to today's file.
func Open(dir string, keep int) (*Writer, error) {
	return open(dir, keep, time.Now)
}

func open(dir string, keep int, now func() time.Time) (*Writer, error) {
	if keep < 1 {
		keep = 1
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	w := &Writer{dir: dir, keep: keep, now: now}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.rotateLocked(now()); err != nil {
		return nil, err
	}
	return w, nil
}

// Dir returns the directory holding the log files.
func (w *Writer) Dir() string {
	if w == nil {
		return ""
	}
	return w.dir
}

// Write appends line prefixed with t formatted as TimeLayout. Multi-line messages are
// split so that every physical line carries a timestamp; trailing newlines are dropped.
func (w *Writer) Write(t time.Time, line string) {
	if w == nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.rotateLocked(t); err != nil {
		w.lastErr = err
		return
	}
	var b strings.Builder
	stamp := t.Format(TimeLayout)
	for _, l := range strings.Split(strings.ReplaceAll(line, "\r\n", "\n"), "\n") {
		b.WriteString(stamp)
		b.WriteString("  ")
		b.WriteString(strings.TrimRight(l, "\r"))
		b.WriteString("\r\n")
	}
	if _, err := w.f.WriteString(b.String()); err != nil {
		w.lastErr = err
	}
}

// Err returns the last write or rotation error, if any.
func (w *Writer) Err() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastErr
}

// Close closes the current file.
func (w *Writer) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

func (w *Writer) rotateLocked(t time.Time) error {
	day := t.Format(dateLayout)
	if w.f != nil && day == w.day {
		return nil
	}
	path := filepath.Join(w.dir, filePrefix+day+fileSuffix)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	if w.f != nil {
		_ = w.f.Close()
	}
	w.f = f
	w.day = day
	w.pruneLocked()
	return nil
}

// pruneLocked deletes the oldest log files so that at most keep remain.
func (w *Writer) pruneLocked() {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, fileSuffix) {
			continue
		}
		if _, err := time.Parse(dateLayout, strings.TrimSuffix(strings.TrimPrefix(name, filePrefix), fileSuffix)); err != nil {
			continue
		}
		names = append(names, name)
	}
	if len(names) <= w.keep {
		return
	}
	sort.Strings(names) // ISO dates sort chronologically.
	for _, name := range names[:len(names)-w.keep] {
		_ = os.Remove(filepath.Join(w.dir, name))
	}
}
