package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteTimestampsAndRotates(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 23, 59, 58, 0, time.Local)
	w, err := open(dir, 14, func() time.Time { return now })
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = w.Close() }()

	w.Write(now, "first line")
	w.Write(now.Add(time.Second), "multi\r\nline\n")
	next := now.Add(3 * time.Second) // crosses midnight
	w.Write(next, "next day")
	if err := w.Err(); err != nil {
		t.Fatalf("write error: %v", err)
	}

	day1, err := os.ReadFile(filepath.Join(dir, "sliceconnect-2026-12-20.log"))
	if err != nil {
		t.Fatalf("read day1: %v", err)
	}
	want := "2026-12-20 23:59:58.000  first line\r\n" +
		"2026-12-20 23:59:59.000  multi\r\n" +
		"2026-12-20 23:59:59.000  line\r\n"
	if string(day1) != want {
		t.Errorf("day1 content =\n%q\nwant\n%q", day1, want)
	}

	day2, err := os.ReadFile(filepath.Join(dir, "sliceconnect-2026-12-21.log"))
	if err != nil {
		t.Fatalf("read day2: %v", err)
	}
	if !strings.HasPrefix(string(day2), "2026-12-21 00:00:01.000  next day") {
		t.Errorf("day2 content = %q", day2)
	}
}

func TestOpenPrunesOldFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"sliceconnect-2026-12-01.log",
		"sliceconnect-2026-12-02.log",
		"sliceconnect-2026-12-03.log",
		"sliceconnect-notadate.log",
		"other.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)
	w, err := open(dir, 2, func() time.Time { return now })
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = w.Close() }()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := []string{"other.txt", "sliceconnect-2026-12-03.log", "sliceconnect-2026-12-04.log", "sliceconnect-notadate.log"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("files after prune = %v, want %v", got, want)
	}
}

func TestNilWriterIsNoop(t *testing.T) {
	var w *Writer
	w.Write(time.Now(), "ignored")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Dir() != "" || w.Err() != nil {
		t.Fatal("nil writer should be inert")
	}
}
