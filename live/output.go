package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/codiprobe/runner/result"
)

// What an engine may leave on this machine's disk and screen. It is not trusted.
const (
	maxOutput      = 200 << 20 // bytes in out/ while it runs; keepOutput keeps less
	maxOutputFiles = 5000
	minDisk        = 1 << 30 // a file that is deleted while it is open still takes room, and can't be seen in out/
	maxSaid        = 256 << 10
	maxSaidLine    = 500
)

// watchOutput stops the run when the engine writes too much. A mount has no size limit of its own.
func watchOutput(ctx context.Context, dir string, px *Proxy) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	start := diskFree(dir)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			free := diskFree(dir)
			if full := free >= 0 && free < minDisk && start-free > maxOutput; full || tooMuch(dir, maxOutput, maxOutputFiles) {
				px.Stop("the engine wrote more than it may keep on this machine")
				return
			}
		}
	}
}

// removeOutput also removes a folder that the engine made unreadable.
func removeOutput(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() && err == nil {
			_ = os.Chmod(p, 0o700) // before it is read
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}

func tooMuch(dir string, most int64, files int) bool {
	full := errors.New("full")
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if files--; files < 0 {
			return full
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed while we look
		}
		if err != nil {
			return full // it hides what it writes
		}
		if info, err := d.Info(); err == nil && !d.IsDir() {
			if most -= info.Size(); most < 0 {
				return full
			}
		}
		return nil
	})
	return errors.Is(err, full)
}

// engineOutput shows what the engine prints as lines that can't be taken for the runner's own, or do something to a terminal.
type engineOutput struct {
	to   io.Writer
	line []byte
	n    int
}

func (e *engineOutput) Write(p []byte) (int, error) {
	n := len(p) // always all of it: an engine that can't print would hang
	if e.n > maxSaid {
		return n, nil
	}
	if e.n += n; e.n > maxSaid {
		e.flush()
		fmt.Fprintln(e.to, "engine: (it prints too much; the rest is not shown)")
		return n, nil
	}
	for len(p) > 0 {
		part, rest, whole := bytes.Cut(p, []byte("\n"))
		if room := maxSaidLine - len(e.line); len(part) > room {
			part = part[:room]
		}
		e.line, p = append(e.line, part...), rest
		if whole {
			e.show()
		}
	}
	return n, nil
}

func (e *engineOutput) flush() {
	if len(e.line) > 0 {
		e.show()
	}
}

func (e *engineOutput) show() {
	fmt.Fprintln(e.to, "engine: "+result.Clean(string(bytes.TrimRight(e.line, "\r")), maxSaidLine))
	e.line = e.line[:0]
}
