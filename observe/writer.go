package observe

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// The record log is a directory of JSON-lines files:
//
//	current.jsonl                       the file being appended to
//	records-<firstseq>-<lastseq>.jsonl  a rotated, complete file
//
// Every line is one Record. Each record's Prev is the sha256 of the previous
// line's bytes, and the chain runs straight across a rotation, so the files
// together are one chain. Deleting or editing a line breaks the hash of every
// line after it. Dropping the oldest rotated files (retention) leaves a chain
// that still verifies from the oldest line that remains. A side file, "head",
// names the last record, which is what catches a cut or edited END of the log.
//
// What this does not do: the chain is hash-linked, not signed, so whoever can
// rewrite the whole directory (root on the box) can produce a consistent
// forgery, and removing the oldest files looks the same as retention.
const (
	headName    = "head"
	currentName = "current.jsonl"
	rotatedPfx  = "records-"
	rotatedSfx  = ".jsonl"

	// DefaultMaxBytes is the size at which the current file is rotated.
	DefaultMaxBytes = 64 << 20
	// DefaultKeep is how many rotated files are kept before the oldest is
	// removed.
	DefaultKeep = 16
)

// hashLine is the chain link for a line: "sha256:<hex>" over the JSON bytes,
// without the trailing newline.
func hashLine(line []byte) string {
	sum := sha256.Sum256(line)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Writer appends records to the log, maintaining the chain. It is safe for
// concurrent Append.
type Writer struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	keep     int

	f        *os.File
	head     *os.File // "<seq> <hash>" of the last record: catches a cut or edited tail
	size     int64
	seq      uint64 // seq of the last record written
	prev     string // hash of the last line written
	firstSeq uint64 // seq of the first record in the current file (0 = empty)
}

// Options tunes a Writer. Zero values take the defaults.
type Options struct {
	MaxBytes int64
	Keep     int
}

// OpenWriter opens (creating if needed) the record log in dir and resumes the
// chain from the last line already written, so a restart continues the same
// chain rather than starting a new one.
func OpenWriter(dir string, o Options) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("observe: record dir: %w", err)
	}
	w := &Writer{dir: dir, maxBytes: o.MaxBytes, keep: o.Keep}
	if w.maxBytes <= 0 {
		w.maxBytes = DefaultMaxBytes
	}
	if w.keep <= 0 {
		w.keep = DefaultKeep
	}
	// A crash or a full disk can leave a partial last line. Cut it off before
	// anything is appended, or the next record would be glued onto it and the
	// log could never be parsed again.
	if err := trimPartialLine(filepath.Join(dir, currentName)); err != nil {
		return nil, fmt.Errorf("observe: repair record log: %w", err)
	}
	if err := w.resume(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, currentName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("observe: open record log: %w", err)
	}
	if h, herr := os.OpenFile(filepath.Join(dir, headName), os.O_CREATE|os.O_WRONLY, 0o600); herr == nil {
		w.head = h
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	w.f, w.size = f, st.Size()
	return w, nil
}

// resume restores seq/prev from the newest line on disk: the current file's
// last line, or - when the current file is empty or absent - the newest rotated
// file's last line.
func (w *Writer) resume() error {
	cur := filepath.Join(w.dir, currentName)
	first, last, lastLine, err := scanEnds(cur)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("observe: resume %s: %w", cur, err)
	}
	if lastLine != nil {
		w.firstSeq, w.seq, w.prev = first, last, hashLine(lastLine)
		return nil
	}
	files, err := rotatedFiles(w.dir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	_, last, lastLine, err = scanEnds(files[len(files)-1])
	if err != nil {
		return fmt.Errorf("observe: resume %s: %w", files[len(files)-1], err)
	}
	if lastLine != nil {
		w.seq, w.prev = last, hashLine(lastLine)
	}
	return nil
}

// scanEnds returns the seq of the first and last complete records in path and
// the bytes of the last line. A trailing partial line (a crash mid-write) is
// ignored, which is the safe reading: the chain resumes from the last line
// that was fully written.
func scanEnds(path string) (first, last uint64, lastLine []byte, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, nil, err
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 1<<16)
	for {
		line, rerr := rd.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			body := line[:len(line)-1]
			var hdr struct {
				Seq uint64 `json:"seq"`
			}
			if json.Unmarshal(body, &hdr) == nil && hdr.Seq > 0 {
				if first == 0 {
					first = hdr.Seq
				}
				last = hdr.Seq
				lastLine = append(lastLine[:0], body...)
			}
		}
		if rerr != nil {
			break
		}
	}
	return first, last, lastLine, nil
}

// rotatedFiles lists the rotated files in chain order (by first seq).
func rotatedFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	type rf struct {
		path  string
		first uint64
	}
	var out []rf
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, rotatedPfx) || !strings.HasSuffix(n, rotatedSfx) {
			continue
		}
		var a, b uint64
		if _, err := fmt.Sscanf(strings.TrimSuffix(strings.TrimPrefix(n, rotatedPfx), rotatedSfx), "%d-%d", &a, &b); err != nil {
			continue
		}
		out = append(out, rf{filepath.Join(dir, n), a})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].first < out[j].first })
	paths := make([]string, len(out))
	for i, r := range out {
		paths[i] = r.path
	}
	return paths, nil
}

// Append assigns the record its seq and prev, writes it as one line, and
// advances the chain. The record is updated in place so the caller can see the
// seq it was given.
func (w *Writer) Append(r *Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return errors.New("observe: writer is closed")
	}
	r.V = Version
	r.Seq = w.seq + 1
	r.Prev = w.prev
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(line)+1)
	buf = append(buf, line...)
	buf = append(buf, '\n')
	if _, err := w.f.Write(buf); err != nil {
		return err
	}
	if w.firstSeq == 0 {
		w.firstSeq = r.Seq
	}
	w.seq = r.Seq
	w.prev = hashLine(line)
	w.size += int64(len(buf))
	w.writeHead()
	if w.size >= w.maxBytes {
		return w.rotateLocked()
	}
	return nil
}

// rotateLocked renames the current file to its rotated name and starts a fresh
// one. The chain state is untouched, so the first line of the new file links to
// the last line of the old one.
func (w *Writer) rotateLocked() error {
	if err := w.f.Close(); err != nil {
		return err
	}
	cur := filepath.Join(w.dir, currentName)
	rot := filepath.Join(w.dir, fmt.Sprintf("%s%020d-%020d%s", rotatedPfx, w.firstSeq, w.seq, rotatedSfx))
	if err := os.Rename(cur, rot); err != nil {
		return err
	}
	f, err := os.OpenFile(cur, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		w.f = nil
		return err
	}
	w.f, w.size, w.firstSeq = f, 0, 0
	// Retention: drop the oldest rotated files past the keep count.
	if files, err := rotatedFiles(w.dir); err == nil {
		for len(files) > w.keep {
			_ = os.Remove(files[0])
			files = files[1:]
		}
	}
	return nil
}

// writeHead records the seq and hash of the last line in a side file. The chain
// alone cannot show that its END was cut off or that its last line was edited -
// nothing follows to contradict it - so Verify checks the log's tail against
// this. It is fixed-width and rewritten in place, so it is one small pwrite.
func (w *Writer) writeHead() {
	if w.head == nil {
		return
	}
	_, _ = w.head.WriteAt([]byte(fmt.Sprintf("%020d %s\n", w.seq, w.prev)), 0)
}

// trimPartialLine cuts a trailing line that has no newline.
func trimPartialLine(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return err
	}
	const chunk = 1 << 16
	end := st.Size()
	for pos := end; pos > 0; {
		n := int64(chunk)
		if pos < n {
			n = pos
		}
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, pos-n); err != nil {
			return err
		}
		if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
			keep := pos - n + int64(i) + 1
			if keep == end {
				return nil // the file already ends on a newline
			}
			return f.Truncate(keep)
		}
		pos -= n
	}
	return f.Truncate(0) // no newline at all: the only line is partial
}

// Seq returns the seq of the last record written.
func (w *Writer) Seq() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seq
}

// Close closes the log file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	if w.head != nil {
		_ = w.head.Close()
		w.head = nil
	}
	return err
}

// files returns every log file in chain order: the rotated files, then the
// current one.
func files(dir string) ([]string, error) {
	out, err := rotatedFiles(dir)
	if err != nil {
		return nil, err
	}
	cur := filepath.Join(dir, currentName)
	if _, err := os.Stat(cur); err == nil {
		out = append(out, cur)
	}
	return out, nil
}

// Scan calls fn for every record in the log, oldest first. A line that does
// not parse stops the scan with an error.
func Scan(dir string, fn func(*Record) error) error {
	fs, err := files(dir)
	if err != nil {
		return err
	}
	for _, p := range fs {
		if err := scanFile(p, func(_ []byte, r *Record) error { return fn(r) }); err != nil {
			return err
		}
	}
	return nil
}

func scanFile(path string, fn func(line []byte, r *Record) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 1<<16)
	n := 0
	for {
		line, rerr := rd.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			n++
			body := bytes.TrimSuffix(line, []byte{'\n'})
			var r Record
			if err := json.Unmarshal(body, &r); err != nil {
				return fmt.Errorf("observe: %s line %d: %w", filepath.Base(path), n, err)
			}
			if err := fn(body, &r); err != nil {
				return err
			}
		}
		if rerr != nil {
			return nil
		}
	}
}

// Verify walks the whole log and checks the chain: seq increases by exactly one
// and every record's Prev is the hash of the line before it. It returns the
// number of records verified. The first record on disk is the anchor - its
// Prev is accepted as given, since retention may have removed what it pointed
// at - so Verify proves the log is intact from its oldest remaining line.
func Verify(dir string) (uint64, error) {
	fs, err := files(dir)
	if err != nil {
		return 0, err
	}
	var (
		count    uint64
		lastSeq  uint64
		lastHash string
		started  bool
	)
	for _, p := range fs {
		err := scanFile(p, func(line []byte, r *Record) error {
			if started {
				if r.Seq != lastSeq+1 {
					return fmt.Errorf("observe: chain broken at seq %d in %s: expected seq %d (a record is missing or out of order)", r.Seq, filepath.Base(p), lastSeq+1)
				}
				if r.Prev != lastHash {
					return fmt.Errorf("observe: chain broken at seq %d in %s: prev does not match the record before it (a record was altered or removed)", r.Seq, filepath.Base(p))
				}
			}
			started = true
			lastSeq, lastHash = r.Seq, hashLine(line)
			count++
			return nil
		})
		if err != nil {
			return count, err
		}
	}
	// The tail: the last line on disk must be the one the head file names.
	if hb, err := os.ReadFile(filepath.Join(dir, headName)); err == nil {
		var hseq uint64
		var hhash string
		if _, serr := fmt.Sscanf(string(hb), "%d %s", &hseq, &hhash); serr == nil && hseq > 0 {
			switch {
			case hseq > lastSeq:
				return count, fmt.Errorf("observe: the log ends at seq %d but %d records were written (the end of the log was cut off)", lastSeq, hseq)
			case hseq < lastSeq:
				return count, fmt.Errorf("observe: the log ends at seq %d but the head says %d (records were appended outside the writer)", lastSeq, hseq)
			case hhash != lastHash:
				return count, fmt.Errorf("observe: the last record (seq %d) does not match the head (it was altered)", lastSeq)
			}
		}
	}
	return count, nil
}

// LastOrigin finds the highest sequence number among records whose Origin is
// prefix followed by a number ("adr:<instance>#" -> the n in "...#n"). It reads
// the log newest file first and stops at the first file that holds any such
// record. maxFiles bounds how many files it will read (0 means all of them):
// the caller is recovering a cursor that was at most a few seconds stale, so
// the answer is in the newest file or two, and an unbounded search would let
// whoever chooses the prefix make it read the whole log.
func LastOrigin(dir, prefix string, maxFiles int) (seq uint64, found bool, err error) {
	fs, err := files(dir)
	if err != nil {
		return 0, false, err
	}
	if maxFiles > 0 && len(fs) > maxFiles {
		fs = fs[len(fs)-maxFiles:]
	}
	needle := []byte(`"origin":"` + prefix)
	for i := len(fs) - 1; i >= 0 && !found; i-- {
		f, err := os.Open(fs[i])
		if err != nil {
			return 0, false, err
		}
		rd := bufio.NewReaderSize(f, 1<<16)
		for {
			line, rerr := rd.ReadBytes('\n')
			if j := bytes.Index(line, needle); j >= 0 && len(line) > 0 && line[len(line)-1] == '\n' {
				rest := line[j+len(needle):]
				var n uint64
				k := 0
				for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' {
					n = n*10 + uint64(rest[k]-'0')
					k++
				}
				// The number must be the whole remainder of the origin string.
				if k > 0 && k < len(rest) && rest[k] == '"' {
					found = true
					if n > seq {
						seq = n
					}
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = f.Close()
	}
	return seq, found, nil
}
