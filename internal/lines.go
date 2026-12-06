package gerberos

import (
	"bufio"
	"bytes"
	"io"
)

// scanLines calls fn for every line read from r. Lines longer than max bytes
// are discarded (reported via onTooLong, if not nil) instead of aborting the
// scan, so that an oversized line cannot blind a rule.
func scanLines(r io.Reader, max int, fn func(line string), onTooLong func()) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var buf []byte
	discarding := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 && !discarding {
			if len(buf)+len(chunk) > max {
				discarding = true
				buf = buf[:0]
				if onTooLong != nil {
					onTooLong()
				}
			} else {
				buf = append(buf, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if !discarding && len(buf) > 0 {
			fn(string(bytes.TrimRight(buf, "\r\n")))
		}
		buf = buf[:0]
		discarding = false
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
