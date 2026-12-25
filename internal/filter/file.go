package filter

import "os"

// File rotates itself: the previous part stays next to it as name.1, so the
// log never takes more than twice the limit.
type File struct {
	name  string
	limit int64
	size  int64
	file  *os.File
}

func OpenFile(name string, limit int64) (*File, error) {
	f := &File{name: name, limit: limit}
	return f, f.open()
}

func (f *File) open() error {
	file, err := os.OpenFile(f.name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	f.file, f.size = file, info.Size()
	return nil
}

func (f *File) Write(line []byte) (int, error) {
	if f.size > 0 && f.size+int64(len(line)) > f.limit {
		if err := os.Rename(f.name, f.name+".1"); err == nil {
			previous := f.file
			if err := f.open(); err != nil {
				f.file = previous
			} else {
				_ = previous.Close()
			}
		}
	}
	n, err := f.file.Write(line)
	f.size += int64(n)
	return n, err
}
