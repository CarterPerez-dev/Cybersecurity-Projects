/*
©AngelaMos | 2026
database.go

One GeoIP database, which can be replaced while it is in use

A reader maps its file into memory, and a lookup in a file that is no
longer mapped would end the process. The lock makes replace wait for
the lookups in progress before it closes the old reader.
*/

package geo

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const (
	extension     = ".mmdb"
	partialSuffix = ".part"
)

type database struct {
	source string
	name   string
	path   string

	mu     sync.RWMutex
	reader *maxminddb.Reader
}

func newDatabase(source, dir, name string) *database {
	return &database{
		source: source,
		name:   name,
		path:   filepath.Join(dir, name+extension),
	}
}

func (d *database) open() (err error) {
	d.reader, err = maxminddb.Open(d.path)
	if err != nil {
		return fmt.Errorf("opening %s: %w", d.path, err)
	}
	return nil
}

func (d *database) find(addr net.IP, record any) error {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.reader == nil {
		return nil
	}
	return d.reader.Lookup(addr, record)
}

func (d *database) replace(reader *maxminddb.Reader) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	old := d.reader
	d.reader = reader
	if old == nil {
		return nil
	}
	return old.Close()
}

func (d *database) metadata() *maxminddb.Metadata {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.reader == nil {
		return nil
	}
	return &d.reader.Metadata
}

func (d *database) isLoaded() bool {
	return d.metadata() != nil
}

func (d *database) needsDownload() bool {
	if !d.isLoaded() {
		return true
	}

	file, err := os.Stat(d.path)
	return err != nil ||
		time.Since(file.ModTime()) > config.DefaultGeoIPMaxAge
}

func (d *database) partial(id string) string {
	return d.path + "." + id + partialSuffix
}

func (d *database) removeLeftovers() {
	dir, pattern := filepath.Split(d.partial("*"))
	partials, _ := fs.Glob(os.DirFS(dir), pattern)
	for _, name := range partials {
		path := filepath.Join(dir, name)
		file, err := os.Stat(path)
		if err == nil &&
			time.Since(file.ModTime()) > config.DefaultGeoIPDownloadTimeout {
			_ = os.Remove(path)
		}
	}
}
