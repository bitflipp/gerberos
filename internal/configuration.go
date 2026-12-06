package gerberos

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/BurntSushi/toml"
)

type Configuration struct {
	Backend      string
	SaveFilePath string
	LogLevel     string

	// Addresses (IPs or CIDRs) that are never acted upon.
	Ignore []string
	// Disables the default ignore list (loopback, link-local, multicast,
	// unspecified and the host's own addresses).
	NoDefaultIgnore bool
	// Maximum number of elements in the ipset sets (ipset backend only).
	MaxElements int
	// IPv6 addresses are banned as /IPv6Prefix networks. Default: 128.
	IPv6Prefix int
	// Also block forwarded traffic (e.g. containers), not only INPUT.
	Forward bool
	// Interval at which the ban lists are saved to SaveFilePath, in addition
	// to saving at shutdown. Default: "5m". "0s" disables it.
	SaveInterval string

	Rules map[string]*rule
}

func (c *Configuration) ReadFile(path string) error {
	cf, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("failed to open configuration file: %w", err)
	}
	defer cf.Close()

	return c.read(cf)
}

func (c *Configuration) read(r io.Reader) error {
	if _, err := toml.NewDecoder(r).Decode(&c); err != nil {
		var terr toml.ParseError
		if errors.As(err, &terr) {
			return fmt.Errorf("failed to decode configuration file: %s", terr.ErrorWithUsage())
		}
		return fmt.Errorf("failed to decode configuration file: %w", err)
	}

	return nil
}
