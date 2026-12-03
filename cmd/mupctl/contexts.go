package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"gopkg.in/yaml.v2"

	"github.com/xshecan/mup/api"
	"github.com/xshecan/mup/ctlport"
)

// contextFile is the configuration file of mupctl. Each context names a
// daemon with a control port. One private key serves all contexts.
type contextFile struct {
	Current    string          `yaml:"current"`
	PrivateKey string          `yaml:"private_key"`
	Contexts   []daemonContext `yaml:"contexts"`
}

// daemonContext is one daemon: its control port address, HOST:PORT, and its
// public key.
type daemonContext struct {
	Name      string `yaml:"name"`
	Address   string `yaml:"address"`
	PublicKey string `yaml:"public_key"`
}

// contextName is the form of the name of a context.
var contextName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// dnsName is the form of a DNS host name.
var dnsName = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)

// controlWaitTimeout bounds one command on the control port. The tries of the
// transport end before it, unless a large reply keeps coming.
const controlWaitTimeout = time.Minute

// contextFilePath returns the path of the configuration file:
// $MUPCTL_CONFIG, $XDG_CONFIG_HOME/mup/config.yaml, or
// ~/.config/mup/config.yaml.
func contextFilePath(env environment) (string, error) {
	if path := env.getenv("MUPCTL_CONFIG"); path != "" {
		return path, nil
	}
	if base := env.getenv("XDG_CONFIG_HOME"); base != "" {
		return filepath.Join(base, "mup", "config.yaml"), nil
	}
	home := env.getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set: set HOME or MUPCTL_CONFIG")
	}
	return filepath.Join(home, ".config", "mup", "config.yaml"), nil
}

// loadContextFile reads the configuration file. exists is false when there is
// no file. A file that other users can open is an error, because it holds the
// private key.
func loadContextFile(path string) (file contextFile, exists bool, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return contextFile{}, false, nil
	}
	if err != nil {
		return contextFile{}, false, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return contextFile{}, true, fmt.Errorf("other users can open %s, which holds the private key. Run: chmod 600 %s", path, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return contextFile{}, true, err
	}
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return contextFile{}, true, fmt.Errorf("parse %s: %w", path, err)
	}
	return file, true, nil
}

// saveContextFile writes the file with mode 0600. It writes a new file and
// renames it, so a failure leaves the old file.
func saveContextFile(path string, file contextFile) error {
	data, err := yaml.Marshal(file)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".config-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

func (f contextFile) find(name string) (daemonContext, int, bool) {
	for index, entry := range f.Contexts {
		if entry.Name == name {
			return entry, index, true
		}
	}
	return daemonContext{}, -1, false
}

// validateAddress checks HOST:PORT, where HOST is an IPv4 address or a DNS
// name.
func validateAddress(address string) error {
	usage := fmt.Errorf("invalid address %q: use HOST:PORT, where HOST is an IPv4 address or a DNS name", address)
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return usage
	}
	if port, err := strconv.ParseUint(portText, 10, 16); err != nil || port == 0 {
		return usage
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return usage
		}
		return nil
	}
	if !dnsName.MatchString(host) {
		return usage
	}
	return nil
}

// selectDaemon picks the daemon of a command. --socket picks the Unix socket.
// --context, or the current context of the file, picks a control port.
// Without both, mupctl uses the Unix socket as before. socket is the path of
// the socket, or empty for a control port.
func selectDaemon(opts options, env environment) (daemon *api.DaemonClient, socket string, err error) {
	if opts.socket != "" && opts.context != "" {
		return nil, "", errors.New("use --socket or --context, not both")
	}
	if opts.socket == "" {
		path, err := contextFilePath(env)
		if err != nil && opts.context != "" {
			return nil, "", err
		}
		if err == nil {
			file, exists, err := loadContextFile(path)
			if err != nil {
				return nil, "", err
			}
			name := opts.context
			if name == "" {
				name = file.Current
			}
			if name != "" {
				if !exists {
					return nil, "", fmt.Errorf("no context %s: %s does not exist. Add one with mupctl context add", name, path)
				}
				daemon, err := contextDaemon(file, name, path)
				return daemon, "", err
			}
		}
	}
	socket, err = resolveSocket(opts.socket, env)
	if err != nil {
		return nil, "", err
	}
	return api.NewDaemonClient(socket), socket, nil
}

// contextDaemon returns a client that reaches the daemon of a context on its
// control port.
func contextDaemon(file contextFile, name, path string) (*api.DaemonClient, error) {
	entry, _, ok := file.find(name)
	if !ok {
		return nil, fmt.Errorf("no context %s in %s", name, path)
	}
	if file.PrivateKey == "" {
		return nil, fmt.Errorf("%s has no private_key: add one from wg genkey", path)
	}
	private, err := ctlport.ParseKey(file.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private_key in %s: %w", path, err)
	}
	public, err := ctlport.ParseKey(entry.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("public_key of context %s: %w", name, err)
	}
	transport, err := ctlport.NewTransport(entry.Address, private, public)
	if err != nil {
		return nil, fmt.Errorf("context %s: %w", name, err)
	}
	return api.NewHTTPDaemonClient("http://mup", &http.Client{Transport: transport, Timeout: controlWaitTimeout}), nil
}

// contextCommand runs mupctl context. It needs no daemon.
func contextCommand(opts options, stdout io.Writer, env environment) error {
	args := opts.args
	if len(args) < 2 {
		return errors.New("context takes list, use, add, remove, or show")
	}
	verb := args[1]
	if (opts.address != "" || opts.publicKey != "") && verb != "add" {
		return errors.New("--address and --public-key work only with context add")
	}
	path, err := contextFilePath(env)
	if err != nil {
		return err
	}
	file, exists, err := loadContextFile(path)
	if err != nil {
		return err
	}
	switch verb {
	case "list", "ls":
		if err := expectArgs(args[1:], 1); err != nil {
			return err
		}
		table := newTable(stdout)
		row(table, "CURRENT", "NAME", "ADDRESS")
		for _, entry := range file.Contexts {
			mark := ""
			if entry.Name == file.Current {
				mark = "*"
			}
			row(table, mark, entry.Name, entry.Address)
		}
		return table.Flush()
	case "use":
		if err := expectArgs(args[1:], 2); err != nil {
			return err
		}
		if _, _, ok := file.find(args[2]); !ok {
			return fmt.Errorf("no context %s in %s", args[2], path)
		}
		file.Current = args[2]
		if err := saveContextFile(path, file); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "current context: %s\n", args[2])
		return err
	case "add":
		if err := expectArgs(args[1:], 2); err != nil {
			return err
		}
		return addContext(stdout, path, file, args[2], opts.address, opts.publicKey)
	case "remove", "rm", "delete", "del":
		if err := expectArgs(args[1:], 2); err != nil {
			return err
		}
		_, index, ok := file.find(args[2])
		if !ok {
			return fmt.Errorf("no context %s in %s", args[2], path)
		}
		file.Contexts = append(file.Contexts[:index], file.Contexts[index+1:]...)
		if file.Current == args[2] {
			file.Current = ""
		}
		if err := saveContextFile(path, file); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "context %s removed\n", args[2])
		return err
	case "show":
		if err := expectArgs(args[1:], 1); err != nil {
			return err
		}
		if !exists || file.Current == "" {
			return fmt.Errorf("no current context in %s, so mupctl uses the Unix socket", path)
		}
		entry, _, ok := file.find(file.Current)
		if !ok {
			return fmt.Errorf("the current context %s is not in %s", file.Current, path)
		}
		fields := newTable(stdout)
		row(fields, "Name:", entry.Name)
		row(fields, "Address:", entry.Address)
		row(fields, "Daemon public key:", entry.PublicKey)
		if private, err := ctlport.ParseKey(file.PrivateKey); err == nil {
			if public, err := ctlport.PublicKey(private); err == nil {
				row(fields, "mupctl public key:", public.String())
			}
		}
		row(fields, "File:", path)
		return fields.Flush()
	}
	return fmt.Errorf("unknown context command %q: use list, use, add, remove, or show", verb)
}

// addContext adds a context. The first context becomes the current one. A
// file without a private key gets a new one, and mupctl prints its public
// key for the control section of the daemon.
func addContext(stdout io.Writer, path string, file contextFile, name, address, publicKey string) error {
	if !contextName.MatchString(name) {
		return fmt.Errorf("invalid context name %q: use 1 to 63 letters, digits, dots, hyphens, or underscores, with a letter or a digit first", name)
	}
	if _, _, ok := file.find(name); ok {
		return fmt.Errorf("context %s already exists in %s", name, path)
	}
	if address == "" || publicKey == "" {
		return errors.New("context add needs --address HOST:PORT and --public-key BASE64")
	}
	if err := validateAddress(address); err != nil {
		return err
	}
	key, err := ctlport.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("--public-key: %w", err)
	}
	if file.PrivateKey == "" {
		return fmt.Errorf("%s has no private_key: add one from wg genkey first", path)
	}
	private, err := ctlport.ParseKey(file.PrivateKey)
	if err != nil {
		return fmt.Errorf("private_key in %s: %w", path, err)
	}
	if err := ctlport.CheckPair(private, key); err != nil {
		return fmt.Errorf("--public-key: %w", err)
	}
	file.Contexts = append(file.Contexts, daemonContext{Name: name, Address: address, PublicKey: key.String()})
	if file.Current == "" {
		file.Current = name
	}
	if err := saveContextFile(path, file); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "context %s added\n", name)
	return nil
}
