package config

import (
	"errors"
	"fmt"

	"github.com/xshecan/mup/ctlport"
)

// Control is the encrypted UDP control port of a daemon. mupctl sends its
// commands to Listen. PrivateKey is the key of the daemon, from wg genkey,
// and PublicKey is the public key of mupctl, from wg pubkey. With a control
// port, the daemon has no Unix socket and keeps its logs in memory.
type Control struct {
	Listen     Listen      `yaml:"listen"`
	PrivateKey ctlport.Key `yaml:"private_key"`
	PublicKey  ctlport.Key `yaml:"public_key"`
}

// Validate checks the fields of the control port.
func (c Control) Validate() error {
	if !c.Listen.IsSet() {
		return errors.New("control requires listen, as PORT or IPv4:PORT")
	}
	if err := c.Listen.validate(); err != nil {
		return fmt.Errorf("control %w", err)
	}
	if c.PrivateKey.IsZero() {
		return errors.New("control requires private_key: make one with wg genkey")
	}
	if c.PublicKey.IsZero() {
		return errors.New("control requires public_key: the wg pubkey of the private key of mupctl")
	}
	if err := ctlport.CheckPair(c.PrivateKey, c.PublicKey); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return nil
}

// validateControl checks the control port of the daemon. Its port must not
// take the packets of a UDP port that mup uses in the same configuration.
func (a App) validateControl() error {
	if a.Control == nil {
		return nil
	}
	control := *a.Control
	if err := control.Validate(); err != nil {
		return err
	}
	port := control.Listen.Port
	if a.Client != nil {
		for _, group := range a.Client.Groups {
			if group.Listen.IsSet() && control.Listen.overlaps(group.Listen) {
				return fmt.Errorf("control listen %s overlaps the listen %s of server %s", control.Listen, group.Listen, group.Name)
			}
		}
	}
	if a.Router != nil && a.Router.Listen.IsSet() && control.Listen.overlaps(a.Router.Listen) {
		return fmt.Errorf("control listen %s overlaps the router listen %s", control.Listen, a.Router.Listen)
	}
	if a.Server != nil && a.Server.Port.Contains(port) {
		return fmt.Errorf("control listen %s overlaps the server ports %s", control.Listen, a.Server.Port)
	}
	for index, bridge := range a.BridgeEntries() {
		if bridge.Port.Contains(port) {
			return fmt.Errorf("control listen %s overlaps the ports %s of bridge entry %d", control.Listen, bridge.Port, index+1)
		}
	}
	return nil
}
