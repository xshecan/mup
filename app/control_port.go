package app

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/ctlport"
)

// serveControlPort serves the API on the encrypted UDP control port until ctx
// ends. The daemon answers only the public key of the configuration.
func serveControlPort(ctx context.Context, settings config.Control, handler http.Handler, logger *log.Logger) error {
	address := &net.UDPAddr{Port: int(settings.Listen.Port)}
	if !settings.Listen.Any() {
		address.IP = settings.Listen.IP.AsSlice()
	}
	conn, err := net.ListenUDP("udp4", address)
	if err != nil {
		return fmt.Errorf("open control port %s: %w", settings.Listen, err)
	}
	defer conn.Close()
	server, err := ctlport.NewServer(conn, settings.PrivateKey, settings.PublicKey, handler)
	if err != nil {
		return fmt.Errorf("control port: %w", err)
	}
	logger.Printf("mup control: UDP port %s", settings.Listen)
	if err := server.Serve(ctx); err != nil && ctx.Err() == nil {
		return fmt.Errorf("serve control port: %w", err)
	}
	return ctx.Err()
}
