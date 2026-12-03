package config

import (
	"strings"
	"testing"

	"github.com/xshecan/mup/ctlport"
)

// controlKeys returns a new daemon private key and a new mupctl public key.
func controlKeys(t *testing.T) (string, string) {
	t.Helper()
	daemon, err := ctlport.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mupctl, err := ctlport.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err := ctlport.PublicKey(mupctl)
	if err != nil {
		t.Fatal(err)
	}
	return daemon.String(), public.String()
}

func controlSection(listen, private, public string) string {
	section := "control:\n"
	if listen != "" {
		section += "  listen: " + listen + "\n"
	}
	if private != "" {
		section += "  private_key: " + private + "\n"
	}
	if public != "" {
		section += "  public_key: " + public + "\n"
	}
	return section
}

const controlServer = `
server:
  port: 5000-5010
  target: 198.51.100.7:51820
`

func TestLoadControl(t *testing.T) {
	t.Parallel()

	private, public := controlKeys(t)
	app, err := Load(writeFile(t, controlServer+controlSection("9500", private, public)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if app.Control == nil || app.Control.Listen != (Listen{Port: 9500}) {
		t.Fatalf("control = %#v", app.Control)
	}
	if app.Control.PrivateKey.String() != private || app.Control.PublicKey.String() != public {
		t.Fatalf("control keys = %s %s, want %s %s", app.Control.PrivateKey, app.Control.PublicKey, private, public)
	}

	app, err = Load(writeFile(t, controlServer+controlSection("192.0.2.4:9500", private, public)))
	if err != nil {
		t.Fatalf("Load with an address: %v", err)
	}
	if app.Control.Listen.String() != "192.0.2.4:9500" {
		t.Fatalf("control listen = %s", app.Control.Listen)
	}
}

func TestLoadWithoutControlHasNoControlPort(t *testing.T) {
	t.Parallel()

	app, err := Load(writeFile(t, controlServer))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if app.Control != nil {
		t.Fatalf("control = %#v, want none", app.Control)
	}
}

func TestLoadControlRequiresEveryField(t *testing.T) {
	t.Parallel()

	private, public := controlKeys(t)
	for _, test := range []struct {
		name, section, want string
	}{
		{"listen", controlSection("", private, public), "control requires listen"},
		{"private key", controlSection("9500", "", public), "control requires private_key"},
		{"public key", controlSection("9500", private, ""), "control requires public_key"},
	} {
		_, err := Load(writeFile(t, controlServer+test.section))
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: err = %v, want %q", test.name, err, test.want)
		}
	}
}

func TestLoadControlRefusesBadKeys(t *testing.T) {
	t.Parallel()

	private, public := controlKeys(t)
	for _, test := range []struct {
		name, section string
	}{
		{"short private key", controlSection("9500", "c2hvcnQ=", public)},
		{"bad public key", controlSection("9500", private, "not-base64!")},
	} {
		_, err := Load(writeFile(t, controlServer+test.section))
		if err == nil || !strings.Contains(err.Error(), "wg genkey and wg pubkey") {
			t.Fatalf("%s: err = %v, want a hint with wg genkey and wg pubkey", test.name, err)
		}
	}
	// A public key of a small order gives a shared value of zeros.
	smallOrder := ctlport.Key{1}
	_, err := Load(writeFile(t, controlServer+controlSection("9500", private, smallOrder.String())))
	if err == nil || !strings.Contains(err.Error(), "not a usable Curve25519 key") {
		t.Fatalf("small order key: err = %v", err)
	}
}

func TestLoadControlRefusesAPortOfMup(t *testing.T) {
	t.Parallel()

	private, public := controlKeys(t)
	for _, test := range []struct {
		name, body, listen, want string
	}{
		{"server port", controlServer, "5005", "overlaps the server ports 5000-5010"},
		{"client listen", `
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      listen: 51820
      routes:
        - 203.0.113.5:5000/udp
`, "51820", "overlaps the listen 51820 of server alpha"},
		{"router listen", `
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes:
        - 203.0.113.5:5000/udp
router:
  listen: 192.0.2.10:51900
  servers:
    - server: alpha
      key: h1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
`, "51900", "overlaps the router listen 192.0.2.10:51900"},
		{"bridge port", `
bridges:
  - server: 203.0.113.5
    port: 9000
  - server: 203.0.113.6
    port: 9400-9600
`, "9500", "overlaps the ports 9400-9600 of bridge entry 2"},
	} {
		_, err := Load(writeFile(t, test.body+controlSection(test.listen, private, public)))
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: err = %v, want %q", test.name, err, test.want)
		}
	}
	// Another address of the same port does not overlap.
	_, err := Load(writeFile(t, `
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      listen: 192.0.2.10:51820
      routes:
        - 203.0.113.5:5000/udp
`+controlSection("192.0.2.11:51820", private, public)))
	if err != nil {
		t.Fatalf("control on another address: %v", err)
	}
}
