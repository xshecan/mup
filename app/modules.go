package app

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"time"

	"go.uber.org/fx"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/control"
	"github.com/xshecan/mup/dataplane"
	"github.com/xshecan/mup/protocol"
)

const registrationLeaseSeconds = 30

// controlSocket is the path of the Unix socket for mupctl. An empty path turns
// the API off.
type controlSocket string

type registrationSink interface {
	ObservePool(base netip.Addr, prefix uint8, transport protocol.TransportID) error
	PoolReady(base netip.Addr, transport protocol.TransportID) (bool, error)
	ConfirmReflector(source netip.Addr) error
	RegisterPath(dataplane.RegistrationSettings) error
	RevokeRegistration(dataplane.ClientKey) error
	pathCounterStore
}

// daemonOptions builds the application of the configured role. Fx starts the
// hooks in the order that they are added, and stops them in reverse order. The
// role module runs first, so the program is attached before the loops start.
//
// The daemon keeps its log lines in a ring for the logs request. With the
// control port on, the lines go only to the ring.
func daemonOptions(appConfig config.App, logger *log.Logger) fx.Option {
	logs := newLogRing(logRingSize)
	logger = daemonLogger(logger, logs, appConfig.Control != nil)
	var role fx.Option
	switch {
	case appConfig.Client != nil:
		role = clientModule(*appConfig.Client, appConfig.Router)
	case appConfig.Server != nil:
		role = serverModule(*appConfig.Server)
	default:
		role = bridgeModule(appConfig.BridgeEntries(), appConfig.BridgeControlSocket())
	}
	return fx.Options(
		fx.Supply(appConfig, time.Now(), logger, logs),
		fx.Provide(
			func() routeResolver { return systemResolver{} },
			newRuntimePlan,
			newDataplane,
			newSupervisor,
			asLoop(newEventLoop),
			asLoop(newSweepLoop),
			asLoop(newAPILoop),
		),
		role,
	)
}

func clientModule(client config.Client, router *config.Router) fx.Option {
	return fx.Module("client",
		fx.Supply(client),
		fx.Provide(
			func() *config.Router { return router },
			newClientPathOpener,
			func() controlSocket { return controlSocket(client.ControlSocket) },
			func(plan runtimePlan) dataplane.ClientSettings { return *plan.client },
			func(runtime *dataplane.Runtime) clientDataplane { return runtime },
			newClientController,
			func(controller *clientController) http.Handler { return newAPIHandler(controller, nil) },
			asLoop(func(controller *clientController) loop { return controller.run }),
		),
		fx.Invoke(attachClient),
	)
}

func serverModule(server config.Server) fx.Option {
	return fx.Module("server",
		fx.Supply(server),
		fx.Provide(
			func() controlSocket { return controlSocket(server.ControlSocket) },
			func(runtime *dataplane.Runtime) serverDataplane { return runtime },
			newServerInspector,
			func(inspector *serverInspector) http.Handler { return newAPIHandler(nil, inspector) },
			func() *control.Registry {
				return control.NewRegistry(server.Port.First, server.Port.Last, registrationLeaseSeconds*time.Second)
			},
			newReflectorTargets,
			newEgressService,
			asLoop(func(egresses *egressService) loop { return egresses.run }),
			asLoop(newServerControlLoop),
			asLoop(newReflectorProbeLoop),
			asLoop(newReflectorEmitLoop),
		),
		fx.Invoke(attachServer),
	)
}

func bridgeModule(entries []config.Bridge, socket string) fx.Option {
	return fx.Module("bridge",
		fx.Supply(entries),
		fx.Provide(
			func() controlSocket { return controlSocket(socket) },
			func(runtime *dataplane.Runtime) bridgeDataplane { return runtime },
			newBridgeInspector,
			func(inspector *bridgeInspector) http.Handler { return newBridgeAPIHandler(inspector) },
			asLoop(func(inspector *bridgeInspector, logger *log.Logger) loop {
				return func(ctx context.Context) error { return inspector.refreshAddresses(ctx, logger) }
			}),
		),
		fx.Invoke(attachBridge),
	)
}

// asLoop adds the result of a constructor to the daemon loops.
func asLoop(constructor any) any {
	return fx.Annotate(constructor, fx.ResultTags(`group:"loops"`))
}

func newRuntimePlan(appConfig config.App, resolver routeResolver) (runtimePlan, error) {
	var nonce uint64
	if appConfig.Client != nil {
		var err error
		if nonce, err = protocol.RandomInstanceNonce(); err != nil {
			return runtimePlan{}, err
		}
	}
	return buildPlan(appConfig, nonce, resolver)
}

func newDataplane(lifecycle fx.Lifecycle, plan runtimePlan) (*dataplane.Runtime, error) {
	runtime, err := dataplane.Load(dataplane.Config{PinRoot: plan.pinRoot})
	if err != nil {
		return nil, err
	}
	lifecycle.Append(fx.StopHook(runtime.Close))
	return runtime, nil
}

func attachClient(lifecycle fx.Lifecycle, runtime *dataplane.Runtime, plan runtimePlan) {
	lifecycle.Append(fx.StartHook(func() error {
		if err := runtime.ConfigureClient(*plan.client); err != nil {
			return err
		}
		return runtime.AttachClient(plan.attachIfindexes)
	}))
}

func attachServer(lifecycle fx.Lifecycle, runtime *dataplane.Runtime, plan runtimePlan) {
	lifecycle.Append(fx.StartHook(func() error {
		// The egress program goes on before the ingress delivery starts, so
		// no reply of the target leaves without it.
		ingress := plan.server.IngressIfindex
		if ingress > 0 {
			if err := runtime.AttachServerEgress(ingress); err != nil {
				return err
			}
		}
		if err := runtime.ConfigureServer(*plan.server); err != nil {
			return err
		}
		if err := runtime.AttachServer(plan.attachIfindexes); err != nil {
			return err
		}
		if ingress == 0 {
			return runtime.AttachServerEgress(0)
		}
		return nil
	}))
}

func attachBridge(lifecycle fx.Lifecycle, runtime *dataplane.Runtime, plan runtimePlan, entries []config.Bridge, logger *log.Logger) {
	lifecycle.Append(fx.StartHook(func() error {
		if err := checkForwarding("/proc/sys/net/ipv4/ip_forward"); err != nil {
			return err
		}
		addresses, err := hostIPv4Addresses()
		if err != nil {
			return fmt.Errorf("read the host addresses: %w", err)
		}
		if err := runtime.ConfigureBridge(bridgeSettings(entries, addresses)); err != nil {
			return err
		}
		if err := runtime.AttachBridge(plan.attachIfindexes); err != nil {
			return err
		}
		for _, entry := range entries {
			logger.Printf("mup bridge: %s", describeBridge(entry))
		}
		return nil
	}))
}

// newEgressService opens the raw socket that sends probes and ACKs on the egress
// paths of the clients. The server already needs raw sockets for its ICMP
// control frames, so a failure here stops the start.
func newEgressService(lifecycle fx.Lifecycle, server config.Server, runtime *dataplane.Runtime, logger *log.Logger) (*egressService, error) {
	sender, err := openEgressSender()
	if err != nil {
		return nil, fmt.Errorf("open the egress path socket: %w", err)
	}
	lifecycle.Append(fx.StopHook(sender.Close))
	return &egressService{
		registry: newEgressRegistry(server.Port, runtime, locateEgressInterface, logger),
		sender:   sender,
		logger:   logger,
	}, nil
}

func newServerControlLoop(server config.Server, registry *control.Registry, runtime *dataplane.Runtime, targets *reflectorTargets, egresses *egressService) loop {
	return func(ctx context.Context) error {
		if err := serveServerControls(ctx, server, registry, runtime, targets, egresses); err != nil {
			return fmt.Errorf("serve control plane: %w", err)
		}
		return nil
	}
}

// newAPILoop serves the API on the control port when the configuration has
// one, and on the Unix socket when it does not.
func newAPILoop(appConfig config.App, socket controlSocket, handler http.Handler, runtime *dataplane.Runtime, logs *logRing, logger *log.Logger) loop {
	return apiLoop(appConfig.Control, string(socket), withLogs(withDropReset(handler, runtime), logs), logger)
}

func apiLoop(controlPort *config.Control, socket string, handler http.Handler, logger *log.Logger) loop {
	if controlPort != nil {
		settings := *controlPort
		return func(ctx context.Context) error {
			return serveControlPort(ctx, settings, handler, logger)
		}
	}
	return func(ctx context.Context) error {
		return serveAPI(ctx, socket, handler)
	}
}

func newEventLoop(runtime *dataplane.Runtime, logger *log.Logger) loop {
	return func(ctx context.Context) error {
		return runtime.ConsumeEvents(ctx, func(event dataplane.Event) {
			logger.Printf(
				"mup dataplane event: reason=%d ifindex=%d monotonic_ns=%d",
				event.Reason,
				event.Ifindex,
				event.TimestampNS,
			)
		})
	}
}

func newSweepLoop(runtime *dataplane.Runtime) loop {
	return func(ctx context.Context) error {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
				now, err := monotonicNowNS()
				if err == nil {
					err = runtime.Sweep(now)
				}
				if err != nil {
					return err
				}
			}
		}
	}
}
