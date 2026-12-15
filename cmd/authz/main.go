// Servicio authz: destino del ForwardAuth de Traefik (02-identidad design §4,
// ADR-019). Sin estado; admite varias réplicas.
//
// Wiring: config → obs → verificador (JWKS del IdP en memoria, libs-go/auth)
// → HTTP (/verify, /health/live, /health/ready = JWKS cargado), hasta
// SIGINT/SIGTERM.
//
//	authz         sirve
//	authz salud   GET /health/ready local (healthcheck del contenedor distroless)
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/config"
	"github.com/sygns13/sisventas-v2-libs-go/httpx"
	"github.com/sygns13/sisventas-v2-libs-go/obs"

	"github.com/sygns13/sisventas-v2-identidad/internal/authz"
)

const nombre = "authz"

// Config del servicio (prefijo SV; la del verificador, prefijo SV_IDP).
type Config struct {
	HTTP httpx.Config
	// LogAcceso: log de acceso de cada /verify a INFO. Por defecto solo
	// WARN o más (5xx, cancelaciones): Traefik ya registra cada petición y
	// las métricas cuentan los rechazos por motivo.
	LogAcceso     bool          `env:"AUTHZ_LOG_ACCESO" default:"false"`
	ApagadoGracia time.Duration `env:"APAGADO_GRACIA" default:"10s"`
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "salud" {
		os.Exit(salud())
	}
	if err := run(); err != nil {
		slog.Error("terminó con error", slog.Any("error", err))
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdown, err := obs.Setup(ctx, nombre)
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(sctx)
	}()

	cfg, err := config.Load[Config]("SV")
	if err != nil {
		return err
	}
	cfgIdP, err := config.Load[auth.Config]("SV_IDP")
	if err != nil {
		return err
	}
	// Sin política: authz no autoriza por permiso (design §1).
	v, err := auth.NewVerifier(ctx, cfgIdP)
	if err != nil {
		return err
	}
	h, err := authz.Nuevo(v, nil)
	if err != nil {
		return err
	}

	cfg.HTTP.Checks = []httpx.Check{auth.Check(v)}
	if !cfg.LogAcceso {
		cfg.HTTP.Logger = slog.New(desdeNivel{slog.Default().Handler(), slog.LevelWarn})
	}
	srv := httpx.NewServer(cfg.HTTP, h.Rutas)
	slog.InfoContext(ctx, "escuchando", slog.String("addr", srv.Addr), slog.String("issuer", cfgIdP.Issuer))
	return httpx.Run(ctx, srv, cfg.ApagadoGracia)
}

// desdeNivel descarta los registros por debajo de min.
type desdeNivel struct {
	slog.Handler
	min slog.Level
}

func (d desdeNivel) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= d.min && d.Handler.Enabled(ctx, l)
}

func (d desdeNivel) WithAttrs(a []slog.Attr) slog.Handler {
	return desdeNivel{d.Handler.WithAttrs(a), d.min}
}

func (d desdeNivel) WithGroup(n string) slog.Handler {
	return desdeNivel{d.Handler.WithGroup(n), d.min}
}

// salud consulta /health/ready del propio proceso; 0 si responde 200.
func salud() int {
	addr := os.Getenv("SV_HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, puerto, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "SV_HTTP_ADDR inválido:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	//nolint:gosec // G704: URL fija de loopback; solo el puerto sale de SV_HTTP_ADDR.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+net.JoinHostPort("127.0.0.1", puerto)+"/health/ready", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	res, err := http.DefaultClient.Do(req) //nolint:gosec // G704: ídem
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "estado", res.StatusCode)
		return 1
	}
	return 0
}
