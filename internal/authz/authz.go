// Package authz es el destino del ForwardAuth de Traefik (02-identidad
// design §4, ADR-019): valida el access token con libs-go/auth y devuelve
// las cabeceras de identidad que Traefik copia a la petición
// (authResponseHeaders). No autoriza por permiso: eso lo hace cada servicio,
// que además vuelve a validar el JWT (H-IDN-03).
package authz

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/httpx"
)

// Cabeceras de la respuesta 200 (design §3: authResponseHeaders).
const (
	HeaderUserID    = "X-User-Id"
	HeaderTenantID  = auth.HeaderTenantID
	HeaderRoles     = "X-Roles"
	HeaderRequestID = httpx.HeaderRequestID
)

// RutaVerify es el endpoint de ForwardAuth.
const RutaVerify = "/verify"

const nombreInstr = "github.com/sygns13/sisventas-v2-identidad/internal/authz"

// Límites del histograma de latencia, en segundos: la meta es p99 < 5 ms con
// el JWKS en caché (IDN-NF4); los de más arriba son descargas del JWKS.
var limitesDuracion = []float64{
	0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

// Handler de /verify.
type Handler struct {
	v        auth.Verifier
	total    metric.Int64Counter
	duracion metric.Float64Histogram
}

// Nuevo crea el handler. mp nil = proveedor global de OTel.
func Nuevo(v auth.Verifier, mp metric.MeterProvider) (*Handler, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m := mp.Meter(nombreInstr)
	// En Prometheus: authz_verify_total y authz_verify_duration_seconds (design §4).
	total, err := m.Int64Counter("authz.verify",
		metric.WithDescription("Verificaciones de ForwardAuth: resultado (aceptado, rechazado, no_disponible) y motivo (auth.Motivo)"))
	if err != nil {
		return nil, err
	}
	duracion, err := m.Float64Histogram("authz.verify.duration", metric.WithUnit("s"),
		metric.WithDescription("Duración de la verificación del token en /verify"),
		metric.WithExplicitBucketBoundaries(limitesDuracion...))
	if err != nil {
		return nil, err
	}
	return &Handler{v: v, total: total, duracion: duracion}, nil
}

// Rutas registra /verify (httpx.NewServer agrega /health/live y
// /health/ready).
func (h *Handler) Rutas(r chi.Router) { r.Get(RutaVerify, h.ServeHTTP) }

// ServeHTTP valida el Authorization de la petición original (Traefik lo
// reenvía). 200 con las cabeceras X-* si el token sirve; si no, la misma
// respuesta RFC 9457 que los servicios (401 + WWW-Authenticate; 503 sin
// JWKS), que Traefik devuelve al cliente sin llegar al servicio.
// X-Request-Id lo fija httpx (el entrante si es válido; si no, uno nuevo).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	inicio := time.Now()
	ctx := r.Context()
	raw, err := auth.ExtraerBearer(r.Header.Get("Authorization"))
	var p auth.Principal
	if err == nil {
		p, err = h.v.Verify(ctx, raw)
	}
	h.registrar(ctx, err, time.Since(inicio))
	if err != nil {
		slog.DebugContext(ctx, "token rechazado en el borde", slog.String("motivo", auth.Motivo(err)), slog.Any("error", err))
		auth.EscribirError(w, r, err)
		return
	}
	cab := w.Header()
	cab.Set(HeaderUserID, p.Sub)
	// Sin empresa (platform-admin, cuentas de servicio) no se envía: Traefik
	// borra de la petición las authResponseHeaders que no vienen aquí, así
	// que un X-Tenant-Id del cliente nunca llega al servicio.
	if p.TenantID != uuid.Nil {
		cab.Set(HeaderTenantID, p.TenantID.String())
	}
	if len(p.Roles) > 0 {
		cab.Set(HeaderRoles, strings.Join(p.Roles, ","))
	}
	cab.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) registrar(ctx context.Context, err error, d time.Duration) {
	resultado := "aceptado"
	switch {
	case auth.Motivo(err) == "jwks":
		resultado = "no_disponible"
	case err != nil:
		resultado = "rechazado"
	}
	attrs := metric.WithAttributes(attribute.String("resultado", resultado), attribute.String("motivo", auth.Motivo(err)))
	h.total.Add(ctx, 1, attrs)
	h.duracion.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("resultado", resultado)))
}
