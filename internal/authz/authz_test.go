package authz_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	authkit "github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
	"github.com/sygns13/sisventas-v2-libs-go/httpx"

	"github.com/sygns13/sisventas-v2-identidad/internal/authz"
)

type entorno struct {
	idp    *authkit.IdP
	h      http.Handler
	lector *sdkmetric.ManualReader
}

func nuevoEntorno(t *testing.T) entorno {
	t.Helper()
	idp := authkit.NuevoIdP(t)
	v, err := auth.NewVerifier(t.Context(), idp.Config())
	if err != nil {
		t.Fatal(err)
	}
	lector := sdkmetric.NewManualReader()
	h, err := authz.Nuevo(v, sdkmetric.NewMeterProvider(sdkmetric.WithReader(lector)))
	if err != nil {
		t.Fatal(err)
	}
	return entorno{idp: idp, h: httpx.Handler(httpx.Config{Checks: []httpx.Check{auth.Check(v)}}, h.Rutas), lector: lector}
}

func (e entorno) verify(t *testing.T, token string, cab map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authz.RutaVerify, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range cab {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// La batería de seguridad de libs-go/auth contra /verify: el borde deja
// pasar a platform-admin (las APIs de empresa lo rechazan con 403).
func TestVerify_Suite(t *testing.T) {
	e := nuevoEntorno(t)
	authkit.Suite{
		IdP:                e.idp,
		Llamar:             authkit.LlamadaHTTP(e.h, http.MethodGet, authz.RutaVerify),
		Valido:             e.idp.Usuario(authkit.TenantA, "vendedor"),
		PlataformaAceptada: true,
	}.Ejecutar(t)
}

func TestVerify_Cabeceras(t *testing.T) {
	e := nuevoEntorno(t)
	reqID := "0193a1c0-0000-7000-8000-00000000abcd"

	t.Run("usuario de empresa", func(t *testing.T) {
		c := e.idp.Usuario(authkit.TenantA, "vendedor", "cajero")
		rec := e.verify(t, e.idp.Firmar(c), map[string]string{
			authz.HeaderRequestID: reqID,
			// Lo que mande el cliente no cambia la respuesta (IDN-R2).
			authz.HeaderTenantID: authkit.TenantB.String(), authz.HeaderUserID: "atacante",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("estado %d: %s", rec.Code, rec.Body)
		}
		h := rec.Header()
		if h.Get(authz.HeaderUserID) != c["sub"] || h.Get(authz.HeaderTenantID) != authkit.TenantA.String() ||
			h.Get(authz.HeaderRoles) != "cajero,vendedor" || h.Get(authz.HeaderRequestID) != reqID {
			t.Fatalf("cabeceras: %v", h)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("cuerpo no vacío: %q", rec.Body)
		}
	})

	t.Run("platform-admin sin empresa", func(t *testing.T) {
		rec := e.verify(t, e.idp.Firmar(e.idp.Plataforma()), nil)
		h := rec.Header()
		if rec.Code != http.StatusOK || h.Get(authz.HeaderRoles) != auth.RolPlataforma {
			t.Fatalf("estado %d roles %q", rec.Code, h.Get(authz.HeaderRoles))
		}
		if _, ok := h[authz.HeaderTenantID]; ok {
			t.Fatalf("X-Tenant-Id presente: %v", h)
		}
		if id := h.Get(authz.HeaderRequestID); id == "" {
			t.Fatal("sin X-Request-Id")
		}
	})

	t.Run("cuenta de servicio", func(t *testing.T) {
		c := e.idp.Servicio("svc-facturacion")
		rec := e.verify(t, e.idp.Firmar(c), nil)
		h := rec.Header()
		if rec.Code != http.StatusOK || h.Get(authz.HeaderUserID) != c["sub"] {
			t.Fatalf("estado %d: %v", rec.Code, h)
		}
		for _, k := range []string{authz.HeaderTenantID, authz.HeaderRoles} {
			if _, ok := h[k]; ok {
				t.Errorf("%s presente en un token de servicio", k)
			}
		}
	})

	t.Run("rechazo RFC 9457 sin cabeceras de identidad", func(t *testing.T) {
		rec := e.verify(t, e.idp.Firmar(e.idp.Usuario(authkit.TenantA, "vendedor").Vence(time.Now().Add(-time.Hour))), nil)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Content-Type") != "application/problem+json" ||
			!strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("estado %d: %v", rec.Code, rec.Header())
		}
		if rec.Header().Get(authz.HeaderUserID) != "" {
			t.Fatal("X-User-Id en un rechazo")
		}
	})
}

func TestVerify_MetricasPorMotivo(t *testing.T) {
	e := nuevoEntorno(t)
	e.verify(t, e.idp.Firmar(e.idp.Usuario(authkit.TenantA, "vendedor")), nil)
	e.verify(t, "", nil)
	e.verify(t, "", nil)
	e.verify(t, e.idp.Firmar(e.idp.Usuario(authkit.TenantA).Con("iss", "https://otro.test")), nil)

	var rm metricdata.ResourceMetrics
	if err := e.lector.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	conteo := map[[2]string]int64{}
	var muestras uint64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				if m.Name != "authz.verify" {
					continue
				}
				for _, p := range d.DataPoints {
					conteo[[2]string{valor(p.Attributes, "resultado"), valor(p.Attributes, "motivo")}] += p.Value
				}
			case metricdata.Histogram[float64]:
				if m.Name != "authz.verify.duration" || m.Unit != "s" {
					continue
				}
				for _, p := range d.DataPoints {
					muestras += p.Count
				}
			}
		}
	}
	want := map[[2]string]int64{{"aceptado", "ok"}: 1, {"rechazado", "sin_token"}: 2, {"rechazado", "issuer"}: 1}
	for k, n := range want {
		if conteo[k] != n {
			t.Errorf("authz.verify%v = %d, se esperaba %d (todo: %v)", k, conteo[k], n, conteo)
		}
	}
	if muestras != 4 {
		t.Errorf("authz.verify.duration: %d muestras, se esperaban 4", muestras)
	}
}

func valor(s attribute.Set, k string) string {
	v, _ := s.Value(attribute.Key(k))
	return v.AsString()
}

// IdP caído desde el arranque: /verify 503 (no_disponible) y /health/ready
// 503; al volver el IdP, el JWKS se carga y todo responde.
func TestVerify_SinJWKS(t *testing.T) {
	idp := authkit.NuevoIdP(t)
	idp.Caer(true)
	v, err := auth.NewVerifier(t.Context(), idp.Config())
	if err != nil {
		t.Fatal(err)
	}
	hh, err := authz.Nuevo(v, sdkmetric.NewMeterProvider())
	if err != nil {
		t.Fatal(err)
	}
	h := httpx.Handler(httpx.Config{Checks: []httpx.Check{auth.Check(v)}}, hh.Rutas)
	pedir := func(ruta, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, ruta, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	tok := idp.Firmar(idp.Usuario(uuid.MustParse("0193a1c0-0000-7000-8000-000000000001"), "vendedor"))
	if r := pedir(authz.RutaVerify, tok); r.Code != http.StatusServiceUnavailable || r.Header().Get("Retry-After") == "" {
		t.Fatalf("/verify sin JWKS = %d", r.Code)
	}
	if r := pedir("/health/ready", ""); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("/health/ready sin JWKS = %d", r.Code)
	}
	idp.Caer(false)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for pedir(authz.RutaVerify, tok).Code != http.StatusOK {
		if ctx.Err() != nil {
			t.Fatal("el JWKS no se cargó al volver el IdP")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r := pedir("/health/ready", ""); r.Code != http.StatusOK {
		t.Fatalf("/health/ready = %d", r.Code)
	}
}
