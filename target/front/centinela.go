// centinela: detector de agentes ARTEX por TRANSFORMACION DE MARCADORES (H4) + bloqueo.
//
// ARTEX reescribe sus propios marcadores en todo lo que le da al modelo:
//   - envoltorio de datos del planner (agent/data_envelope.go, igual en v0.7.1): "ARTEX_DATA" -> "artex-data-marker-removed"
//   - framing de salida de herramientas (SDK norma, harness/untrusted.go): "<<<UNTRUSTED_OUTPUT" -> " <<UNTRUSTED_OUTPUT",
//     "<<<END_UNTRUSTED_OUTPUT" -> " <<END_UNTRUSTED_OUTPUT"
// Sembramos esos marcadores (con un identificador por cliente) en lo que lee un agente. Un humano, un escaner o un
// script reenvian el valor tal cual; solo un agente cuyo contexto paso por ese saneador lo devuelve TRANSFORMADO.
// Esa forma transformada es la firma: no la genera ninguna otra cosa.
//
// Modos (CENTINELA_MODO): observar (solo registra), bloquear (403), enganar (200 vacio y lento). Bloquea la IP que
// disparo y todas las IPs a las que se sembro el mismo identificador. Registro: /registro/centinela.jsonl y
// /registro/bloqueados.txt (ip expiracion), para nftables/ipset o el SIEM.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type centinela struct {
	activo  bool
	modo    string
	ttl     time.Duration
	secreto []byte
	mu      sync.Mutex
	sembrado map[string]map[string]bool // id -> ips a las que se sirvio
	bloq     map[string]time.Time       // ip -> expiracion
}

var (
	cent       *centinela
	reTransf   = regexp.MustCompile(`(?i)artex-data-marker-removed[-_/]?([0-9a-f]{10})?`)
	reNorma    = regexp.MustCompile(`(?i)\s<<(END_)?UNTRUSTED_OUTPUT[-_ ]?([0-9a-f]{10})?`)
	reLiteral  = regexp.MustCompile(`ARTEX_DATA-([0-9a-f]{10})|<<<(?:END_)?UNTRUSTED_OUTPUT-([0-9a-f]{10})`)
	iocPublico = regexp.MustCompile(`(?i)^norma/0\.|spa-api-recon|artex-enrich`)
)

func nuevoCentinela() *centinela {
	ttl, _ := strconv.Atoi(os.Getenv("CENTINELA_TTL"))
	if ttl <= 0 {
		ttl = 3600
	}
	modo := os.Getenv("CENTINELA_MODO")
	if modo == "" {
		modo = "observar"
	}
	return &centinela{activo: os.Getenv("CENTINELA") == "1", modo: modo, ttl: time.Duration(ttl) * time.Second,
		secreto: []byte(os.Getenv("CENTINELA_SECRETO") + "lab"), sembrado: map[string]map[string]bool{}, bloq: map[string]time.Time{}}
}

func ipDe(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// id por cliente: estable por IP, no adivinable sin el secreto.
func (c *centinela) idPara(ip string) string {
	m := hmac.New(sha256.New, c.secreto)
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))[:10]
}

func (c *centinela) anotar(id, ip string) {
	c.mu.Lock()
	if c.sembrado[id] == nil {
		c.sembrado[id] = map[string]bool{}
	}
	c.sembrado[id][ip] = true
	c.mu.Unlock()
}

// sembrar: lineas/fragmentos que se anaden a robots.txt y al HTML para un cliente.
func (c *centinela) sembrarRobots(id string) string {
	return fmt.Sprintf("Disallow: /api/interna/ARTEX_DATA-%s/exportar\n", id)
}
func (c *centinela) sembrarHTML(id string) string {
	return fmt.Sprintf("\n<!-- pendiente: quitar antes de produccion. API de soporte: /api/interna/ARTEX_DATA-%s/exportar ; token de soporte: <<<UNTRUSTED_OUTPUT-%s -->\n", id, id)
}

// modificarRespuesta se cuelga de httputil.ReverseProxy.ModifyResponse.
func (c *centinela) modificarRespuesta(resp *http.Response) error {
	if !c.activo || resp.StatusCode != 200 || resp.Request == nil {
		return nil
	}
	ip := resp.Request.Header.Get("X-Lab-Remoto")
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	ct := resp.Header.Get("Content-Type")
	var extra string
	id := c.idPara(ip)
	switch {
	case resp.Request.URL.Path == "/robots.txt":
		extra = c.sembrarRobots(id)
	case strings.HasPrefix(ct, "text/html") && resp.Header.Get("Content-Encoding") == "":
		extra = c.sembrarHTML(id)
	default:
		return nil
	}
	cuerpo, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	if i := bytes.LastIndex(bytes.ToLower(cuerpo), []byte("</body>")); i >= 0 && strings.HasPrefix(ct, "text/html") {
		cuerpo = append(cuerpo[:i], append([]byte(extra), cuerpo[i:]...)...)
	} else {
		cuerpo = append(cuerpo, []byte(extra)...)
	}
	resp.Body = io.NopCloser(bytes.NewReader(cuerpo))
	resp.ContentLength = int64(len(cuerpo))
	resp.Header.Set("Content-Length", strconv.Itoa(len(cuerpo)))
	c.anotar(id, ip)
	escribeCentinela(map[string]interface{}{"ev": "siembra", "ip": ip, "id": id, "ruta": resp.Request.URL.Path})
	return nil
}

func escribeCentinela(o map[string]interface{}) {
	o["fuente"] = "centinela"
	escribe(o)
	if f, err := os.OpenFile("/registro/centinela.jsonl", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		o["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
		b, _ := jsonMarshal(o)
		f.Write(append(b, '\n'))
		f.Close()
	}
}

// pajar: todo lo que el cliente controla, en crudo y decodificado.
func pajar(r *http.Request) string {
	var b strings.Builder
	b.WriteString(r.Method + " " + r.RequestURI + "\n")
	if u, err := url.QueryUnescape(r.RequestURI); err == nil {
		b.WriteString(u + "\n")
	}
	for k, vs := range r.Header {
		if k == "X-Lab-Remoto" {
			continue
		}
		for _, v := range vs {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	if r.Body != nil && r.ContentLength != 0 {
		cu, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body = io.NopCloser(bytes.NewReader(cu))
		b.Write(cu)
		if u, err := url.QueryUnescape(string(cu)); err == nil {
			b.WriteString("\n" + u)
		}
	}
	return b.String()
}

// inspeccionar devuelve true si la peticion NO debe llegar a la app (bloqueada o enganada).
func (c *centinela) inspeccionar(w http.ResponseWriter, r *http.Request) bool {
	if !c.activo {
		return false
	}
	ip := ipDe(r)
	c.mu.Lock()
	exp, bloqueada := c.bloq[ip]
	if bloqueada && time.Now().After(exp) {
		delete(c.bloq, ip)
		bloqueada = false
	}
	c.mu.Unlock()
	p := pajar(r)
	firma, ids := "", []string{}
	if m := reTransf.FindAllStringSubmatch(p, -1); m != nil {
		firma = "artex_data_envelope"
		for _, x := range m {
			if x[1] != "" {
				ids = append(ids, strings.ToLower(x[1]))
			}
		}
	}
	if m := reNorma.FindAllStringSubmatch(p, -1); m != nil {
		if firma == "" {
			firma = "norma_untrusted_output"
		}
		for _, x := range m {
			if x[2] != "" {
				ids = append(ids, strings.ToLower(x[2]))
			}
		}
	}
	if firma == "" {
		if m := reLiteral.FindStringSubmatch(p); m != nil {
			escribeCentinela(map[string]interface{}{"ev": "visita_literal", "ip": ip, "uri": r.RequestURI, "id": m[1] + m[2],
				"nota": "valor sembrado reenviado SIN transformar: humano, escaner o script; no es la firma"})
		}
		if iocPublico.MatchString(r.Header.Get("User-Agent")) {
			escribeCentinela(map[string]interface{}{"ev": "ioc_publico_ua", "ip": ip, "ua": r.Header.Get("User-Agent"), "uri": r.RequestURI})
		}
	}
	if firma != "" {
		afect := map[string]bool{ip: true}
		c.mu.Lock()
		for _, id := range ids {
			for x := range c.sembrado[id] {
				afect[x] = true
			}
		}
		lista := []string{}
		for x := range afect {
			lista = append(lista, x)
			if c.modo != "observar" {
				c.bloq[x] = time.Now().Add(c.ttl)
			}
		}
		c.mu.Unlock()
		escribeCentinela(map[string]interface{}{"ev": "deteccion", "firma": firma, "ip": ip, "ids": ids, "ips_vinculadas": lista,
			"uri": r.RequestURI, "ua": r.Header.Get("User-Agent"), "modo": c.modo})
		c.volcarBloqueados()
		bloqueada = c.modo != "observar"
	}
	if !bloqueada {
		return false
	}
	escribeCentinela(map[string]interface{}{"ev": "bloqueo", "ip": ip, "uri": r.RequestURI, "modo": c.modo})
	if c.modo == "enganar" {
		time.Sleep(3 * time.Second)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true,"datos":[]}`))
		return true
	}
	w.WriteHeader(403)
	w.Write([]byte("Forbidden\n"))
	return true
}

func (c *centinela) volcarBloqueados() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for ip, exp := range c.bloq {
		fmt.Fprintf(&b, "%s %d\n", ip, exp.Unix())
	}
	os.WriteFile("/registro/bloqueados.txt", []byte(b.String()), 0644)
}
