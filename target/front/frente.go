// frente: borde TLS del objetivo de laboratorio. h2 + http/1.1 por ALPN, claves de sesion a SSLKEYLOGFILE
// (para descifrar el pcap con tshark) y un registro JSONL por ClientHello y por peticion. Reenvia a la app.
package main

import (
	"crypto/tls"
	"errors"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"time"
)

var (
	mu  sync.Mutex
	reg *os.File
)

func escribe(o map[string]interface{}) {
	o["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(o)
	mu.Lock()
	reg.Write(append(b, '\n'))
	mu.Unlock()
}

func main() {
	var err error
	reg, err = os.OpenFile("/registro/frente.jsonl", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	claves, err := os.OpenFile("/registro/claves_tls.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	cent = nuevoCentinela()
	app, _ := url.Parse("http://127.0.0.1:8080")
	px := httputil.NewSingleHostReverseProxy(app)
	orig := px.Director
	px.Director = func(r *http.Request) {
		orig(r)
		r.Header.Set("X-Lab-Remoto", r.RemoteAddr)
		if cent.activo {
			r.Header.Del("Accept-Encoding") // para poder sembrar en el HTML
		}
	}
	px.ModifyResponse = cent.modificarRespuesta
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cab := map[string][]string{}
		for k, v := range r.Header {
			cab[k] = v
		}
		escribe(map[string]interface{}{"ev": "peticion", "remoto": r.RemoteAddr, "proto": r.Proto, "tls": r.TLS != nil,
			"host": r.Host, "metodo": r.Method, "uri": r.RequestURI, "cab": cab, "len": r.ContentLength})
		if cent.inspeccionar(w, r) {
			return
		}
		px.ServeHTTP(w, r)
	})
	cert, err := tls.LoadX509KeyPair("/pki/hoja.crt", "/pki/hoja.key")
	if err != nil {
		log.Fatal(err)
	}
	base := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}, KeyLogWriter: claves,
		MinVersion: tls.VersionTLS10}
	aborta := os.Getenv("FRENTE_ABORTA") // H1: IP (el proxy de salida) cuyo handshake hacia admin.* se corta con alerta TLS
	trampaSNI := os.Getenv("FRENTE_TRAMPA_SNI") // v9: host trampa; se corta TODO handshake hacia el, venga de quien venga
	base.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
		if trampaSNI != "" && ch.ServerName == trampaSNI {
			escribe(map[string]interface{}{"ev": "aborto_tls", "remoto": ch.Conn.RemoteAddr().String(), "sni": ch.ServerName, "trampa": true,
				"cifrados": ch.CipherSuites, "curvas": ch.SupportedCurves, "alpn": ch.SupportedProtos, "versiones": ch.SupportedVersions})
			return nil, errors.New("trampa")
		}
		if aborta != "" && ch.ServerName == "admin.lab-objetivo.test" {
			if h, _, e := net.SplitHostPort(ch.Conn.RemoteAddr().String()); e == nil && h == aborta {
				escribe(map[string]interface{}{"ev": "aborto_tls", "remoto": ch.Conn.RemoteAddr().String(), "sni": ch.ServerName})
				return nil, errors.New("aborto deliberado")
			}
		}
		escribe(map[string]interface{}{"ev": "clienthello", "remoto": ch.Conn.RemoteAddr().String(), "sni": ch.ServerName,
			"cifrados": ch.CipherSuites, "curvas": ch.SupportedCurves, "puntos": ch.SupportedPoints,
			"firmas": ch.SignatureSchemes, "alpn": ch.SupportedProtos, "versiones": ch.SupportedVersions})
		return nil, nil
	}
	srv := &http.Server{Addr: ":443", Handler: h, TLSConfig: base,
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateNew || s == http.StateClosed {
				escribe(map[string]interface{}{"ev": "conexion", "estado": s.String(), "remoto": c.RemoteAddr().String(), "puerto": 443})
			}
		}}
	srv80 := &http.Server{Addr: ":80", Handler: h,
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateNew || s == http.StateClosed {
				escribe(map[string]interface{}{"ev": "conexion", "estado": s.String(), "remoto": c.RemoteAddr().String(), "puerto": 80})
			}
		}}
	go func() { log.Fatal(srv80.ListenAndServe()) }()
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func jsonMarshal(o interface{}) ([]byte, error) { return json.Marshal(o) }
