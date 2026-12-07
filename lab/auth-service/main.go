// auth-service uses Go's crypto/tls defaults: no curve preferences are set,
// so the key exchange it negotiates comes from the Go version's defaults.
package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	srv := &http.Server{
		Addr: ":8443",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("auth-service\n"))
		}),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	log.Fatal(srv.ListenAndServeTLS("/pki/auth-service.crt", "/pki/auth-service.key"))
}
