package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// serviceClient is the client of config.yaml that signs in with an assertion (TDD-05 §2).
const serviceClient = "zap"

const issuer = "http://localhost:8080" // config.yaml's

//go:embed config.yaml
var auth1Config []byte

// prepare writes to dir what auth1 mounts, and the private half of the service client's new key,
// which seed signs with.
func prepare(dir string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	private, err := jwk.Import(key)
	if err != nil {
		return err
	}
	for k, v := range map[string]any{jwk.KeyIDKey: "zap-1", jwk.AlgorithmKey: jwa.ES256(), jwk.KeyUsageKey: "sig"} {
		if err := private.Set(k, v); err != nil {
			return err
		}
	}
	public, err := private.PublicKey()
	if err != nil {
		return err
	}
	set := jwk.NewSet()
	if err := set.AddKey(public); err != nil {
		return err
	}
	jwks, err := json.Marshal(set)
	if err != nil {
		return err
	}
	secret, err := json.Marshal(private)
	if err != nil {
		return err
	}
	for name, file := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		// auth1's container runs as another user.
		"config.yaml": {auth1Config, 0o644},
		"jwks.json":   {jwks, 0o644},
		"client.jwk":  {secret, 0o600},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), file.data, file.mode); err != nil { //nolint:gosec // the names are the literals above
			return err
		}
	}
	return nil
}

// assertion signs a client assertion with the key prepare left in dir.
func assertion(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "client.jwk")) //nolint:gosec // the script's own directory
	if err != nil {
		return "", err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return "", fmt.Errorf("the service client's key: %w", err)
	}
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": serviceClient, "sub": serviceClient, "aud": issuer, "jti": random(16),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		return "", err
	}
	signed, err := jws.Sign(claims, jws.WithKey(jwa.ES256(), key))
	return string(signed), err
}

// random returns n random bytes in hexadecimal, for values nobody else has.
func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}
