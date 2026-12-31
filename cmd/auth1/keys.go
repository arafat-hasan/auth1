package main

import (
	"log/slog"

	"go.opentelemetry.io/otel/metric"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/config"
)

// cryptoKeys are the field keyring and the key files of the encryption section, and the pepper
// keyring (TDD-08 §4). The keyrings follow their files once their Run is started; the key files
// are read once.
type cryptoKeys struct {
	fields     *crypto.WatchedKeyring
	blindIndex crypto.Key
	mac        crypto.Key
	device     crypto.Key             // the device-cookie MAC key (TDD-07 §4)
	pepper     *crypto.WatchedKeyring // the pepper keyring (TDD-03 §1.1)
}

// loadCryptoKeys loads and checks the encryption section's keyring and key files and the pepper
// keyring, so that a bad one stops start-up (TDD-08 §3.1). Each failure is a problem at its key
// path; none shows a key. logger receives the keyrings' reload messages, and
// invalid is auth1_keyring_invalid, which their Run sets; nil for none.
func loadCryptoKeys(cfg *config.Config, logger *slog.Logger, invalid metric.Float64Gauge) (*cryptoKeys, []*config.Problem) {
	c := cfg.Encryption
	var keys cryptoKeys
	var problems []*config.Problem
	fail := func(path string, err error) {
		problems = append(problems, &config.Problem{Path: path, Message: err.Error()})
	}
	var err error
	if keys.fields, err = crypto.NewWatchedKeyring(c.KeyringFile.Path(), crypto.StateDecrypt, logger, crypto.WithInvalidGauge(invalid, "fields")); err != nil {
		fail("encryption.keyring_file", err)
	}
	if keys.blindIndex, err = crypto.LoadKeyFile(c.BlindIndexKeyFile.Path()); err != nil {
		fail("encryption.blind_index_key_file", err)
	}
	if keys.mac, err = crypto.LoadKeyFile(c.MACKeyFile.Path()); err != nil {
		fail("encryption.mac_key_file", err)
	}
	if keys.device, err = crypto.LoadKeyFile(c.DeviceCookieKeyFile.Path()); err != nil {
		fail("encryption.device_cookie_key_file", err)
	}
	if keys.pepper, err = crypto.NewWatchedKeyring(cfg.Passwords.PepperKeyringFile.Path(), crypto.StateVerify, logger, crypto.WithInvalidGauge(invalid, "pepper")); err != nil {
		fail("passwords.pepper_keyring_file", err)
	}
	if len(problems) > 0 {
		return nil, problems
	}
	return &keys, nil
}
