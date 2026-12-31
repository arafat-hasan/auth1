package config

import (
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Validate applies the rules and security floors of TDD-08 §3.1 and returns every problem at once,
// joined with errors.Join and sorted by key path, or nil. The floors and the production-only rules
// are relaxed only when app.environment is development (SDD C-3).
//
// Files are checked to exist and be readable; their contents are not read. Rules about what a file
// holds (such as a keyring's single active key) belong to the packages that parse it.
func (c *Config) Validate() error {
	v := &validator{c: c, dev: c.App.Environment == EnvDevelopment}
	v.required()
	v.files()
	v.ranges()
	v.floors()
	v.argon2()
	v.passwordLengths()
	v.productionOnly()
	v.enums()
	v.roles()
	v.clients()
	v.identifiers()
	v.smsBudget()
	v.telemetry()
	v.retention()
	return joinProblems(v.problems)
}

type validator struct {
	c        *Config
	dev      bool
	problems []*Problem
}

func (v *validator) add(path, format string, args ...any) {
	v.problems = append(v.problems, &Problem{Path: path, Message: fmt.Sprintf(format, args...)})
}

func index(prefix string, i int) string { return prefix + "[" + strconv.Itoa(i) + "]" }

// required checks the values that have no usable default.
func (v *validator) required() {
	c := v.c
	if c.HTTP.Issuer == "" {
		v.add("http.issuer", "required")
	} else if u, err := url.Parse(c.HTTP.Issuer); err != nil || !u.IsAbs() || u.Host == "" {
		v.add("http.issuer", "%q is not an absolute URL", c.HTTP.Issuer)
	}
	if !validListen(c.HTTP.Listen) {
		v.add("http.listen", "%q is not host:port with a port from 1 to 65535", c.HTTP.Listen)
	}
	if c.HTTP.BasePath != "" && !validBasePath(c.HTTP.BasePath) {
		v.add("http.base_path", "%q is not /segment[/segment…] of letters, digits, '-', '.', '_' or '~'",
			c.HTTP.BasePath)
	}
	for i, p := range c.HTTP.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			v.add(index("http.trusted_proxies", i), "%q is not a CIDR, e.g. 10.0.0.0/8", p)
		}
	}

	if !slices.Contains(c.Locales.Allowed, c.Locales.Default) {
		v.add("locales.default", "%q is not in locales.allowed", c.Locales.Default)
	}
	if len(c.Clients) == 0 {
		v.add("clients", "at least one client is required")
	}
	ids := map[string]bool{}
	for i, cl := range c.Clients {
		p := index("clients", i)
		switch {
		case cl.ID == "":
			v.add(p+".id", "required")
		case ids[cl.ID]:
			v.add(p+".id", "duplicate client id %q", cl.ID)
		case cl.ID == "invitation":
			v.add(p+".id", "%q is reserved: account.registered names invited accounts by it", cl.ID)
		}
		ids[cl.ID] = true
		self := c.Tokens.SelfAudience
		if self == "" {
			self = c.HTTP.Issuer
		}
		switch cl.Audience {
		case "":
			v.add(p+".audience", "required")
		case self:
			// A restricted token would then pass the client's audience check (SDD D-5).
			v.add(p+".audience", "%q is the self audience of restricted tokens", cl.Audience)
		}
	}

	if len(c.Identifiers) == 0 {
		v.add("identifiers", "an identifier policy is required")
	}

	serviceIDs := map[string]bool{}
	for i, sc := range c.ServiceAuth.ClientCredentials.Clients {
		p := index("service_auth.client_credentials.clients", i)
		switch {
		case sc.ID == "":
			v.add(p+".id", "required")
		case serviceIDs[sc.ID]:
			v.add(p+".id", "duplicate service client id %q", sc.ID)
		}
		serviceIDs[sc.ID] = true
		if (sc.JWKSFile == "") == (sc.JWKSURI == "") {
			v.add(p, "set exactly one of jwks_file and jwks_uri")
		}
		if sc.JWKSURI != "" {
			u, ok := webURL(sc.JWKSURI)
			switch {
			case !ok:
				v.add(p+".jwks_uri", "%q is not an absolute http or https URL", sc.JWKSURI)
			case u.Scheme != "https" && !v.dev:
				v.add(p+".jwks_uri", "%q is not an https URL", sc.JWKSURI)
			}
		}
	}
}

// webURL parses raw as an absolute http or https URL with a host and no user information.
func webURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, false
	}
	return u, true
}

// files checks that every configured file exists and can be read.
func (v *validator) files() {
	c := v.c
	for path, f := range map[string]SecretFile{
		"keys.keyring_file":                 c.Keys.KeyringFile,
		"encryption.keyring_file":           c.Encryption.KeyringFile,
		"encryption.blind_index_key_file":   c.Encryption.BlindIndexKeyFile,
		"encryption.mac_key_file":           c.Encryption.MACKeyFile,
		"encryption.device_cookie_key_file": c.Encryption.DeviceCookieKeyFile,
		"passwords.pepper_keyring_file":     c.Passwords.PepperKeyringFile,
		"database.dsn_file":                 c.Database.DSNFile,
		"amqp.url_file":                     c.AMQP.URLFile,
	} {
		v.requiredFile(path, f.Path())
	}
	v.requiredFile("passwords.deny_list_file", c.Passwords.DenyListFile)

	v.optionalFile("redis.password_file", c.Redis.PasswordFile.Path())
	v.optionalFile("bootstrap.emails_file", c.Bootstrap.EmailsFile.Path())

	if c.Delivery.Adapter == DeliveryDirect {
		d := c.Delivery.Direct
		v.optionalFile("delivery.direct.smtp.password_file", d.SMTP.PasswordFile.Path())
		v.optionalFile("delivery.direct.sms.token_file", d.SMS.TokenFile.Path())
		if d.TemplatesDir == "" {
			v.add("delivery.direct.templates_dir", "required with the direct adapter")
		} else if err := checkDir(d.TemplatesDir); err != nil {
			v.add("delivery.direct.templates_dir", "%v", err)
		}
		v.direct(d)
	}
	// The notification adapter's URL may be plain http in every environment: the mesh's sidecar
	// adds mTLS and authenticates auth1 (TDD-06 §8.1).
	if c.Delivery.Adapter == DeliveryNotification {
		if _, ok := webURL(c.Delivery.Notification.RequestURL); !ok {
			v.add("delivery.notification.request_url", "not an absolute http or https URL without user information")
		}
	}
	if c.ServiceAuth.Mesh.Source == MeshSourcePeerCert {
		v.requiredFile("service_auth.mesh.ca_file", c.ServiceAuth.Mesh.CAFile)
	}
	for i, sc := range c.ServiceAuth.ClientCredentials.Clients {
		v.optionalFile(index("service_auth.client_credentials.clients", i)+".jwks_file", sc.JWKSFile)
	}
}

// direct applies the direct adapter's rules (TDD-08 §3.1). Whether a channel in use has its
// transport depends on the identifier types, so cmd/auth1 checks that.
func (v *validator) direct(d Direct) {
	if d.SMTP.Port < 1 || d.SMTP.Port > 65535 {
		v.add("delivery.direct.smtp.port", "%d is outside 1 to 65535", d.SMTP.Port)
	}
	if d.SMTP.Host != "" {
		if a, err := mail.ParseAddress(d.SMTP.From); err != nil || strings.ContainsAny(d.SMTP.From, "\r\n") || a.Address == "" {
			v.add("delivery.direct.smtp.from", "an address is required with smtp.host")
		}
	}
	switch hasUser, hasPassword := d.SMTP.Username != "", d.SMTP.PasswordFile.Path() != ""; {
	case hasUser && !hasPassword:
		v.add("delivery.direct.smtp.password_file", "required with smtp.username")
	case hasPassword && !hasUser:
		v.add("delivery.direct.smtp.username", "required with smtp.password_file")
	}
	if d.SMS.URL != "" {
		u, ok := webURL(d.SMS.URL)
		switch {
		case !ok:
			v.add("delivery.direct.sms.url", "not an absolute http or https URL without user information")
		case u.Scheme != "https" && !v.dev:
			v.add("delivery.direct.sms.url", "not an https URL")
		}
	}
}

func (v *validator) requiredFile(path, file string) {
	if file == "" {
		v.add(path, "required")
		return
	}
	v.optionalFile(path, file)
}

func (v *validator) optionalFile(path, file string) {
	if file == "" {
		return
	}
	if err := checkFile(file); err != nil {
		v.add(path, "%v", err)
	}
}

// ranges refuses a negative number anywhere, and zero for the settings whose floor is only an
// upper bound, where zero would mean an unusable lifetime or no attempts at all, for the database
// pool, where zero would mean no limit on connections or no wait for one, and for the Argon2id
// settings, where it would mean no hash, no slot or no wait for one. These apply in every
// environment.
// maxPublishTimeout is outbox.publish_timeout's ceiling: well within the event relay's 30 s lease.
const maxPublishTimeout = 20 * time.Second

func (v *validator) ranges() {
	for path, val := range flatten(*v.c) {
		var negative bool
		switch n := val.(type) {
		case time.Duration:
			negative = n < 0
		case ByteSize:
			negative = n < 0
		case int:
			negative = n < 0
		}
		if negative {
			v.add(path, "%v must not be negative", val)
		}
	}
	c := v.c
	for path, d := range map[string]time.Duration{
		"tokens.access_ttl":                         c.Tokens.AccessTTL,
		"links.reset_ttl":                           c.Links.ResetTTL,
		"service_auth.client_credentials.token_ttl": c.ServiceAuth.ClientCredentials.TokenTTL,
		"database.acquire_timeout":                  c.Database.AcquireTimeout,
		"passwords.argon2.queue_timeout":            c.Passwords.Argon2.QueueTimeout,
		"mfa.sign_in_flow_ttl":                      c.MFA.SignInFlowTTL,
		"mfa.replacement_flow_ttl":                  c.MFA.ReplacementFlowTTL,
		"otp.ttl":                                   c.OTP.TTL,
		"otp.resend_after":                          c.OTP.ResendAfter,
		"links.verification_ttl":                    c.Links.VerificationTTL,
		"links.invitation_ttl":                      c.Links.InvitationTTL,
		"flows.pending_registration_ttl":            c.Flows.PendingRegistrationTTL,
		"flows.phone_change_ttl":                    c.Flows.PhoneChangeTTL,
		"outbox.poll_interval":                      c.Outbox.PollInterval,
		"outbox.publish_timeout":                    c.Outbox.PublishTimeout,
	} {
		if d == 0 {
			v.add(path, "must be above 0")
		}
	}
	// A zero limit refuses every request and a zero window counts none (TDD-08 §3.1).
	for path, val := range flatten(*c) {
		if strings.HasPrefix(path, "rate_limits.") && (strings.HasSuffix(path, ".limit") || strings.HasSuffix(path, ".window")) &&
			(val == 0 || val == time.Duration(0)) {
			v.add(path, "must be above 0")
		}
	}
	// Else a phone change ends before its first code does (TDD-02 §7.3). Zero is reported above.
	if ttl := c.Flows.PhoneChangeTTL; ttl > 0 && ttl < c.OTP.TTL {
		v.add("flows.phone_change_ttl", "%v is below otp.ttl, %v", ttl, c.OTP.TTL)
	}
	// Else a sign-in by code ends before its code does (TDD-02 §5.2). Zero is reported above.
	if ttl := c.MFA.SignInFlowTTL; ttl > 0 && ttl < c.OTP.TTL && slices.ContainsFunc(c.Clients, func(c Client) bool {
		return slices.Contains(c.FirstFactors, FactorOTP)
	}) {
		v.add("mfa.sign_in_flow_ttl", "%v is below otp.ttl, %v, with a client that signs in by code", ttl, c.OTP.TTL)
	}
	// Such an email change counts two sends in L-8, so a limit of one refuses them all (TDD-02 §7.1).
	if _, email := c.Identifiers["email"]; email && c.IdentifierChanges.ConfirmOldEmail == ConfirmOldRequired && c.RateLimits.SendIP.Limit == 1 {
		v.add("rate_limits.send_ip.limit", "must be at least 2 with identifier_changes.confirm_old_email %q", ConfirmOldRequired)
	}
	if c.OTP.MaxAttempts == 0 {
		v.add("otp.max_attempts", "must be above 0")
	}
	if c.OTP.MaxSendsPerHour == 0 {
		v.add("otp.max_sends_per_hour", "must be above 0") // else no code is ever sent (TDD-07 L-7)
	}
	if c.MFA.RecoveryCodes == 0 {
		v.add("mfa.recovery_codes", "must be above 0")
	}
	if c.Outbox.BatchSize == 0 {
		v.add("outbox.batch_size", "must be above 0")
	}
	if c.Outbox.MaxAttempts == 0 {
		v.add("outbox.max_attempts", "must be above 0")
	}
	// A publish and its outcome write must end within the event relay's 30 s lease (TDD-06 §3.1).
	if c.Outbox.PublishTimeout > maxPublishTimeout {
		v.add("outbox.publish_timeout", "%v is above the ceiling of %v", c.Outbox.PublishTimeout, maxPublishTimeout)
	}
	if c.Database.MaxConns == 0 {
		v.add("database.max_conns", "must be above 0")
	}
	a := c.Passwords.Argon2
	for path, zero := range map[string]bool{
		"passwords.argon2.memory":         a.Memory == 0,
		"passwords.argon2.iterations":     a.Iterations == 0,
		"passwords.argon2.parallelism":    a.Parallelism == 0,
		"passwords.argon2.max_concurrent": a.MaxConcurrent == 0,
	} {
		if zero {
			v.add(path, "must be above 0")
		}
	}
}

// argon2 refuses Argon2id parameters beyond what a stored hash may carry (TDD-03 §1.3), so that
// every hash written can be verified, and memory below Argon2's own 8 KiB per lane. They apply in
// every environment; outside development the 19MiB floor already covers the per-lane minimum.
func (v *validator) argon2() {
	a := v.c.Passwords.Argon2
	switch {
	case a.Memory <= 0: // the range check's to report
	case a.Memory > GiB:
		v.add("passwords.argon2.memory", "%s is above the bound of at most %s", a.Memory, GiB)
	case a.Memory%KiB != 0:
		v.add("passwords.argon2.memory", "%s is not a whole number of KiB", a.Memory)
	case v.dev && a.Parallelism > 0 && a.Memory < 8*KiB*ByteSize(a.Parallelism):
		v.add("passwords.argon2.memory", "%s is below Argon2's minimum of 8KiB per lane, %s for parallelism %d",
			a.Memory, 8*KiB*ByteSize(a.Parallelism), a.Parallelism)
	}
	if a.Iterations > 16 {
		v.add("passwords.argon2.iterations", "%d is above the bound of at most 16", a.Iterations)
	}
	if a.Parallelism > 16 {
		v.add("passwords.argon2.parallelism", "%d is above the bound of at most 16", a.Parallelism)
	}
}

// passwordLengths refuses passwords.min_length above passwords.max_length, which would refuse every
// password (TDD-08 §3.1). A negative length is the range check's to report.
func (v *validator) passwordLengths() {
	if p := v.c.Passwords; p.MaxLength >= 0 && p.MinLength > p.MaxLength {
		v.add("passwords.min_length", "%d is above passwords.max_length, %d", p.MinLength, p.MaxLength)
	}
}

// floors applies the security floors of TDD-08 §3.1 outside development.
func (v *validator) floors() {
	if v.dev {
		return
	}
	c := v.c
	atMost := func(path string, got, limit time.Duration) {
		if got > limit {
			v.add(path, "%s is above the floor of at most %s", got, limit)
		}
	}
	// A negative value is the range check's to report.
	atLeast := func(path string, got, limit int) {
		if got >= 0 && got < limit {
			v.add(path, "%d is below the floor of at least %d", got, limit)
		}
	}
	atMost("tokens.access_ttl", c.Tokens.AccessTTL, 15*time.Minute)
	atMost("tokens.refresh_reuse_grace", c.Tokens.RefreshReuseGrace, 60*time.Second)
	atLeast("passwords.min_length", c.Passwords.MinLength, 8)
	atLeast("passwords.max_length", c.Passwords.MaxLength, 64)
	if m := c.Passwords.Argon2.Memory; m > 0 && m < 19*MiB { // zero and below are the range check's
		v.add("passwords.argon2.memory", "%s is below the floor of at least %s", c.Passwords.Argon2.Memory, 19*MiB)
	}
	if c.Passwords.Argon2.Iterations != 0 { // zero is the range check's to report
		atLeast("passwords.argon2.iterations", c.Passwords.Argon2.Iterations, 2)
	}
	atLeast("otp.length", c.OTP.Length, 6)
	atMost("otp.ttl", c.OTP.TTL, 10*time.Minute)
	if c.OTP.MaxAttempts > 5 {
		v.add("otp.max_attempts", "%d is above the floor of at most 5", c.OTP.MaxAttempts)
	}
	if c.MFA.TOTP.SkewSteps > 2 {
		v.add("mfa.totp.skew_steps", "%d is above the floor of at most 2", c.MFA.TOTP.SkewSteps)
	}
	atMost("links.reset_ttl", c.Links.ResetTTL, 2*time.Hour)
	atMost("service_auth.client_credentials.token_ttl", c.ServiceAuth.ClientCredentials.TokenTTL, 15*time.Minute)
}

// productionOnly applies the rules that development relaxes, other than the floors and the
// http origins and JWKS URIs it also allows.
func (v *validator) productionOnly() {
	if v.dev {
		return
	}
	c := v.c
	if c.Delivery.Adapter == DeliveryCapture {
		v.add("delivery.adapter", "capture is for development only")
	}
	if c.ServiceAuth.Mode == "" {
		v.add("service_auth.mode", "required outside development")
	}
	for i, p := range c.HTTP.TrustedProxies {
		if pf, err := netip.ParsePrefix(p); err == nil && pf.Bits() == 0 {
			v.add(index("http.trusted_proxies", i), "%q trusts every peer, so any client could choose its address", p)
		}
	}
}

// oneOf reports a value outside its set. An empty value is allowed only when allowEmpty is set.
func oneOf[T ~string](v *validator, path string, got T, allowEmpty bool, want ...T) {
	if (got == "" && allowEmpty) || slices.Contains(want, got) {
		return
	}
	names := make([]string, len(want))
	for i, w := range want {
		names[i] = string(w)
	}
	v.add(path, "%q is not one of %s", got, strings.Join(names, ", "))
}

// enums checks every value that must be one of a set. These apply in every environment.
func (v *validator) enums() {
	c := v.c
	oneOf(v, "app.environment", c.App.Environment, false, EnvDevelopment, EnvTest, EnvStaging, EnvProduction)
	oneOf(v, "mfa.totp.label", c.MFA.TOTP.Label, false, TOTPLabelEmail, TOTPLabelDisplayName, TOTPLabelNone)
	oneOf(v, "identifier_changes.confirm_old_email", c.IdentifierChanges.ConfirmOldEmail, false, ConfirmOldRequired, ConfirmOldNotify)
	oneOf(v, "delivery.adapter", c.Delivery.Adapter, false, DeliveryNotification, DeliveryDirect, DeliveryCapture)
	oneOf(v, "redis.tls", c.Redis.TLS, true, TLSVerify, TLSMesh)
	oneOf(v, "telemetry.otlp_tls", c.Telemetry.OTLPTLS, true, TLSVerify, TLSMesh)
	// An empty mode is the production-only rule's to report.
	oneOf(v, "service_auth.mode", c.ServiceAuth.Mode, true, ServiceAuthMesh, ServiceAuthClientCredentials, ServiceAuthBoth)
	oneOf(v, "service_auth.mesh.source", c.ServiceAuth.Mesh.Source, false, MeshSourceHeader, MeshSourcePeerCert)
	oneOf(v, "service_auth.mesh.format", c.ServiceAuth.Mesh.Format, false, MeshFormatXFCC, MeshFormatPlain)

	if m := c.ServiceAuth.Mode; m == ServiceAuthClientCredentials || m == ServiceAuthBoth {
		v.serviceAudience(m)
	}
}

// serviceAudience checks the audience of client-credentials tokens: present, and neither a
// client's audience nor the self audience, so neither kind of token passes for the other (SDD
// D-13, TDD-05 §2).
func (v *validator) serviceAudience(m ServiceAuthMode) {
	c := v.c
	aud := c.ServiceAuth.ClientCredentials.Audience
	const path = "service_auth.client_credentials.audience"
	if aud == "" {
		v.add(path, "required when service_auth.mode is %s", m)
		return
	}
	self := c.Tokens.SelfAudience
	if self == "" {
		self = c.HTTP.Issuer
	}
	if aud == self {
		v.add(path, "%q is the self audience of restricted tokens", aud)
	}
	for _, cl := range c.Clients {
		if cl.Audience == aud {
			v.add(path, "%q is the audience of client %q", aud, cl.ID)
		}
	}
}

// rolePattern is the Role schema of api/openapi.yaml.
var rolePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,49}$`)

// roles checks that the contract can name each role of the catalog: PUT /v1/accounts/{id}/roles
// refuses any other name.
func (v *validator) roles() {
	for i, role := range v.c.Roles.Catalog {
		if !rolePattern.MatchString(role) {
			v.add(index("roles.catalog", i), "role %q does not match %s", role, rolePattern)
		}
	}
}

// clients checks each client's policy (SDD D-6).
func (v *validator) clients() {
	catalog := v.c.Roles.Catalog
	for i, cl := range v.c.Clients {
		p := index("clients", i)
		oneOf(v, p+".mfa", cl.MFA, false, MFAOptional, MFARequired)
		oneOf(v, p+".refresh_transport", cl.RefreshTransport, false, RefreshCookie, RefreshBody)

		factors := slices.Clone(cl.FirstFactors)
		slices.Sort(factors)
		withOTP := false
		switch {
		case slices.Equal(factors, []Factor{FactorPassword}):
		case slices.Equal(factors, []Factor{FactorOTP, FactorPassword}):
			withOTP = true
		default:
			v.add(p+".first_factors", "%v is not [password] or [password, otp]", cl.FirstFactors)
		}
		// Required with OTP sign-in, and checked whenever it is set.
		oneOf(v, p+".otp_channel", cl.OTPChannel, !withOTP, OTPChannelSMS, OTPChannelEmail)

		// An origin is exactly a scheme and host; http is allowed only in development.
		for j, origin := range cl.Origins {
			op := index(p+".origins", j)
			u, ok := webURL(origin)
			switch {
			case !ok || origin != u.Scheme+"://"+u.Host:
				v.add(op, "%q is not an origin: a scheme and host, with no path", origin)
			case u.Scheme != "https" && !v.dev:
				v.add(op, "%q is not an https origin", origin)
			}
		}

		for j, role := range cl.AllowedRoles {
			if !slices.Contains(catalog, role) {
				v.add(index(p+".allowed_roles", j), "role %q is not in roles.catalog", role)
			}
		}
		if cl.SelfRegistration && len(cl.DefaultRoles) == 0 {
			// A completed registration would hold no role and could never sign in (TDD-02 §3).
			v.add(p+".default_roles", "a client with self_registration needs at least one default role")
		}
		for j, role := range cl.DefaultRoles {
			switch {
			case !slices.Contains(catalog, role):
				v.add(index(p+".default_roles", j), "role %q is not in roles.catalog", role)
			case !slices.Contains(cl.AllowedRoles, role):
				v.add(index(p+".default_roles", j), "role %q is not in allowed_roles", role)
			}
		}
	}
}

// identifiers checks the identifier policy's structure. Whether each type exists is checked
// against the identifier-type registry, which this package does not know.
func (v *validator) identifiers() {
	for name, policy := range v.c.Identifiers {
		p := "identifiers." + name
		oneOf(v, p+".verify", policy.Verify, false, VerifyEmailLink, VerifyEmailCode, VerifySMSOTP)
		for i, code := range policy.CallingCodes {
			if !validCallingCode(code) {
				v.add(index(p+".calling_codes", i), "%q is not a calling code: 1 to 3 digits, no leading 0 or +", code)
			}
		}
	}
}

func validCallingCode(code string) bool {
	if len(code) < 1 || len(code) > 3 || code[0] == '0' {
		return false
	}
	return strings.Trim(code, "0123456789") == ""
}

// smsBudget requires an SMS budget when any SMS method is configured.
func (v *validator) smsBudget() {
	if v.c.RateLimits.SMSBudgetPerHour <= 0 && v.c.usesSMS() {
		v.add("rate_limits.sms_budget_per_hour", "must be above 0 when an SMS method is configured")
	}
}

// telemetry checks the telemetry section, in every environment.
func (v *validator) telemetry() {
	t := v.c.Telemetry
	if !validListen(t.MetricsListen) {
		v.add("telemetry.metrics_listen", "%q is not host:port with a port from 1 to 65535", t.MetricsListen)
	} else if t.MetricsListen == v.c.HTTP.Listen {
		v.add("telemetry.metrics_listen", "must differ from http.listen, so metrics stay off the public listener")
	}
	if t.OTLPEndpoint != "" {
		u, err := url.Parse(t.OTLPEndpoint)
		switch {
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "":
			v.add("telemetry.otlp_endpoint", "%q is not an absolute http or https URL", t.OTLPEndpoint)
		case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
			// The exporter appends /v1/traces to the URL, which a query or fragment would swallow.
			v.add("telemetry.otlp_endpoint", "%q has a query or fragment; give the collector's base URL", t.OTLPEndpoint)
		case u.Scheme == "http" && t.OTLPTLS.Required(v.c.App.Environment):
			v.add("telemetry.otlp_endpoint", "%q must be https, unless telemetry.otlp_tls is mesh", t.OTLPEndpoint)
		}
	}
	if t.ServiceName == "" {
		v.add("telemetry.service_name", "required")
	}
}

// validListen reports whether addr is host:port, the host possibly empty, with a numeric port
// from 1 to 65535.
func validListen(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// validBasePath reports whether p is one or more "/segment" parts, each segment made of unreserved
// URL characters (RFC 3986 §2.3) and not "." or "..", so it cannot hold a route parameter, a
// wildcard, a query, an empty segment or a dot-segment.
func validBasePath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if strings.IndexFunc(seg, func(r rune) bool { return !unreserved(r) }) >= 0 {
			return false
		}
	}
	return true
}

// unreserved reports whether r is an unreserved URL character (RFC 3986 §2.3).
func unreserved(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r)
}

// usesSMS reports whether any SMS method is configured: an identifier verified by SMS, OTP sign-in
// by SMS, or the SMS step-up of password reset.
func (c *Config) usesSMS() bool {
	for _, policy := range c.Identifiers {
		if policy.Verify == VerifySMSOTP {
			return true
		}
	}
	for _, cl := range c.Clients {
		if slices.Contains(cl.FirstFactors, FactorOTP) && cl.OTPChannel == OTPChannelSMS {
			return true
		}
	}
	return c.Recovery.SMSStepUp
}
