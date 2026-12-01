package tests

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"AuthAPI/main/internal/auth"
	"AuthAPI/main/internal/auth/app"
	"AuthAPI/main/internal/auth/mail"
	"AuthAPI/main/internal/auth/repos/refresh"
	"AuthAPI/main/internal/auth/repos/tenants"
	"AuthAPI/main/internal/config"
	"AuthAPI/main/internal/outbox"
	"AuthAPI/main/internal/users"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// testDB/dockerUnavailable are shared by every DB-backed test in this package.
// Without a TestMain that populates them, RequirePostgres skips every E2E
// test silently, so this must exist.
var (
	testDB            *sql.DB
	dockerUnavailable string
)

func TestMain(m *testing.M) {
	var teardown func()
	testDB, dockerUnavailable, teardown = SetupTestDB()
	code := m.Run()
	teardown()
	os.Exit(code)
}

const (
	e2ePassword    = "password123" // validatePassword requires more than 9 chars
	e2eNewPassword = "brand-new-pass-1"
)

// e2eClient talks to a real router over HTTP. Every request carries the
// X-Tenant header of the tenant seeded for this client unless a test says
// otherwise: all /auth routes except /health sit behind TenantMiddleware.
type e2eClient struct {
	srv      *httptest.Server
	hc       *http.Client
	db       *sql.DB
	tenant   string
	tenantID uuid.UUID
}

func uniqueEmail(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("e2e-test-%s@example.com", uuid.NewString())
}

func newTestRouter(t *testing.T) (r *chi.Mux, db *sql.DB, tenantID uuid.UUID, tenantName string) {
	t.Helper()

	db = RequirePostgres(t, testDB, dockerUnavailable)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	logger := NewDiscardLogger()
	consumerRepo := tenants.NewConsumerRepo("postgres", db)
	tenantID, tenantName = SeedTenant(t, db)

	a := app.App{ // #nosec G101
		UserRepo:     users.NewUserRepo("postgres", db),
		RefreshRepo:  refresh.NewPostgresRefreshRepo(db),
		EmailRepo:    mail.NewEmailVerificationRepo("postgres", db),
		ConsumerRepo: consumerRepo,
		Mailer:       &mail.SMTPMailer{}, // zero value: signup goes through the outbox, nothing sends mail inline
		PrivateKey:   priv,
		PublicKey:    &priv.PublicKey,
		TokenSecret:  "test-token-secret",
		OutboxRepo:   outbox.NewOutboxRepo("postgres", db),
		Logger:       logger,
		RedisLimiter: NoopRateLimiter{}, // RateLimitMiddleware would nil-panic on /login and /signup without one
	}

	r = config.InitRouter(&config.Config{}, &priv.PublicKey, logger, consumerRepo, func(r chi.Router) {
		auth.RegisterRoutes(a, r, auth.NewService(db, "", a), db, "")
	})
	return r, db, tenantID, tenantName
}

func newE2EClient(t *testing.T) *e2eClient {
	t.Helper()
	r, db, tenantID, tenantName := newTestRouter(t)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &e2eClient{srv: srv, hc: srv.Client(), db: db, tenant: tenantName, tenantID: tenantID}
}

// do is the one request primitive; tenant and bearer may be empty to omit
// the corresponding header, body may be nil.
func (c *e2eClient) do(t *testing.T, method, path, tenant, bearer string, body any) *http.Response {
	t.Helper()

	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}

	req, err := http.NewRequest(method, c.srv.URL+path, &buf)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tenant != "" {
		req.Header.Set(auth.TenantHeader, tenant)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.hc.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (c *e2eClient) post(t *testing.T, path string, body any) *http.Response {
	t.Helper()
	return c.do(t, http.MethodPost, path, c.tenant, "", body)
}

func (c *e2eClient) postAs(t *testing.T, tenant, path string, body any) *http.Response {
	t.Helper()
	return c.do(t, http.MethodPost, path, tenant, "", body)
}

func (c *e2eClient) postAuthed(t *testing.T, path, bearer string, body any) *http.Response {
	t.Helper()
	return c.do(t, http.MethodPost, path, c.tenant, bearer, body)
}

func (c *e2eClient) get(t *testing.T, path, bearer string) *http.Response {
	t.Helper()
	return c.do(t, http.MethodGet, path, c.tenant, bearer, nil)
}

func (c *e2eClient) getAs(t *testing.T, tenant, path, bearer string) *http.Response {
	t.Helper()
	return c.do(t, http.MethodGet, path, tenant, bearer, nil)
}

func decodeBody[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	var out T
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return out
}

// signup registers a fresh user in the client's tenant and returns the
// credentials plus the signup response.
func (c *e2eClient) signup(t *testing.T) (email string, signup auth.SignupResponseRefactor) {
	t.Helper()
	email = uniqueEmail(t)
	resp := c.post(t, "/auth/signup", map[string]string{
		"email": email, "username": UniqueUsername(), "password": e2ePassword,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return email, decodeBody[auth.SignupResponseRefactor](t, resp)
}

func (c *e2eClient) login(t *testing.T, email, password string) auth.LoginResponse {
	t.Helper()
	resp := c.post(t, "/auth/login", map[string]string{"email": email, "password": password})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decodeBody[auth.LoginResponse](t, resp)
}

// signupAndLogin returns a user with a real login session.
func (c *e2eClient) signupAndLogin(t *testing.T) (email string, login auth.LoginResponse) {
	t.Helper()
	email, _ = c.signup(t)
	return email, c.login(t, email, e2ePassword)
}

// insertResetToken plants a password-reset token directly. The plaintext only
// ever leaves the service inside an outbox email, so a test cannot obtain it
// over HTTP.
func (c *e2eClient) insertResetToken(t *testing.T, userID uuid.UUID, expiresIn time.Duration) string {
	t.Helper()

	plain, model, err := auth.GeneratePasswordResetToken(userID, c.tenantID, "test-token-secret")
	require.NoError(t, err)

	_, err = c.db.Exec(`
		INSERT INTO password_reset_tokens (token_id, user_id, tenant_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		model.ID, model.UserID, model.TenantID, model.TokenHash, time.Now().Add(expiresIn), time.Now(),
	)
	require.NoError(t, err)
	return plain
}

// --- Full flow ----------------------------------------------

func TestE2E_FullUserJourney(t *testing.T) {
	c := newE2EClient(t)

	// Signup
	email := uniqueEmail(t)
	signupResp := c.post(t, "/auth/signup", map[string]string{
		"email": email, "username": UniqueUsername(), "password": e2ePassword,
	})
	require.Equal(t, http.StatusCreated, signupResp.StatusCode)
	signup := decodeBody[auth.SignupResponseRefactor](t, signupResp)
	require.NotEmpty(t, signup.UserToken.AccessToken)
	require.NotEmpty(t, signup.UserToken.RefreshToken)
	require.Equal(t, email, signup.UserInfo.Email)
	require.False(t, signup.UserInfo.Verified)

	// The access token handed out at signup is already usable.
	signupMe := c.get(t, "/auth/me", signup.UserToken.AccessToken)
	require.Equal(t, http.StatusOK, signupMe.StatusCode)

	// Login (independent session from signup's own token pair)
	login := c.login(t, email, e2ePassword)
	require.NotEmpty(t, login.RefreshToken)
	require.NotEqual(t, signup.UserToken.RefreshToken, login.RefreshToken)

	// Access protected resource
	meResp := c.get(t, "/auth/me", login.AccessToken)
	require.Equal(t, http.StatusOK, meResp.StatusCode)
	me := decodeBody[map[string]string](t, meResp)
	require.Equal(t, email, me["email"])
	require.Equal(t, signup.UserInfo.UserID.String(), me["user_id"])

	// Refresh
	refreshResp := c.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusOK, refreshResp.StatusCode)
	refreshed := decodeBody[auth.RefreshResponse](t, refreshResp)
	require.NotEqual(t, login.RefreshToken, refreshed.RefreshToken)
	require.NotEmpty(t, refreshed.RefreshExpiresAt)

	// New access token from refresh also works against a protected route
	meResp2 := c.get(t, "/auth/me", refreshed.AccessToken)
	require.Equal(t, http.StatusOK, meResp2.StatusCode)

	// Logout with the rotated token
	logoutResp := c.post(t, "/auth/logout", map[string]string{"refresh_token": refreshed.RefreshToken})
	require.Equal(t, http.StatusNoContent, logoutResp.StatusCode)

	// Session is dead
	deadResp := c.post(t, "/auth/refresh", map[string]string{"refresh_token": refreshed.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, deadResp.StatusCode)
}

func TestE2E_RefreshReuse_RevokesWholeFamily(t *testing.T) {
	c := newE2EClient(t)
	_, login := c.signupAndLogin(t)

	first := c.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusOK, first.StatusCode)
	rotated := decodeBody[auth.RefreshResponse](t, first).RefreshToken

	// Replaying the original token is reuse...
	replay := c.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, replay.StatusCode)

	// ...and burns the legitimately rotated child too.
	child := c.post(t, "/auth/refresh", map[string]string{"refresh_token": rotated})
	require.Equal(t, http.StatusUnauthorized, child.StatusCode)
}

func TestE2E_RevokeAll_KillsEverySession(t *testing.T) {
	c := newE2EClient(t)
	email, first := c.signupAndLogin(t)
	second := c.login(t, email, e2ePassword)

	resp := c.postAuthed(t, "/auth/revoke-all", first.AccessToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	for name, tok := range map[string]string{"first": first.RefreshToken, "second": second.RefreshToken} {
		r := c.post(t, "/auth/refresh", map[string]string{"refresh_token": tok})
		require.Equal(t, http.StatusUnauthorized, r.StatusCode, "%s session should be revoked", name)
	}
}

// --- Concurrency: this is the scenario unit/integration tests can't cover,
// since it depends on real concurrent HTTP round-trips racing against the
// same DB row, not sequential calls into Service. ----------------------

func TestE2E_ConcurrentRefresh_OnlyOneWinnerNoFamilyCorruption(t *testing.T) {
	c := newE2EClient(t)
	_, login := c.signupAndLogin(t)

	body, err := json.Marshal(map[string]string{"refresh_token": login.RefreshToken})
	require.NoError(t, err)

	const attempts = 10
	var (
		wg            sync.WaitGroup
		mu            sync.Mutex
		successCount  int
		conflictCount int
	)

	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			// No require.* in here: FailNow must only run on the test goroutine.
			req, err := http.NewRequest(http.MethodPost, c.srv.URL+"/auth/refresh", bytes.NewReader(body))
			if err != nil {
				t.Errorf("building request: %v", err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(auth.TenantHeader, c.tenant)

			resp, err := c.hc.Do(req)
			if err != nil {
				t.Errorf("concurrent refresh failed: %v", err)
				return
			}
			defer func() { _ = resp.Body.Close() }()

			mu.Lock()
			defer mu.Unlock()
			switch resp.StatusCode {
			case http.StatusOK:
				successCount++
			case http.StatusUnauthorized:
				conflictCount++
			default:
				t.Errorf("unexpected status %d from concurrent refresh", resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	// Exactly one of the racing requests should win the rotation; the rest
	// should be rejected (either as "already rotated" or as reuse, both of
	// which surface as 401 here) rather than each minting its own valid
	// child token from the same parent.
	require.Equal(t, 1, successCount, "exactly one concurrent refresh should succeed")
	require.Equal(t, attempts-1, conflictCount)
}

// --- Password flows -------------------------------------------------------

func TestE2E_ChangePassword_OldStopsWorkingNewWorks(t *testing.T) {
	c := newE2EClient(t)
	email, login := c.signupAndLogin(t)

	resp := c.postAuthed(t, "/auth/password-change", login.AccessToken, map[string]string{
		"email":        email,
		"old_password": e2ePassword,
		"new_password": e2eNewPassword,
		"new_confirm":  e2eNewPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)

	oldLogin := c.post(t, "/auth/login", map[string]string{"email": email, "password": e2ePassword})
	require.Equal(t, http.StatusUnauthorized, oldLogin.StatusCode)

	c.login(t, email, e2eNewPassword)
}

func TestE2E_ChangePassword_WrongOldPassword_Rejected(t *testing.T) {
	c := newE2EClient(t)
	email, login := c.signupAndLogin(t)

	resp := c.postAuthed(t, "/auth/password-change", login.AccessToken, map[string]string{
		"email":        email,
		"old_password": "not-the-password",
		"new_password": e2eNewPassword,
		"new_confirm":  e2eNewPassword,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Password is unchanged.
	c.login(t, email, e2ePassword)
}

func TestE2E_ChangePassword_RequiresAuthentication(t *testing.T) {
	c := newE2EClient(t)
	email, _ := c.signupAndLogin(t)

	resp := c.post(t, "/auth/password-change", map[string]string{
		"email":        email,
		"old_password": e2ePassword,
		"new_password": e2eNewPassword,
		"new_confirm":  e2eNewPassword,
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestE2E_ResetPassword_FullFlow(t *testing.T) {
	c := newE2EClient(t)
	email, signup := c.signup(t)
	login := c.login(t, email, e2ePassword)

	token := c.insertResetToken(t, signup.UserInfo.UserID, time.Hour)

	resp := c.post(t, "/auth/reset-password?t="+token, map[string]string{"new_password": e2eNewPassword})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	// New password works, old one does not.
	c.login(t, email, e2eNewPassword)
	oldLogin := c.post(t, "/auth/login", map[string]string{"email": email, "password": e2ePassword})
	require.Equal(t, http.StatusUnauthorized, oldLogin.StatusCode)

	// A reset kills every existing session.
	stale := c.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, stale.StatusCode)

	// The token is single-use.
	again := c.post(t, "/auth/reset-password?t="+token, map[string]string{"new_password": "another-pass-22"})
	require.Equal(t, http.StatusBadRequest, again.StatusCode)
}

func TestE2E_ResetPassword_ExpiredToken_Rejected(t *testing.T) {
	c := newE2EClient(t)
	email, signup := c.signup(t)

	token := c.insertResetToken(t, signup.UserInfo.UserID, -time.Minute)

	resp := c.post(t, "/auth/reset-password?t="+token, map[string]string{"new_password": e2eNewPassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	c.login(t, email, e2ePassword) // unchanged
}

func TestE2E_ResetPassword_TokenFromOtherTenant_Rejected(t *testing.T) {
	c := newE2EClient(t)
	_, signup := c.signup(t)
	token := c.insertResetToken(t, signup.UserInfo.UserID, time.Hour)

	_, otherTenant := SeedTenant(t, c.db)

	resp := c.postAs(t, otherTenant, "/auth/reset-password?t="+token, map[string]string{"new_password": e2eNewPassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// --- Tenant handling ------------------------------------------------------

func TestE2E_MissingTenantHeader_Rejected(t *testing.T) {
	c := newE2EClient(t)

	resp := c.postAs(t, "", "/auth/login", map[string]string{"email": uniqueEmail(t), "password": e2ePassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestE2E_MissingTenantHeader_ProtectedRoute_Rejected(t *testing.T) {
	c := newE2EClient(t)
	_, login := c.signupAndLogin(t)

	// /me sits behind TenantMiddleware as well as JWTMiddleware, so a perfectly
	// valid token is not enough without the header.
	resp := c.getAs(t, "", "/auth/me", login.AccessToken)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestE2E_UnknownTenant_Forbidden(t *testing.T) {
	c := newE2EClient(t)

	resp := c.postAs(t, "no-such-tenant-"+uuid.NewString()[:8], "/auth/login",
		map[string]string{"email": uniqueEmail(t), "password": e2ePassword})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode) // nts: TODO: change this to either 403, 400 or somethinh that indicates bad request without ennumerating consumers
}

func TestE2E_SuspendedTenant_Forbidden(t *testing.T) {
	c := newE2EClient(t)
	_, suspended := SeedTenantWithStatus(t, c.db, "suspended")

	resp := c.postAs(t, suspended, "/auth/login", map[string]string{"email": uniqueEmail(t), "password": e2ePassword})
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestE2E_PendingTenant_Forbidden(t *testing.T) {
	c := newE2EClient(t)
	_, pending := SeedTenantWithStatus(t, c.db, "pending")

	resp := c.postAs(t, pending, "/auth/signup", map[string]string{
		"email": uniqueEmail(t), "username": UniqueUsername(), "password": e2ePassword,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestE2E_TenantIsolation_UserCannotLoginToOtherTenant(t *testing.T) {
	c := newE2EClient(t)
	email, _ := c.signup(t)
	_, otherTenant := SeedTenant(t, c.db)

	resp := c.postAs(t, otherTenant, "/auth/login", map[string]string{"email": email, "password": e2ePassword})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestE2E_TenantIsolation_SameEmailCanSignUpInTwoTenants(t *testing.T) {
	c := newE2EClient(t)
	email, _ := c.signup(t)
	_, otherTenant := SeedTenant(t, c.db)

	// users are unique per (tenant, email), not globally by email.
	resp := c.postAs(t, otherTenant, "/auth/signup", map[string]string{
		"email": email, "username": UniqueUsername(), "password": e2ePassword,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
}

func TestE2E_TenantIsolation_AccessTokenRejectedByOtherTenant(t *testing.T) {
	c := newE2EClient(t)
	_, login := c.signupAndLogin(t)
	_, otherTenant := SeedTenant(t, c.db)

	resp := c.getAs(t, otherTenant, "/auth/me", login.AccessToken)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode,
		"JWTMiddleware must reject a token whose tenant claim differs from the request's tenant")
}

func TestE2E_TenantIsolation_RefreshTokenRejectedByOtherTenant(t *testing.T) {
	c := newE2EClient(t)
	_, login := c.signupAndLogin(t)
	_, otherTenant := SeedTenant(t, c.db)

	resp := c.postAs(t, otherTenant, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// ...and the failed cross-tenant attempt must not have consumed the token.
	ok := c.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusOK, ok.StatusCode)
}

// --- Request hardening ----------------------------------------------------

func TestE2E_OversizedBody_Rejected(t *testing.T) {
	c := newE2EClient(t)

	// InitRouter caps request bodies at 1 MiB. Stay just over the cap: a much
	// larger upload can make the server reply and close before the client has
	// finished writing, which surfaces as a transport error rather than a 400.
	huge := strings.Repeat("a", (1<<20)+1024)
	resp := c.post(t, "/auth/login", map[string]string{"email": uniqueEmail(t), "password": huge})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestE2E_ProtectedRoutes_RejectMissingToken(t *testing.T) {
	c := newE2EClient(t)

	require.Equal(t, http.StatusUnauthorized, c.get(t, "/auth/me", "").StatusCode)
	require.Equal(t, http.StatusUnauthorized, c.postAuthed(t, "/auth/revoke-all", "", nil).StatusCode)
	require.Equal(t, http.StatusUnauthorized, c.postAuthed(t, "/auth/password-change", "", map[string]string{}).StatusCode)
}

// --- Availability endpoints ------------------------------------------------
//
// /health and /swagger live under /auth and need no tenant; /metrics is
// mounted at the router root.

func TestE2E_HealthEndpoint(t *testing.T) {
	c := newE2EClient(t)
	resp := c.getAs(t, "", "/auth/health", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)

	body := decodeBody[map[string]string](t, resp)
	require.Equal(t, "ok", body["status"])
}

func TestE2E_MetricsEndpoint_Reachable(t *testing.T) {
	c := newE2EClient(t)
	resp := c.getAs(t, "", "/metrics", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestE2E_SwaggerEndpoint_Reachable(t *testing.T) {
	c := newE2EClient(t)
	resp := c.getAs(t, "", "/auth/swagger/index.html", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestE2E_RequestIDIsEchoedInResponseHeader(t *testing.T) {
	c := newE2EClient(t)
	resp := c.getAs(t, "", "/auth/health", "")
	require.NotEmpty(t, resp.Header.Get("X-Request-ID"))
}

func TestE2E_ClientProvidedRequestIDIsRespected(t *testing.T) {
	c := newE2EClient(t)

	req, err := http.NewRequest(http.MethodGet, c.srv.URL+"/auth/health", nil)
	require.NoError(t, err)
	req.Header.Set("X-Request-ID", "client-supplied-id-123")

	resp, err := c.hc.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, "client-supplied-id-123", resp.Header.Get("X-Request-ID"))
}
