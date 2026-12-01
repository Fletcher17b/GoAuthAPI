package authtests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"AuthAPI/main/internal/auth"
	"AuthAPI/main/internal/auth/app"
	"AuthAPI/main/internal/auth/mail"
	"AuthAPI/main/internal/auth/ratelimiter"
	"AuthAPI/main/internal/auth/repos/refresh"
	"AuthAPI/main/internal/auth/repos/tenants"
	"AuthAPI/main/internal/config"
	"AuthAPI/main/internal/outbox"
	"AuthAPI/main/internal/tests"
	"AuthAPI/main/internal/users"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// hEnv is a real router (all middleware included) over the shared test
// Postgres, plus one seeded active tenant. Every /auth route except /health
// sits behind TenantMiddleware, including the JWT-protected ones, so requests
// carry that tenant's X-Tenant header by default.
type hEnv struct {
	srv      *httptest.Server
	db       *sql.DB
	tenant   string
	tenantID uuid.UUID
}

func newHandlerTestServer(t *testing.T) *hEnv {
	t.Helper()
	return newHandlerTestServerWithLimiter(t, tests.NoopRateLimiter{})
}

func newHandlerTestServerWithLimiter(t *testing.T, limiter ratelimiter.RedisLimiter) *hEnv {
	t.Helper()
	db := tests.RequirePostgres(t, testDB, dockerUnavailable)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub := &priv.PublicKey
	logger := tests.NewDiscardLogger()
	consumerRepo := tenants.NewConsumerRepo("postgres", db)
	tenantID, tenantName := tests.SeedTenant(t, db)

	a := app.App{ // #nosec G101
		UserRepo:     users.NewUserRepo("postgres", db),
		RefreshRepo:  refresh.NewPostgresRefreshRepo(db),
		EmailRepo:    mail.NewEmailVerificationRepo("postgres", db),
		ConsumerRepo: consumerRepo,
		Mailer:       &mail.SMTPMailer{},
		PrivateKey:   priv,
		PublicKey:    pub,
		TokenSecret:  testTokenSecret,
		OutboxRepo:   outbox.NewOutboxRepo("postgres", db),
		Logger:       logger,
		RedisLimiter: limiter,
	}

	r := config.InitRouter(&config.Config{}, pub, logger, consumerRepo, func(r chi.Router) {
		auth.RegisterRoutes(a, r, auth.NewService(db, "", a), db, "")
	})

	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &hEnv{srv: srv, db: db, tenant: tenantName, tenantID: tenantID}
}

// do is the request primitive. tenant and bearer may be empty to omit the
// header; body may be nil.
func (e *hEnv) do(t *testing.T, method, path, tenant, bearer string, body any) *http.Response {
	t.Helper()

	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}

	req, err := http.NewRequest(method, e.srv.URL+path, &buf)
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

	resp, err := e.srv.Client().Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (e *hEnv) post(t *testing.T, path string, body any) *http.Response {
	t.Helper()
	return e.do(t, http.MethodPost, path, e.tenant, "", body)
}

func (e *hEnv) postAs(t *testing.T, tenant, path string, body any) *http.Response {
	t.Helper()
	return e.do(t, http.MethodPost, path, tenant, "", body)
}

func (e *hEnv) postAuthed(t *testing.T, path, bearer string, body any) *http.Response {
	t.Helper()
	return e.do(t, http.MethodPost, path, e.tenant, bearer, body)
}

func (e *hEnv) get(t *testing.T, path, bearer string) *http.Response {
	t.Helper()
	return e.do(t, http.MethodGet, path, e.tenant, bearer, nil)
}

func (e *hEnv) getAs(t *testing.T, tenant, path, bearer string) *http.Response {
	t.Helper()
	return e.do(t, http.MethodGet, path, tenant, bearer, nil)
}

// postRaw sends a literal body, for malformed-JSON cases.
func (e *hEnv) postRaw(t *testing.T, path, raw string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+path, bytes.NewBufferString(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(auth.TenantHeader, e.tenant)
	resp, err := e.srv.Client().Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	var out T
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return out
}

func (e *hEnv) seedOtherTenant(t *testing.T) string {
	t.Helper()
	_, name := tests.SeedTenant(t, e.db)
	return name
}

func signupBody(email, password string) map[string]string {
	return map[string]string{"email": email, "username": tests.UniqueUsername(), "password": password}
}

func (e *hEnv) signup(t *testing.T) (email string, resp auth.SignupResponseRefactor) {
	t.Helper()
	email = uniqueEmail(t)
	r := e.post(t, "/auth/signup", signupBody(email, testPassword))
	require.Equal(t, http.StatusCreated, r.StatusCode)
	return email, decode[auth.SignupResponseRefactor](t, r)
}

func (e *hEnv) loginAndGetTokens(t *testing.T) (email string, login auth.LoginResponse) {
	t.Helper()
	email, _ = e.signup(t)
	r := e.post(t, "/auth/login", map[string]string{"email": email, "password": testPassword})
	require.Equal(t, http.StatusOK, r.StatusCode)
	return email, decode[auth.LoginResponse](t, r)
}

// --- Signup ---------------------------------------------------------------

func TestHandler_Signup_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	email := uniqueEmail(t)

	resp := e.post(t, "/auth/signup", signupBody(email, testPassword))
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/json")

	body := decode[auth.SignupResponseRefactor](t, resp)
	require.NotEmpty(t, body.UserToken.AccessToken)
	require.NotEmpty(t, body.UserToken.RefreshToken)
	require.Equal(t, "bearer", body.UserToken.TokenType)
	require.Equal(t, email, body.UserInfo.Email)
	require.False(t, body.UserInfo.Verified)
}

func TestHandler_Signup_InvalidEmail(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.post(t, "/auth/signup", signupBody("not-an-email", testPassword))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, auth.ErrInvalidEmail.Error(), decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_Signup_ShortPassword(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.post(t, "/auth/signup", signupBody(uniqueEmail(t), "ab"))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, auth.ErrShortPassword.Error(), decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_Signup_PasswordLengthBoundary(t *testing.T) {
	e := newHandlerTestServer(t)

	// validatePassword rejects len <= 9, so 9 characters fail and 10 pass.
	nine := e.post(t, "/auth/signup", signupBody(uniqueEmail(t), "123456789"))
	require.Equal(t, http.StatusBadRequest, nine.StatusCode)

	ten := e.post(t, "/auth/signup", signupBody(uniqueEmail(t), "1234567890"))
	require.Equal(t, http.StatusCreated, ten.StatusCode)
}

func TestHandler_Signup_DuplicateEmail(t *testing.T) {
	e := newHandlerTestServer(t)
	email := uniqueEmail(t)

	require.Equal(t, http.StatusCreated, e.post(t, "/auth/signup", signupBody(email, testPassword)).StatusCode)

	dup := e.post(t, "/auth/signup", signupBody(email, testPassword))
	// Duplicates deliberately surface as the generic credentials error so the
	// endpoint can't be used to probe which emails are registered.
	require.Equal(t, http.StatusUnauthorized, dup.StatusCode)
	require.Equal(t, "invalid credentials", decode[auth.ErrorResponse](t, dup).Error)
}

func TestHandler_Signup_MalformedJSON(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.postRaw(t, "/auth/signup", "{not json")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Signup_UnknownFieldsRejected(t *testing.T) {
	e := newHandlerTestServer(t)
	body := signupBody(uniqueEmail(t), testPassword)
	body["is_admin"] = "true"

	resp := e.post(t, "/auth/signup", body)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Signup_RateLimited(t *testing.T) {
	e := newHandlerTestServerWithLimiter(t, limiterRejecting{signup: true})

	resp := e.post(t, "/auth/signup", signupBody(uniqueEmail(t), testPassword))
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
}

// --- Tenant header (applies to every non-health route) -----------------------

func TestHandler_MissingTenantHeader_BadRequest(t *testing.T) {
	e := newHandlerTestServer(t)

	for _, path := range []string{"/auth/signup", "/auth/login", "/auth/refresh", "/auth/logout"} {
		resp := e.postAs(t, "", path, map[string]string{})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path)
	}
}

/*
Deprecated, handler does not manage Consumer lookup, middleware job or service job
func TestHandler_UnknownTenant_Forbidden(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.postAs(t, "no-such-tenant-"+uuid.NewString()[:8], "/auth/login",
		map[string]string{"email": uniqueEmail(t), "password": testPassword})
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
} */

func TestHandler_InactiveTenant_Forbidden(t *testing.T) {
	e := newHandlerTestServer(t)

	for _, status := range []string{"suspended", "pending"} {
		_, name := tests.SeedTenantWithStatus(t, e.db, status)
		resp := e.postAs(t, name, "/auth/signup", signupBody(uniqueEmail(t), testPassword))
		require.Equal(t, http.StatusForbidden, resp.StatusCode, status)
	}
}

// --- Login ------------------------------------------------------------

func TestHandler_Login_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	resp := e.post(t, "/auth/login", map[string]string{"email": email, "password": testPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	login := decode[auth.LoginResponse](t, resp)
	require.NotEmpty(t, login.AccessToken)
	require.NotEmpty(t, login.RefreshToken)
	require.NotEmpty(t, login.ClientID)
}

func TestHandler_Login_WrongPassword(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	resp := e.post(t, "/auth/login", map[string]string{"email": email, "password": "wrong12345"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, "invalid credentials", decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_Login_UnknownEmail_IndistinguishableFromWrongPassword(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	wrong := e.post(t, "/auth/login", map[string]string{"email": email, "password": "wrong12345"})
	unknown := e.post(t, "/auth/login", map[string]string{"email": uniqueEmail(t), "password": "wrong12345"})

	require.Equal(t, wrong.StatusCode, unknown.StatusCode)
	require.Equal(t, decode[auth.ErrorResponse](t, wrong).Error, decode[auth.ErrorResponse](t, unknown).Error)
}

func TestHandler_Login_ShortPassword_BadRequest(t *testing.T) {
	e := newHandlerTestServer(t)

	// Fails request validation before any credential lookup happens.
	resp := e.post(t, "/auth/login", map[string]string{"email": uniqueEmail(t), "password": "short"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Login_InvalidEmail_BadRequest(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/login", map[string]string{"email": "nope", "password": testPassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Login_UnknownFieldsRejected(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.post(t, "/auth/login", map[string]string{
		"email": uniqueEmail(t), "password": testPassword, "remember_me": "true",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Login_UserOfOtherTenant_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	resp := e.postAs(t, e.seedOtherTenant(t), "/auth/login", map[string]string{"email": email, "password": testPassword})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_Login_RateLimited(t *testing.T) {
	e := newHandlerTestServerWithLimiter(t, limiterRejecting{login: true})

	resp := e.post(t, "/auth/login", map[string]string{"email": uniqueEmail(t), "password": testPassword})
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.NotEmpty(t, decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_Login_RateLimitOnLoginDoesNotBlockSignup(t *testing.T) {
	e := newHandlerTestServerWithLimiter(t, limiterRejecting{login: true})

	resp := e.post(t, "/auth/signup", signupBody(uniqueEmail(t), testPassword))
	require.Equal(t, http.StatusCreated, resp.StatusCode)
}

// --- Refresh ------------------------------------------------------------

func TestHandler_Refresh_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	refreshed := decode[auth.RefreshResponse](t, resp)
	require.NotEqual(t, login.RefreshToken, refreshed.RefreshToken)
	require.NotEmpty(t, refreshed.AccessToken)

	expiresAt, err := time.Parse(time.RFC3339, refreshed.RefreshExpiresAt)
	require.NoError(t, err)
	require.True(t, expiresAt.After(time.Now()))

	// The new access token authenticates.
	require.Equal(t, http.StatusOK, e.get(t, "/auth/me", refreshed.AccessToken).StatusCode)
}

func TestHandler_Refresh_ReuseDetected(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	require.Equal(t, http.StatusOK,
		e.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken}).StatusCode)

	reuse := e.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, reuse.StatusCode)
	require.Equal(t, "refresh token reuse detected", decode[auth.ErrorResponse](t, reuse).Error)
}

func TestHandler_Refresh_MissingToken(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.post(t, "/auth/refresh", map[string]string{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, "refresh token required", decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_Refresh_MalformedJSON(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.postRaw(t, "/auth/refresh", "{not json")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Refresh_UnknownToken(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.post(t, "/auth/refresh", map[string]string{"refresh_token": "definitely-not-a-token"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_Refresh_TokenOfOtherTenant_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.postAs(t, e.seedOtherTenant(t), "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// --- Logout -------------------------------------------------------------

func TestHandler_Logout_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.post(t, "/auth/logout", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	after := e.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, after.StatusCode)
}

func TestHandler_Logout_UnknownToken(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.post(t, "/auth/logout", map[string]string{"refresh_token": "definitely-not-a-token"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_Logout_MalformedJSON(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.postRaw(t, "/auth/logout", "{not json")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// --- Me / RevokeAll (JWT-protected, and tenant-scoped) ------------------------
//
// These sit behind TenantMiddleware *and* JWTMiddleware: the request needs the
// X-Tenant header, and the token's tenant claim must match it.

func TestHandler_Me_ValidToken_ReturnsUserInfo(t *testing.T) {
	e := newHandlerTestServer(t)
	email, signup := e.signup(t)
	login := decode[auth.LoginResponse](t, e.post(t, "/auth/login", map[string]string{"email": email, "password": testPassword}))

	resp := e.get(t, "/auth/me", login.AccessToken)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	me := decode[map[string]string](t, resp)
	require.Equal(t, email, me["email"])
	require.Equal(t, signup.UserInfo.UserID.String(), me["user_id"])
}

func TestHandler_Me_SignupTokenWorks(t *testing.T) {
	e := newHandlerTestServer(t)
	_, signup := e.signup(t)

	resp := e.get(t, "/auth/me", signup.UserToken.AccessToken)
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestHandler_Me_NoToken_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.get(t, "/auth/me", "")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_Me_InvalidToken_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	resp := e.get(t, "/auth/me", "not-a-real-token")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_Me_MissingTenantHeader_BadRequest(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.getAs(t, "", "/auth/me", login.AccessToken)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_Me_TokenFromOtherTenant_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.getAs(t, e.seedOtherTenant(t), "/auth/me", login.AccessToken)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_RevokeAll_Success_EndsSessions(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.postAuthed(t, "/auth/revoke-all", login.AccessToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	after := e.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusUnauthorized, after.StatusCode)
}

func TestHandler_RevokeAll_NoToken_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	// Tenant header present, so the request reaches JWTMiddleware.
	resp := e.postAuthed(t, "/auth/revoke-all", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestHandler_RevokeAll_MissingTenantHeader_BadRequest(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.do(t, http.MethodPost, "/auth/revoke-all", "", login.AccessToken, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_RevokeAll_TokenFromOtherTenant_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.do(t, http.MethodPost, "/auth/revoke-all", e.seedOtherTenant(t), login.AccessToken, nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// A rejected cross-tenant call must not have touched the real session.
	ok := e.post(t, "/auth/refresh", map[string]string{"refresh_token": login.RefreshToken})
	require.Equal(t, http.StatusOK, ok.StatusCode)
}

// --- Change password (JWT-protected) -----------------------------------------

func changePasswordBody(email, old, newPw, confirm string) map[string]string {
	return map[string]string{
		"email": email, "old_password": old, "new_password": newPw, "new_confirm": confirm,
	}
}

func TestHandler_ChangePassword_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	email, login := e.loginAndGetTokens(t)

	resp := e.postAuthed(t, "/auth/password-change", login.AccessToken,
		changePasswordBody(email, testPassword, newPassword, newPassword))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	old := e.post(t, "/auth/login", map[string]string{"email": email, "password": testPassword})
	require.Equal(t, http.StatusUnauthorized, old.StatusCode)

	fresh := e.post(t, "/auth/login", map[string]string{"email": email, "password": newPassword})
	require.Equal(t, http.StatusOK, fresh.StatusCode)
}

func TestHandler_ChangePassword_ConfirmationMismatch(t *testing.T) {
	e := newHandlerTestServer(t)
	email, login := e.loginAndGetTokens(t)

	resp := e.postAuthed(t, "/auth/password-change", login.AccessToken,
		changePasswordBody(email, testPassword, newPassword, "something-else-1"))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, auth.ErrPasswordsNotMatch.Error(), decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_ChangePassword_UnchangedPassword(t *testing.T) {
	e := newHandlerTestServer(t)
	email, login := e.loginAndGetTokens(t)

	resp := e.postAuthed(t, "/auth/password-change", login.AccessToken,
		changePasswordBody(email, testPassword, testPassword, testPassword))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, auth.ErrUnchangedPassword.Error(), decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_ChangePassword_InvalidEmail(t *testing.T) {
	e := newHandlerTestServer(t)
	_, login := e.loginAndGetTokens(t)

	resp := e.postAuthed(t, "/auth/password-change", login.AccessToken,
		changePasswordBody("nope", testPassword, newPassword, newPassword))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ChangePassword_WrongOldPassword(t *testing.T) {
	e := newHandlerTestServer(t)
	email, login := e.loginAndGetTokens(t)

	resp := e.postAuthed(t, "/auth/password-change", login.AccessToken,
		changePasswordBody(email, "not-the-password", newPassword, newPassword))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	stillWorks := e.post(t, "/auth/login", map[string]string{"email": email, "password": testPassword})
	require.Equal(t, http.StatusOK, stillWorks.StatusCode)
}

func TestHandler_ChangePassword_UnknownFieldsRejected(t *testing.T) {
	e := newHandlerTestServer(t)
	email, login := e.loginAndGetTokens(t)

	body := changePasswordBody(email, testPassword, newPassword, newPassword)
	body["force"] = "true"
	resp := e.postAuthed(t, "/auth/password-change", login.AccessToken, body)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ChangePassword_NoToken_Unauthorized(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	resp := e.postAuthed(t, "/auth/password-change", "",
		changePasswordBody(email, testPassword, newPassword, newPassword))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// --- Password reset ---------------------------------------------------------

func TestHandler_RequestPasswordReset_InvalidEmail(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.do(t, http.MethodGet, "/auth/send-resetemail", e.tenant, "", map[string]string{"email": "nope"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_RequestPasswordReset_UnknownFieldsRejected(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.do(t, http.MethodGet, "/auth/send-resetemail", e.tenant, "",
		map[string]string{"email": uniqueEmail(t), "extra": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_RequestPasswordReset_UnknownEmail_StillOK(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.do(t, http.MethodGet, "/auth/send-resetemail", e.tenant, "", map[string]string{"email": uniqueEmail(t)})
	require.Equal(t, http.StatusOK, resp.StatusCode, "must not reveal whether the account exists")
}

func TestHandler_RequestPasswordReset_KnownEmail_CreatesToken(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	resp := e.do(t, http.MethodGet, "/auth/send-resetemail", e.tenant, "", map[string]string{"email": email})
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var count int
	require.NoError(t, e.db.QueryRow(
		`SELECT COUNT(*) FROM password_reset_tokens prt
		 JOIN users u ON u.user_id = prt.user_id
		 WHERE u.email = $1 AND prt.tenant_id = $2`, email, e.tenantID,
	).Scan(&count))
	require.Equal(t, 1, count)
}

func TestHandler_RequestPasswordReset_RateLimited(t *testing.T) {
	e := newHandlerTestServerWithLimiter(t, limiterRejecting{reset: true})

	resp := e.do(t, http.MethodGet, "/auth/send-resetemail", e.tenant, "", map[string]string{"email": uniqueEmail(t)})
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
}

func (e *hEnv) plantResetToken(t *testing.T, userID uuid.UUID, expiresIn time.Duration) string {
	t.Helper()
	plain, model, err := auth.GeneratePasswordResetToken(userID, e.tenantID, testTokenSecret)
	require.NoError(t, err)

	_, err = e.db.Exec(`
		INSERT INTO password_reset_tokens (token_id, user_id, tenant_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		model.ID, model.UserID, model.TenantID, model.TokenHash, time.Now().Add(expiresIn), time.Now(),
	)
	require.NoError(t, err)
	return plain
}

func TestHandler_ResetPassword_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	email, signup := e.signup(t)
	token := e.plantResetToken(t, signup.UserInfo.UserID, time.Hour)

	resp := e.post(t, "/auth/reset-password?t="+token, map[string]string{"new_password": newPassword})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	login := e.post(t, "/auth/login", map[string]string{"email": email, "password": newPassword})
	require.Equal(t, http.StatusOK, login.StatusCode)
}

func TestHandler_ResetPassword_MissingToken(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/reset-password", map[string]string{"new_password": newPassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, "reset token is required", decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_ResetPassword_MissingNewPassword(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/reset-password?t=whatever", map[string]string{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, "new_password is required", decode[auth.ErrorResponse](t, resp).Error)
}

func TestHandler_ResetPassword_InvalidToken(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/reset-password?t=definitely-not-a-token", map[string]string{"new_password": newPassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ResetPassword_ExpiredToken(t *testing.T) {
	e := newHandlerTestServer(t)
	_, signup := e.signup(t)
	token := e.plantResetToken(t, signup.UserInfo.UserID, -time.Minute)

	resp := e.post(t, "/auth/reset-password?t="+token, map[string]string{"new_password": newPassword})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ResetPassword_UnknownFieldsRejected(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/reset-password?t=whatever", map[string]string{"new_password": newPassword, "extra": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// --- Email verification ----------------------------------------------------

func TestHandler_VerifyEmail_Success(t *testing.T) {
	e := newHandlerTestServer(t)
	_, signup := e.signup(t)

	plain, model, err := auth.GenerateEmailVerificationToken(signup.UserInfo.UserID, testTokenSecret)
	require.NoError(t, err)
	_, err = e.db.Exec(`
		INSERT INTO email_verification_tokens (token_id, user_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		model.ID, model.UserID, model.TokenHash, model.ExpiresAt, model.CreatedAt,
	)
	require.NoError(t, err)

	resp := e.get(t, "/auth/verify-email?t="+plain, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var verified bool
	require.NoError(t, e.db.QueryRow(
		`SELECT email_verified FROM users WHERE user_id = $1`, signup.UserInfo.UserID,
	).Scan(&verified))
	require.True(t, verified)
}

func TestHandler_VerifyEmail_InvalidToken(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.get(t, "/auth/verify-email?t=definitely-not-a-token", "")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_VerifyEmail_MissingToken_IsClientError(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.get(t, "/auth/verify-email", "")
	require.GreaterOrEqual(t, resp.StatusCode, 400)
	require.Less(t, resp.StatusCode, 500, "a missing token is the caller's mistake, not a server fault")
}

func TestHandler_ResendVerification_UnknownEmail_StillNoContent(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/resend-verification", map[string]string{"email": uniqueEmail(t)})
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "must not reveal whether the account exists")
}

func TestHandler_ResendVerification_UnverifiedUser_NoContent(t *testing.T) {
	e := newHandlerTestServer(t)
	email, _ := e.signup(t)

	resp := e.post(t, "/auth/resend-verification", map[string]string{"email": email})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestHandler_ResendVerification_MissingEmail(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/resend-verification", map[string]string{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ResendVerification_MalformedJSON(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.postRaw(t, "/auth/resend-verification", "{not json")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// --- Consumer signup (master tenant only) ------------------------------------
//
// Only the guard clauses are covered: the success path requires the "internal"
// master tenant plus the provisioning pipeline, and is exercised where
// ConsumerSignup itself is tested.

func consumerSignupBody(email, company string) map[string]string {
	return map[string]string{
		"company_name": company, "tenant_slug": "acme-" + uuid.NewString()[:6],
		"url": "https://acme.example.test", "email": email,
	}
}

func TestHandler_ConsumerSignup_InvalidEmail(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/consumer/signup", consumerSignupBody("nope", "Acme"))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ConsumerSignup_EmptyCompanyName(t *testing.T) {
	e := newHandlerTestServer(t)

	resp := e.post(t, "/auth/consumer/signup", consumerSignupBody(uniqueEmail(t), ""))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandler_ConsumerSignup_NonMasterTenant_Rejected(t *testing.T) {
	e := newHandlerTestServer(t)

	// The seeded tenant is not the "internal" master tenant, so it may not
	// provision new consumers.
	resp := e.post(t, "/auth/consumer/signup", consumerSignupBody(uniqueEmail(t), "Acme"))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, "Invalid Tenant", decode[auth.ErrorResponse](t, resp).Error)
}

// --- Health ---------------------------------------------------------------

func TestHandler_Health_ReturnsOK(t *testing.T) {
	e := newHandlerTestServer(t)

	// No tenant header: /health is outside TenantMiddleware.
	resp := e.getAs(t, "", "/auth/health", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", decode[map[string]string](t, resp)["status"])
}

// --- test doubles ------------------------------------------------------------

// limiterRejecting passes every check except the ones switched on, which fail
// with the limiter's rate-limited error exactly as the Redis-backed limiter
// does once a threshold is crossed.
type limiterRejecting struct {
	tests.NoopRateLimiter
	login, signup, reset bool
}

func (l limiterRejecting) CheckLogin(context.Context, string, string) error {
	if l.login {
		return ratelimiter.ErrRateLimited
	}
	return nil
}

func (l limiterRejecting) CheckSignup(context.Context, string) error {
	if l.signup {
		return ratelimiter.ErrRateLimited
	}
	return nil
}

func (l limiterRejecting) CheckPasswordResetRequest(context.Context, string, string) error {
	if l.reset {
		return ratelimiter.ErrRateLimited
	}
	return nil
}
