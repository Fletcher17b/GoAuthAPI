package authtests

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"AuthAPI/main/internal/auth"
	"AuthAPI/main/internal/auth/app"
	"AuthAPI/main/internal/auth/mail"
	"AuthAPI/main/internal/auth/repos/refresh"
	"AuthAPI/main/internal/auth/repos/tenants"
	"AuthAPI/main/internal/models"
	"AuthAPI/main/internal/outbox"
	"AuthAPI/main/internal/tests"
	"AuthAPI/main/internal/users"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// testDB/dockerUnavailable are package-level so every test in this package
// shares one Postgres testcontainer for the whole run, matching the pattern
// in internal/users, internal/outbox, internal/auth/repos/refresh.
var (
	testDB            *sql.DB
	dockerUnavailable string
)

const (
	testTokenSecret = "test"
	testPassword    = "password123" // validatePassword requires more than 9 chars
	newPassword     = "brand-new-pass-1"
)

func TestMain(m *testing.M) {
	var teardown func()
	testDB, dockerUnavailable, teardown = tests.SetupTestDB()
	code := m.Run()
	teardown()
	os.Exit(code)
}

type fakeMailer struct {
	mu   sync.Mutex //nolint:unused
	sent chan struct {
		to    string
		token string
	}
}

func NewFakeMailer() fakeMailer {
	return fakeMailer{
		sent: make(chan struct {
			to    string
			token string
		}, 8),
	}
}

func (f *fakeMailer) SendVerificationEmail(to string, token string) error {
	f.sent <- struct {
		to    string
		token string
	}{to, token}
	return nil
}

var _ mail.Mailer = (*fakeMailer)(nil)

// svcEnv bundles a Service wired against the shared test Postgres with one
// seeded tenant. ctx already carries that tenant, which is what
// TenantMiddleware does in production: every Service method that calls
// auth.TenantFromContext(ctx) is satisfied by passing ctx straight through.
type svcEnv struct {
	svc          *auth.Service
	db           *sql.DB
	mailer       *fakeMailer
	ctx          context.Context
	tenant       *models.Tenant
	pub          *rsa.PublicKey
	consumerRepo tenants.ConsumerRepository
}

func newServiceTestSetup(t *testing.T) *svcEnv {
	t.Helper()

	db := tests.RequirePostgres(t, testDB, dockerUnavailable)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	consumerRepo := tenants.NewConsumerRepo("postgres", db)
	_, tenantName := tests.SeedTenant(t, db)
	tenant, err := consumerRepo.FindByTenantName(context.Background(), tenantName)
	require.NoError(t, err)
	require.NotNil(t, tenant)

	temp := NewFakeMailer()

	a := app.App{ // #nosec G101
		UserRepo:     users.NewUserRepo("postgres", db),
		RefreshRepo:  refresh.NewPostgresRefreshRepo(db),
		EmailRepo:    mail.NewEmailVerificationRepo("postgres", db),
		ConsumerRepo: consumerRepo,
		Mailer:       &mail.SMTPMailer{},
		PrivateKey:   priv,
		PublicKey:    &priv.PublicKey,
		TokenSecret:  testTokenSecret,
		OutboxRepo:   outbox.NewOutboxRepo("postgres", db),
		Logger:       slog.Default(),
		// Login failures call RecordLoginFailure on this. The old zero-value
		// ratelimiter.RedisClient{} had a nil redis client and panicked on
		// the first wrong password; the limiter's own behavior is tested
		// against a real Redis in the ratelimiter package.
		RedisLimiter: tests.NoopRateLimiter{},
	}

	return &svcEnv{
		svc:          auth.NewService(db, "", a),
		db:           db,
		mailer:       &temp,
		ctx:          context.WithValue(context.Background(), auth.ContextTenant, tenant),
		tenant:       tenant,
		pub:          &priv.PublicKey,
		consumerRepo: consumerRepo,
	}
}

// otherTenantCtx seeds a second tenant and returns a context carrying it.
func (e *svcEnv) otherTenantCtx(t *testing.T) (context.Context, *models.Tenant) {
	t.Helper()
	_, name := tests.SeedTenant(t, e.db)
	other, err := e.consumerRepo.FindByTenantName(context.Background(), name)
	require.NoError(t, err)
	require.NotNil(t, other)
	return context.WithValue(context.Background(), auth.ContextTenant, other), other
}

// signup registers a fresh user in env's tenant and returns the email and the
// signup response.
func (e *svcEnv) signup(t *testing.T) (string, *auth.SignupResponseRefactor) {
	t.Helper()
	email := uniqueEmail(t)
	resp, err := e.svc.SignupService(e.ctx, email, tests.UniqueUsername(), testPassword, e.tenant.ID)
	require.NoError(t, err)
	return email, resp
}

// signupAndLogin returns the email and a real login session's refresh token.
func (e *svcEnv) signupAndLogin(t *testing.T) (email, access, refreshToken string) {
	t.Helper()
	email, _ = e.signup(t)
	access, refreshToken, _, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)
	return email, access, refreshToken
}

func (e *svcEnv) userID(t *testing.T, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	require.NoError(t, e.db.QueryRow(
		`SELECT user_id FROM users WHERE email = $1 AND tenant_id = $2`, email, e.tenant.ID,
	).Scan(&id))
	return id
}

// plantResetToken inserts a password-reset token directly. The plaintext only
// ever leaves the service inside an outbox email, so tests cannot read it
// back from RequestResetPassword.
func (e *svcEnv) plantResetToken(t *testing.T, userID uuid.UUID, expiresIn time.Duration) string {
	t.Helper()
	plain, model, err := auth.GeneratePasswordResetToken(userID, e.tenant.ID, testTokenSecret)
	require.NoError(t, err)

	_, err = e.db.Exec(`
		INSERT INTO password_reset_tokens (token_id, user_id, tenant_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		model.ID, model.UserID, model.TenantID, model.TokenHash, time.Now().Add(expiresIn), time.Now(),
	)
	require.NoError(t, err)
	return plain
}

func (e *svcEnv) plantVerificationToken(t *testing.T, userID uuid.UUID, expiresIn time.Duration) string {
	t.Helper()
	plain, model, err := auth.GenerateEmailVerificationToken(userID, testTokenSecret)
	require.NoError(t, err)

	_, err = e.db.Exec(`
		INSERT INTO email_verification_tokens (token_id, user_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		model.ID, model.UserID, model.TokenHash, time.Now().Add(expiresIn), time.Now(),
	)
	require.NoError(t, err)
	return plain
}

func uniqueEmail(t *testing.T) string {
	t.Helper()
	return "svc-test-" + uuid.NewString() + "@example.com"
}

// --- Signup -----------------------------------------------------------

func TestService_SignupService_Success(t *testing.T) {
	e := newServiceTestSetup(t)

	email := uniqueEmail(t)
	resp, err := e.svc.SignupService(e.ctx, email, tests.UniqueUsername(), testPassword, e.tenant.ID)
	require.NoError(t, err)
	require.NotEmpty(t, resp.UserToken.AccessToken)
	require.NotEmpty(t, resp.UserToken.RefreshToken)
	require.Equal(t, "bearer", resp.UserToken.TokenType)
	require.Equal(t, email, resp.UserInfo.Email)
	require.False(t, resp.UserInfo.Verified)

	var count int
	require.NoError(t, e.db.QueryRow(`SELECT COUNT(*) FROM users WHERE email = $1`, email).Scan(&count))
	require.Equal(t, 1, count)

	var outboxCount int
	require.NoError(t, e.db.QueryRow(
		`SELECT COUNT(*) FROM outbox_events WHERE event_type = 'user.created'`,
	).Scan(&outboxCount))
	require.GreaterOrEqual(t, outboxCount, 1)
}

func TestService_SignupService_StoresUserInSignupTenantUnverifiedAndInactive(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	var (
		tenantID uuid.UUID
		active   bool
		verified bool
		hash     sql.NullString
	)
	require.NoError(t, e.db.QueryRow(
		`SELECT tenant_id, is_active, email_verified, password_hash FROM users WHERE email = $1`, email,
	).Scan(&tenantID, &active, &verified, &hash))

	require.Equal(t, e.tenant.ID, tenantID)
	require.False(t, active, "accounts start inactive until the email is verified")
	require.False(t, verified)
	require.True(t, hash.Valid)
	require.NotContains(t, hash.String, testPassword, "the plaintext password must never be stored")
}

func TestService_SignupService_AccessTokenCarriesTenant(t *testing.T) {
	e := newServiceTestSetup(t)
	_, resp := e.signup(t)

	claims, err := auth.ParseAccessToken(resp.UserToken.AccessToken, e.pub)
	require.NoError(t, err)
	require.Equal(t, e.tenant.ID, claims.ConsumerID)
	require.Equal(t, resp.UserInfo.UserID, claims.UserID)
}

func TestService_SignupService_DuplicateEmail_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email := uniqueEmail(t)

	_, err := e.svc.SignupService(e.ctx, email, tests.UniqueUsername(), testPassword, e.tenant.ID)
	require.NoError(t, err)

	_, err = e.svc.SignupService(e.ctx, email, tests.UniqueUsername(), testPassword, e.tenant.ID)
	require.ErrorIs(t, err, auth.ErrEmailAlreadyExists)
}

/*
Deprecated, username is repeatable, emal is not
func TestService_SignupService_DuplicateUsername_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	username := tests.UniqueUsername()

	_, err := e.svc.SignupService(e.ctx, uniqueEmail(t), username, testPassword, e.tenant.ID)
	require.NoError(t, err)

	// users.username is globally unique, not per tenant.
	_, err = e.svc.SignupService(e.ctx, uniqueEmail(t), username, testPassword, e.tenant.ID)
	require.Error(t, err)
} */

func TestService_SignupService_SameEmailInDifferentTenant_Succeeds(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	otherCtx, other := e.otherTenantCtx(t)
	_, err := e.svc.SignupService(otherCtx, email, tests.UniqueUsername(), testPassword, other.ID)
	require.NoError(t, err, "uniqueness is per (tenant, email)")
}

func TestService_SignupService_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	_, err := e.svc.SignupService(context.Background(), uniqueEmail(t), tests.UniqueUsername(), testPassword, e.tenant.ID)
	require.Error(t, err, "SignupService reads the tenant from context separately from the uuid param; a bare context should fail, not silently use the param")
}

// --- Login --------------------------------------------------------------

func TestService_Login_Success(t *testing.T) {
	e := newServiceTestSetup(t)
	email, signup := e.signup(t)

	access, refreshToken, clientID, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)
	require.NotEmpty(t, access)
	require.NotEmpty(t, refreshToken)
	require.NotEmpty(t, clientID)

	claims, err := auth.ParseAccessToken(access, e.pub)
	require.NoError(t, err)
	require.Equal(t, signup.UserInfo.UserID, claims.UserID)
	require.Equal(t, email, claims.Email)
	require.Equal(t, e.tenant.ID, claims.ConsumerID)
}

func TestService_Login_WrongPassword_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	_, _, _, err := e.svc.Login(e.ctx, email, "wrong-password", "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)
}

func TestService_Login_UnknownEmail_FailsSameAsWrongPassword(t *testing.T) {
	e := newServiceTestSetup(t)

	_, _, _, err := e.svc.Login(e.ctx, uniqueEmail(t), "whatever", "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials,
		"unknown account and wrong password must be indistinguishable to the caller")
}

func TestService_Login_UserFromOtherTenant_FailsSameAsUnknown(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	otherCtx, _ := e.otherTenantCtx(t)
	_, _, _, err := e.svc.Login(otherCtx, email, testPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)
}

func TestService_Login_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	_, _, _, err := e.svc.Login(context.Background(), email, testPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrTenantNotFound)
}

func TestService_Login_LockedUser_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	_, err := e.db.Exec(`UPDATE users SET locked_at = NOW() WHERE email = $1 AND tenant_id = $2`, email, e.tenant.ID)
	require.NoError(t, err)

	_, _, _, err = e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrUserLockedout)
}

func TestService_Login_LockedUser_WrongPassword_DoesNotRevealLock(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	_, err := e.db.Exec(`UPDATE users SET locked_at = NOW() WHERE email = $1 AND tenant_id = $2`, email, e.tenant.ID)
	require.NoError(t, err)

	// The password is checked before the lock, so an attacker guessing
	// passwords learns nothing about the lock state.
	_, _, _, err = e.svc.Login(e.ctx, email, "wrong-password", "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)
}

func TestService_Login_PersistsRefreshTokenScopedToTenant(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	_, _, clientID, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)

	var count int
	require.NoError(t, e.db.QueryRow(
		`SELECT COUNT(*) FROM refresh_tokens WHERE client_id = $1 AND tenant_id = $2 AND revoked_at IS NULL`,
		clientID, e.tenant.ID,
	).Scan(&count))
	require.Equal(t, 1, count)
}

// --- Refresh --------------------------------------------------------------

func TestService_Refresh_RotatesToken(t *testing.T) {
	e := newServiceTestSetup(t)
	_, _, refreshToken := e.signupAndLogin(t)

	newAccess, newRefresh, expiresAt, err := e.svc.Refresh(e.ctx, refreshToken)
	require.NoError(t, err)
	require.NotEmpty(t, newAccess)
	require.NotEqual(t, refreshToken, newRefresh)
	require.True(t, expiresAt.After(time.Now()))

	claims, err := auth.ParseAccessToken(newAccess, e.pub)
	require.NoError(t, err)
	require.Equal(t, e.tenant.ID, claims.ConsumerID)
}

func TestService_Refresh_ReuseDetected_RevokesFamily(t *testing.T) {
	e := newServiceTestSetup(t)
	_, _, refreshToken := e.signupAndLogin(t)

	_, rotated, _, err := e.svc.Refresh(e.ctx, refreshToken)
	require.NoError(t, err)

	// Reusing the already-rotated (now stale) token must fail with the
	// reuse error specifically...
	_, _, _, err = e.svc.Refresh(e.ctx, refreshToken)
	require.ErrorIs(t, err, auth.ErrRefreshReuse)

	// ...and must have burned the whole family: even the legitimately
	// rotated child is now dead.
	_, _, _, err = e.svc.Refresh(e.ctx, rotated)
	require.Error(t, err, "reuse detection should revoke the entire family, not just the reused token")
}

func TestService_Refresh_UnknownToken_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	_, _, _, err := e.svc.Refresh(e.ctx, "definitely-not-a-token")
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestService_Refresh_TokenFromOtherTenant_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	_, _, refreshToken := e.signupAndLogin(t)

	otherCtx, _ := e.otherTenantCtx(t)
	_, _, _, err := e.svc.Refresh(otherCtx, refreshToken)
	require.ErrorIs(t, err, auth.ErrInvalidToken)

	// A foreign tenant's attempt must not burn the real owner's session.
	_, _, _, err = e.svc.Refresh(e.ctx, refreshToken)
	require.NoError(t, err)
}

func TestService_Refresh_ExpiredToken_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	_, _, refreshToken := e.signupAndLogin(t)

	_, err := e.db.Exec(`UPDATE refresh_tokens SET expires_at = NOW() - INTERVAL '1 minute' WHERE tenant_id = $1`, e.tenant.ID)
	require.NoError(t, err)

	_, _, _, err = e.svc.Refresh(e.ctx, refreshToken)
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestService_Refresh_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	_, _, refreshToken := e.signupAndLogin(t)

	_, _, _, err := e.svc.Refresh(context.Background(), refreshToken)
	require.ErrorIs(t, err, auth.ErrTenantNotFound)
}

// --- Logout / RevokeAll --------------------------------------------------

func TestService_Logout_InvalidatesRefreshToken(t *testing.T) {
	e := newServiceTestSetup(t)
	_, _, refreshToken := e.signupAndLogin(t)

	require.NoError(t, e.svc.Logout(e.ctx, refreshToken))

	_, _, _, err := e.svc.Refresh(e.ctx, refreshToken)
	require.Error(t, err)
}

func TestService_Logout_UnknownToken_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.Logout(e.ctx, "definitely-not-a-token")
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestService_Logout_OnlyEndsThatSession(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	_, first, _, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)
	_, second, _, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)

	require.NoError(t, e.svc.Logout(e.ctx, first))

	_, _, _, err = e.svc.Refresh(e.ctx, second)
	require.NoError(t, err, "logging out one session must not affect the user's other sessions")
}

func TestService_RevokeAll_KillsEverySession(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)
	userID := e.userID(t, email)

	_, first, _, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)
	_, second, _, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err)

	require.NoError(t, e.svc.RevokeAll(e.ctx, userID))

	for _, tok := range []string{first, second} {
		_, _, _, err = e.svc.Refresh(e.ctx, tok)
		require.Error(t, err)
	}
}

func TestService_RevokeAll_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.RevokeAll(context.Background(), uuid.New())
	require.ErrorIs(t, err, auth.ErrTenantNotFound)
}

// --- Change password -------------------------------------------------------

func TestService_ChangePassword_Success(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	err := e.svc.ChangePassword(e.ctx, auth.ChangePasswordRequest{
		Email: email, OldPassword: testPassword, NewPassword: newPassword, NewConfirm: newPassword,
	}, "127.0.0.1")
	require.NoError(t, err)

	_, _, _, err = e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials, "old password must stop working")

	_, _, _, err = e.svc.Login(e.ctx, email, newPassword, "127.0.0.1")
	require.NoError(t, err)
}

func TestService_ChangePassword_WrongOldPassword_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	err := e.svc.ChangePassword(e.ctx, auth.ChangePasswordRequest{
		Email: email, OldPassword: "not-the-password", NewPassword: newPassword, NewConfirm: newPassword,
	}, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)

	_, _, _, err = e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err, "a failed change must leave the password untouched")
}

func TestService_ChangePassword_UnknownEmail_FailsSameAsWrongPassword(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.ChangePassword(e.ctx, auth.ChangePasswordRequest{
		Email: uniqueEmail(t), OldPassword: testPassword, NewPassword: newPassword, NewConfirm: newPassword,
	}, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)
}

func TestService_ChangePassword_UserInOtherTenant_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	otherCtx, _ := e.otherTenantCtx(t)
	err := e.svc.ChangePassword(otherCtx, auth.ChangePasswordRequest{
		Email: email, OldPassword: testPassword, NewPassword: newPassword, NewConfirm: newPassword,
	}, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)
}

func TestService_ChangePassword_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	err := e.svc.ChangePassword(context.Background(), auth.ChangePasswordRequest{
		Email: email, OldPassword: testPassword, NewPassword: newPassword, NewConfirm: newPassword,
	}, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrTenantNotFound)
}

// --- Password reset -------------------------------------------------------

func TestService_RequestResetPassword_UnknownEmail_StillReturnsNil(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.RequestResetPassword(e.ctx, uniqueEmail(t), "127.0.0.1")
	require.NoError(t, err, "must not leak account existence through an error")
}

func TestService_RequestResetPassword_KnownEmail_CreatesResetToken(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	require.NoError(t, e.svc.RequestResetPassword(e.ctx, email, "127.0.0.1"))

	var count int
	require.NoError(t, e.db.QueryRow(
		`SELECT COUNT(*) FROM password_reset_tokens prt
		 JOIN users u ON u.user_id = prt.user_id
		 WHERE u.email = $1 AND prt.tenant_id = $2`, email, e.tenant.ID,
	).Scan(&count))
	require.GreaterOrEqual(t, count, 1)
}

func TestService_RequestResetPassword_UserInOtherTenant_CreatesNothing(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	otherCtx, _ := e.otherTenantCtx(t)
	require.NoError(t, e.svc.RequestResetPassword(otherCtx, email, "127.0.0.1"))

	var count int
	require.NoError(t, e.db.QueryRow(
		`SELECT COUNT(*) FROM password_reset_tokens prt
		 JOIN users u ON u.user_id = prt.user_id
		 WHERE u.email = $1`, email,
	).Scan(&count))
	require.Equal(t, 0, count)
}

func TestService_RequestResetPassword_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.RequestResetPassword(context.Background(), uniqueEmail(t), "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrTenantNotFound)
}

func TestService_ResetPassword_Success_ChangesPasswordAndRevokesSessions(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _, refreshToken := e.signupAndLogin(t)

	token := e.plantResetToken(t, e.userID(t, email), time.Hour)
	require.NoError(t, e.svc.ResetPassword(e.ctx, token, newPassword, "127.0.0.1"))

	_, _, _, err := e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)
	_, _, _, err = e.svc.Login(e.ctx, email, newPassword, "127.0.0.1")
	require.NoError(t, err)

	_, _, _, err = e.svc.Refresh(e.ctx, refreshToken)
	require.Error(t, err, "a password reset must end every pre-existing session")
}

func TestService_ResetPassword_TokenIsSingleUse(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	token := e.plantResetToken(t, e.userID(t, email), time.Hour)
	require.NoError(t, e.svc.ResetPassword(e.ctx, token, newPassword, "127.0.0.1"))

	err := e.svc.ResetPassword(e.ctx, token, "another-pass-22", "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestService_ResetPassword_UnknownToken_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.ResetPassword(e.ctx, "definitely-not-a-token", newPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

func TestService_ResetPassword_ExpiredToken_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	token := e.plantResetToken(t, e.userID(t, email), -time.Minute)
	err := e.svc.ResetPassword(e.ctx, token, newPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidToken)

	_, _, _, err = e.svc.Login(e.ctx, email, testPassword, "127.0.0.1")
	require.NoError(t, err, "an expired token must not change the password")
}

func TestService_ResetPassword_TokenFromOtherTenant_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)
	token := e.plantResetToken(t, e.userID(t, email), time.Hour)

	otherCtx, _ := e.otherTenantCtx(t)
	err := e.svc.ResetPassword(otherCtx, token, newPassword, "127.0.0.1")
	require.ErrorIs(t, err, auth.ErrInvalidToken)
}

// --- Email verification -----------------------------------------------------

func TestService_VerifyEmail_ActivatesUser(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	token := e.plantVerificationToken(t, e.userID(t, email), time.Hour)
	require.NoError(t, e.svc.VerifyEmail(e.ctx, token))

	var active, verified bool
	require.NoError(t, e.db.QueryRow(
		`SELECT is_active, email_verified FROM users WHERE email = $1 AND tenant_id = $2`, email, e.tenant.ID,
	).Scan(&active, &verified))
	require.True(t, active)
	require.True(t, verified)
}

func TestService_VerifyEmail_TokenIsSingleUse(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	token := e.plantVerificationToken(t, e.userID(t, email), time.Hour)
	require.NoError(t, e.svc.VerifyEmail(e.ctx, token))

	err := e.svc.VerifyEmail(e.ctx, token)
	require.ErrorIs(t, err, auth.ErrInvalidVerificationToken)
}

func TestService_VerifyEmail_UnknownOrExpiredToken_Fails(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)

	err := e.svc.VerifyEmail(e.ctx, "definitely-not-a-token")
	require.ErrorIs(t, err, auth.ErrInvalidVerificationToken)

	expired := e.plantVerificationToken(t, e.userID(t, email), -time.Minute)
	err = e.svc.VerifyEmail(e.ctx, expired)
	require.ErrorIs(t, err, auth.ErrInvalidVerificationToken)
}

func (e *svcEnv) verificationTokenHashes(t *testing.T, userID uuid.UUID) []string {
	t.Helper()
	rows, err := e.db.Query(`SELECT token_hash FROM email_verification_tokens WHERE user_id = $1`, userID)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	var hashes []string
	for rows.Next() {
		var h string
		require.NoError(t, rows.Scan(&h))
		hashes = append(hashes, h)
	}
	require.NoError(t, rows.Err())
	return hashes
}

func TestService_ResendVerification_UnknownEmail_StillReturnsNil(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.ResendVerification(e.ctx, uniqueEmail(t))
	require.NoError(t, err, "must not leak account existence through an error")
}

func TestService_ResendVerification_UnverifiedUser_ReplacesToken(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)
	userID := e.userID(t, email)

	before := e.verificationTokenHashes(t, userID)
	require.Len(t, before, 1, "signup issues one verification token")

	require.NoError(t, e.svc.ResendVerification(e.ctx, email))

	after := e.verificationTokenHashes(t, userID)
	require.Len(t, after, 1, "the previous token is invalidated, not accumulated")
	require.NotEqual(t, before[0], after[0])
}

func TestService_ResendVerification_AlreadyVerified_DoesNothing(t *testing.T) {
	e := newServiceTestSetup(t)
	email, _ := e.signup(t)
	userID := e.userID(t, email)

	require.NoError(t, e.svc.VerifyEmail(e.ctx, e.plantVerificationToken(t, userID, time.Hour)))
	before := e.verificationTokenHashes(t, userID)

	require.NoError(t, e.svc.ResendVerification(e.ctx, email))
	require.ElementsMatch(t, before, e.verificationTokenHashes(t, userID))
}

func TestService_ResendVerification_NoTenantInContext_Fails(t *testing.T) {
	e := newServiceTestSetup(t)

	err := e.svc.ResendVerification(context.Background(), uniqueEmail(t))
	require.ErrorIs(t, err, auth.ErrTenantNotFound)
}
