package tests

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"testing"
	"time"

	"AuthAPI/main/internal/auth/ratelimiter"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// NoopRateLimiter satisfies ratelimiter.RedisLimiter without a live Redis
// connection: every Check passes, every Record is a no-op. Auth-flow tests
// (service/handler/E2E) use this so they don't need Redis infrastructure
// just to exercise signup/login/refresh. The rate limiter's own behavior
// — thresholds, backoff, Lua atomicity — belongs in the ratelimiter
// package's own tests, against a real Redis, not here.
type NoopRateLimiter struct{}

func (NoopRateLimiter) CheckLogin(ctx context.Context, ip, email string) error { return nil }
func (NoopRateLimiter) RecordLoginFailure(ctx context.Context, ip, email string, notifyAttempt int64) (int, error) {
	return 0, nil
}
func (NoopRateLimiter) CheckSignup(ctx context.Context, ip string) error         { return nil }
func (NoopRateLimiter) RecordSignupAttempt(ctx context.Context, ip string) error { return nil }
func (NoopRateLimiter) CheckPasswordResetRequest(ctx context.Context, ip, email string) error {
	return nil
}
func (NoopRateLimiter) RecordPasswordResetRequest(ctx context.Context, ip, email string) error {
	return nil
}

var _ ratelimiter.RedisLimiter = NoopRateLimiter{}

func NewDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// SeedTenant inserts a minimal active tenant row directly, so fixtures don't
// depend on ConsumerRepository's provisioning path (CreateConsumerTx), which
// is covered by its own tests.
func SeedTenant(t *testing.T, db *sql.DB) (id uuid.UUID, name string) {
	t.Helper()
	return SeedTenantWithStatus(t, db, "active")
}

// SeedTenantWithStatus is SeedTenant with an explicit status ("active",
// "pending" or "suspended"), for tests that exercise TenantMiddleware's
// inactive-tenant rejection.
//
// apikey_id and allowed_origins are left NULL on purpose: fk_tenants_apikey_id
// needs an existing apikeys row, and the repo treats NULL allowed_origins as
// an empty list.
func SeedTenantWithStatus(t *testing.T, db *sql.DB, status string) (id uuid.UUID, name string) {
	t.Helper()
	id = uuid.New()
	name = "test-tenant-" + id.String()[:8]
	now := time.Now()

	_, err := db.Exec(`
		INSERT INTO tenants (
			tenant_id, tenant_name, name, url, email, status,
			public_key, created_at, updated_at
		) VALUES ($1, $2, $3, 'https://example.test', 'tenant@example.test',
		          $4, 'test-public-key', $5, $5)`,
		id, name, name, status, now,
	)
	require.NoError(t, err)
	return id, name
}

// UniqueUsername returns a username no other test will use. users.username
// has a global UNIQUE constraint (not per-tenant), so reusing a literal like
// "u" across tests sharing one database fails on the second signup.
func UniqueUsername() string {
	return "user-" + uuid.NewString()[:12]
}
