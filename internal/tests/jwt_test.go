package tests

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"AuthAPI/main/internal/auth"
	"AuthAPI/main/internal/crypto"
	"AuthAPI/main/internal/models"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func genTestKeyPair(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return priv, &priv.PublicKey
}

// testTenantUUID is a fixed tenant id for tests that don't need a DB row.
// It must not start with "Test": go test treats any func named Test* as a test
// and refuses to compile the package if its signature isn't func(*testing.T).
func testTenantUUID() uuid.UUID {
	return uuid.MustParse("00000000-0000-0000-0000-000000000001")
}

// --- Access tokens --------------------------------------------------------

func TestGenerateAccessToken_ParsesBackWithSameClaims(t *testing.T) {
	priv, pub := genTestKeyPair(t)

	userID := uuid.New()
	tenantID := uuid.New()
	email := "user@example.com"

	tokenStr, err := auth.GenerateAccessToken(userID, email, tenantID, priv)
	require.NoError(t, err)
	require.NotEmpty(t, tokenStr)

	claims, err := auth.ParseAccessToken(tokenStr, pub)
	require.NoError(t, err)
	require.Equal(t, userID, claims.UserID)
	require.Equal(t, email, claims.Email)
	require.Equal(t, tenantID, claims.ConsumerID, "the tenant must be carried in the token: JWTMiddleware compares it to the request's tenant")
	require.Equal(t, userID.String(), claims.Subject)
	require.Equal(t, "auth-service", claims.Issuer)
}

func TestGenerateAccessToken_SetsExpiryAroundFifteenMinutes(t *testing.T) {
	priv, pub := genTestKeyPair(t)

	tokenStr, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", testTenantUUID(), priv)
	require.NoError(t, err)

	claims, err := auth.ParseAccessToken(tokenStr, pub)
	require.NoError(t, err)
	require.NotNil(t, claims.ExpiresAt)
	require.NotNil(t, claims.IssuedAt)

	wantExpiry := time.Now().Add(15 * time.Minute)
	require.WithinDuration(t, wantExpiry, claims.ExpiresAt.Time, 5*time.Second)
}

func TestGenerateAccessToken_UsesRS256(t *testing.T) {
	priv, _ := genTestKeyPair(t)

	tokenStr, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", testTenantUUID(), priv)
	require.NoError(t, err)

	parsed, _, err := jwt.NewParser().ParseUnverified(tokenStr, &auth.Claims{})
	require.NoError(t, err)
	require.Equal(t, "RS256", parsed.Method.Alg())
}

func TestParseAccessToken_RejectsExpiredToken(t *testing.T) {
	priv, pub := genTestKeyPair(t)

	claims := auth.Claims{
		UserID:     uuid.New(),
		Email:      "user@example.com",
		ConsumerID: testTenantUUID(),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   uuid.NewString(),
			Issuer:    "auth-service",
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-30 * time.Minute)),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-15 * time.Minute)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tokenStr, err := token.SignedString(priv)
	require.NoError(t, err)

	_, err = auth.ParseAccessToken(tokenStr, pub)
	require.ErrorIs(t, err, jwt.ErrTokenExpired)
}

func TestParseAccessToken_RejectsTokenSignedWithWrongKey(t *testing.T) {
	_, pub := genTestKeyPair(t)
	otherPriv, _ := genTestKeyPair(t)

	tokenStr, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", testTenantUUID(), otherPriv)
	require.NoError(t, err)

	_, err = auth.ParseAccessToken(tokenStr, pub)
	require.Error(t, err)
}

func TestParseAccessToken_RejectsTamperedToken(t *testing.T) {
	priv, pub := genTestKeyPair(t)

	tokenStr, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", testTenantUUID(), priv)
	require.NoError(t, err)
	tampered := tamperMiddleSegment(t, tokenStr)

	_, err = auth.ParseAccessToken(tampered, pub)
	require.Error(t, err)
}

func TestParseAccessToken_RejectsGarbageInput(t *testing.T) {
	_, pub := genTestKeyPair(t)

	_, err := auth.ParseAccessToken("not-a-real-token", pub)
	require.Error(t, err)
}

func TestParseAccessToken_RejectsNonRSASignedToken(t *testing.T) {
	claims := auth.Claims{
		UserID:     uuid.New(),
		Email:      "user@example.com",
		ConsumerID: testTenantUUID(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenStr, err := token.SignedString([]byte("some-secret"))
	require.NoError(t, err)

	_, pub := genTestKeyPair(t)
	_, err = auth.ParseAccessToken(tokenStr, pub)
	require.Error(t, err)
}

func TestParseAccessToken_RejectsAlgNone(t *testing.T) {
	claims := auth.Claims{
		UserID:     uuid.New(),
		Email:      "user@example.com",
		ConsumerID: testTenantUUID(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	tokenStr, err := token.SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	_, pub := genTestKeyPair(t)
	_, err = auth.ParseAccessToken(tokenStr, pub)
	require.Error(t, err, "an unsigned token must never be accepted")
}

// --- JWTMiddleware --------------------------------------------------------
//
// JWTMiddleware runs behind TenantMiddleware, so it reads the tenant from the
// request context and requires the token's tenant claim to match it. These
// tests inject the tenant directly instead of going through a database.

type jwtMiddlewareResult struct {
	status    int
	reached   bool
	userID    string
	email     string
	haveCtxID bool
}

func runJWTMiddleware(t *testing.T, pub *rsa.PublicKey, tenant *models.Tenant, authHeader string) jwtMiddlewareResult {
	t.Helper()

	var res jwtMiddlewareResult
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res.reached = true
		res.userID, res.haveCtxID = auth.UserIDFromContext(r.Context())
		res.email, _ = auth.EmailFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if tenant != nil {
		req = req.WithContext(context.WithValue(req.Context(), auth.ContextTenant, tenant))
	}

	rec := httptest.NewRecorder()
	auth.JWTMiddleware(pub)(next).ServeHTTP(rec, req)
	res.status = rec.Code
	return res
}

func TestJWTMiddleware_ValidToken_PassesAndSetsContext(t *testing.T) {
	priv, pub := genTestKeyPair(t)
	tenant := &models.Tenant{ID: uuid.New()}
	userID := uuid.New()

	tok, err := auth.GenerateAccessToken(userID, "user@example.com", tenant.ID, priv)
	require.NoError(t, err)

	res := runJWTMiddleware(t, pub, tenant, "Bearer "+tok)
	require.Equal(t, http.StatusOK, res.status)
	require.True(t, res.reached)
	require.True(t, res.haveCtxID)
	require.Equal(t, userID.String(), res.userID)
	require.Equal(t, "user@example.com", res.email)
}

func TestJWTMiddleware_MissingAuthorizationHeader_Unauthorized(t *testing.T) {
	_, pub := genTestKeyPair(t)

	res := runJWTMiddleware(t, pub, &models.Tenant{ID: uuid.New()}, "")
	require.Equal(t, http.StatusUnauthorized, res.status)
	require.False(t, res.reached)
}

func TestJWTMiddleware_NonBearerScheme_Unauthorized(t *testing.T) {
	priv, pub := genTestKeyPair(t)
	tenant := &models.Tenant{ID: uuid.New()}

	tok, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", tenant.ID, priv)
	require.NoError(t, err)

	res := runJWTMiddleware(t, pub, tenant, "Basic "+tok)
	require.Equal(t, http.StatusUnauthorized, res.status)
	require.False(t, res.reached)
}

func TestJWTMiddleware_GarbageToken_Unauthorized(t *testing.T) {
	_, pub := genTestKeyPair(t)

	res := runJWTMiddleware(t, pub, &models.Tenant{ID: uuid.New()}, "Bearer not-a-real-token")
	require.Equal(t, http.StatusUnauthorized, res.status)
	require.False(t, res.reached)
}

func TestJWTMiddleware_WrongSigningKey_Unauthorized(t *testing.T) {
	_, pub := genTestKeyPair(t)
	otherPriv, _ := genTestKeyPair(t)
	tenant := &models.Tenant{ID: uuid.New()}

	tok, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", tenant.ID, otherPriv)
	require.NoError(t, err)

	res := runJWTMiddleware(t, pub, tenant, "Bearer "+tok)
	require.Equal(t, http.StatusUnauthorized, res.status)
	require.False(t, res.reached)
}

func TestJWTMiddleware_NonRSAToken_Unauthorized(t *testing.T) {
	_, pub := genTestKeyPair(t)
	tenant := &models.Tenant{ID: uuid.New()}

	claims := auth.Claims{
		UserID:     uuid.New(),
		Email:      "user@example.com",
		ConsumerID: tenant.ID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
		},
	}
	tokenStr, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("some-secret"))
	require.NoError(t, err)

	res := runJWTMiddleware(t, pub, tenant, "Bearer "+tokenStr)
	require.Equal(t, http.StatusUnauthorized, res.status)
	require.False(t, res.reached)
}

func TestJWTMiddleware_TokenFromDifferentTenant_Unauthorized(t *testing.T) {
	priv, pub := genTestKeyPair(t)

	tokenTenant := uuid.New()
	requestTenant := &models.Tenant{ID: uuid.New()}

	tok, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", tokenTenant, priv)
	require.NoError(t, err)

	res := runJWTMiddleware(t, pub, requestTenant, "Bearer "+tok)
	require.Equal(t, http.StatusUnauthorized, res.status,
		"a token minted for one tenant must not authenticate requests addressed to another")
	require.False(t, res.reached)
}

func TestJWTMiddleware_NoTenantInContext_Unauthorized(t *testing.T) {
	priv, pub := genTestKeyPair(t)

	tok, err := auth.GenerateAccessToken(uuid.New(), "user@example.com", uuid.New(), priv)
	require.NoError(t, err)

	res := runJWTMiddleware(t, pub, nil, "Bearer "+tok)
	require.Equal(t, http.StatusUnauthorized, res.status)
	require.False(t, res.reached)
}

// --- Refresh tokens -------------------------------------------------------

const testTokenSecret = "test-secret"

func TestGenerateRefreshToken_ReturnsDistinctPlaintextAndHash(t *testing.T) {
	userID := uuid.New()
	familyID := uuid.New()
	tenantID := uuid.New()

	plain, model, err := auth.GenerateRefreshToken(userID, familyID, uuid.Nil, tenantID, "client-1", testTokenSecret)
	require.NoError(t, err)
	require.NotEmpty(t, plain)
	require.NotNil(t, model)

	require.NotEqual(t, plain, model.TokenHash, "the stored hash must not equal the plaintext token")
	require.Equal(t, crypto.HashToken(plain, testTokenSecret), model.TokenHash,
		"the stored hash must be reproducible from the plaintext and the secret, or lookups by hash can never match")
	require.NotEqual(t, uuid.Nil, model.ID)
	require.Equal(t, userID, model.UserID)
	require.Equal(t, familyID, model.FamilyID)
	require.Equal(t, tenantID, model.TenantID)
	require.Equal(t, uuid.Nil, model.ParentToken)
	require.Equal(t, "client-1", model.ClientID)
	require.WithinDuration(t, time.Now().Add(30*24*time.Hour), model.ExpiresAt, 5*time.Second)
}

func TestGenerateRefreshToken_GeneratesUniqueTokensEachCall(t *testing.T) {
	userID := uuid.New()
	familyID := uuid.New()
	tenantID := uuid.New()

	plainA, modelA, err := auth.GenerateRefreshToken(userID, familyID, uuid.Nil, tenantID, "client-1", testTokenSecret)
	require.NoError(t, err)

	plainB, modelB, err := auth.GenerateRefreshToken(userID, familyID, uuid.Nil, tenantID, "client-1", testTokenSecret)
	require.NoError(t, err)

	require.NotEqual(t, plainA, plainB)
	require.NotEqual(t, modelA.TokenHash, modelB.TokenHash)
	require.NotEqual(t, modelA.ID, modelB.ID)
}

func TestGenerateRefreshToken_RotationKeepsFamilyAndLinksParent(t *testing.T) {
	userID := uuid.New()
	familyID := uuid.New()
	tenantID := uuid.New()

	_, parent, err := auth.GenerateRefreshToken(userID, familyID, uuid.Nil, tenantID, "client-1", testTokenSecret)
	require.NoError(t, err)

	_, child, err := auth.GenerateRefreshToken(userID, familyID, parent.ID, tenantID, "client-1", testTokenSecret)
	require.NoError(t, err)

	require.Equal(t, parent.FamilyID, child.FamilyID)
	require.Equal(t, parent.ID, child.ParentToken)
}

func TestGenerateRefreshToken_DifferentSecretsProduceDifferentHashes(t *testing.T) {
	plain, model, err := auth.GenerateRefreshToken(uuid.New(), uuid.New(), uuid.Nil, uuid.New(), "client-1", "secret-a")
	require.NoError(t, err)

	require.NotEqual(t, model.TokenHash, crypto.HashToken(plain, "secret-b"))
}

// --- Email verification & password reset tokens -----------------------------

func TestGenerateEmailVerificationToken_ReturnsDistinctPlaintextAndHash(t *testing.T) {
	userID := uuid.New()

	plain, model, err := auth.GenerateEmailVerificationToken(userID, testTokenSecret)
	require.NoError(t, err)
	require.NotEmpty(t, plain)
	require.NotNil(t, model)

	require.NotEqual(t, plain, model.TokenHash)
	require.Equal(t, crypto.HashToken(plain, testTokenSecret), model.TokenHash)
	require.Equal(t, userID, model.UserID)
	require.WithinDuration(t, time.Now().Add(24*time.Hour), model.ExpiresAt, 5*time.Second)
}

func TestGeneratePasswordResetToken_ReturnsDistinctPlaintextAndHash(t *testing.T) {
	userID := uuid.New()
	tenantID := uuid.New()

	plain, model, err := auth.GeneratePasswordResetToken(userID, tenantID, testTokenSecret)
	require.NoError(t, err)
	require.NotEmpty(t, plain)
	require.NotNil(t, model)

	require.NotEqual(t, plain, model.TokenHash)
	require.Equal(t, crypto.HashToken(plain, testTokenSecret), model.TokenHash)
	require.Equal(t, userID, model.UserID)
	require.Equal(t, tenantID, model.TenantID)
	require.WithinDuration(t, time.Now().Add(1*time.Hour), model.ExpiresAt, 5*time.Second)
}

func TestGeneratePasswordResetToken_GeneratesUniqueTokensEachCall(t *testing.T) {
	userID := uuid.New()
	tenantID := uuid.New()

	plainA, modelA, err := auth.GeneratePasswordResetToken(userID, tenantID, testTokenSecret)
	require.NoError(t, err)
	plainB, modelB, err := auth.GeneratePasswordResetToken(userID, tenantID, testTokenSecret)
	require.NoError(t, err)

	require.NotEqual(t, plainA, plainB)
	require.NotEqual(t, modelA.TokenHash, modelB.TokenHash)
}

func TestVerifyEmailURLConstructor_EmbedsBaseAndToken(t *testing.T) {
	got := auth.VerifyEmailURLConstructor("https://auth.example.test", "abc123")
	require.True(t, strings.HasPrefix(got, "https://auth.example.test/"))
	require.Contains(t, got, "abc123")
}

// --- Client IDs ------------------------------------------------------------

func TestGenerateClientID_ReturnsNonEmptyUniqueValues(t *testing.T) {
	a := auth.GenerateClientID()
	b := auth.GenerateClientID()

	require.NotEmpty(t, a)
	require.NotEmpty(t, b)
	require.NotEqual(t, a, b)
}

// --- helpers ---------------------------------------------------------------

func tamperMiddleSegment(t *testing.T, tokenStr string) string {
	t.Helper()

	segments := strings.Split(tokenStr, ".")
	require.Len(t, segments, 3)

	payload := []byte(segments[1])
	require.NotEmpty(t, payload)

	last := payload[len(payload)-1]
	if last == 'A' {
		payload[len(payload)-1] = 'B'
	} else {
		payload[len(payload)-1] = 'A'
	}

	return segments[0] + "." + string(payload) + "." + segments[2]
}
