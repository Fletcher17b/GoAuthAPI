package auth

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"AuthAPI/main/internal/auth/app"
	"AuthAPI/main/internal/auth/metrics"
	"AuthAPI/main/internal/crypto"
	"AuthAPI/main/internal/models"
)

type Service struct {
	db      *sql.DB
	app_url string
	logger  *slog.Logger //nolint:unused
	//mailer mail.Mailer
	app app.App
}

const suspiciousLoginNotifyAt int64 = 5

func NewService(
	db *sql.DB,
	app_url string,

	app app.App,

) *Service {
	return &Service{
		db:      db,
		app_url: app_url,
		app:     app,
	}
}

// Deprecated Function
func (s *Service) Register(ctx context.Context, email, password string) error {

	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}

	/* if s.app.EmailRepo == nil {
		panic("emailVerifyrepo not configured")
	}
	if s.mailer == nil {
		panic("mailer not configured")
	} */

	now := time.Now()

	userid, err := uuid.NewV7()
	if err != nil {
		return err
	}

	user := &models.User{
		ID:           userid,
		Email:        email,
		PasswordHash: &hash,
		IsActive:     false,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.app.UserRepo.Create(ctx, user); err != nil {
		return wrapUserCreateError(err)
	}

	rawToken := uuid.NewString()
	tokenHash := crypto.HashToken(rawToken, s.app.TokenSecret)

	tokenid, err := uuid.NewV7()
	if err != nil {
		return err
	}
	token := &models.EmailVerificationToken{
		ID:        tokenid,
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(24 * time.Hour),
		CreatedAt: now,
	}

	if err := s.app.EmailRepo.Create(ctx, token); err != nil {
		return err
	}

	// nts: Outdated endpoint no refactor needed

	return nil

}

type SignUpDataBundle struct {
	User                   *models.User
	EmailVerificationToken *models.EmailVerificationToken
	RefreshToken           *models.RefreshToken
	UserCreatedEvent       *models.OutboxEvent
	EmailVerificationEvent *models.OutboxEvent
	UserInfoDTO            *UserInfo

	PlainRefreshToken string
	PlainEmailToken   string
}

// helper function that constructs and fills out the models used in the signup operation.
// Returns the DataBundle (see above)
func (s *Service) signUpDataBuilder(
	email, username, password, clientID, tenantN string,
	tenantID uuid.UUID,
) (*SignUpDataBundle, error) {

	now := time.Now()

	hash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, err
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	user := &models.User{
		ID:           userID,
		Email:        email,
		PasswordHash: &hash,
		TenantID:     tenantID,
		IsActive:     false,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	// Email verification token
	emailPlainToken, emailVerificationToken, err :=
		GenerateEmailVerificationToken(userID, s.app.TokenSecret)
	if err != nil {
		return nil, err
	}

	// Refresh token
	familyID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	plainRefreshToken, refreshToken, err :=
		GenerateRefreshToken(
			user.ID,
			familyID,
			uuid.Nil,
			tenantID,
			clientID,
			s.app.TokenSecret,
		)
	if err != nil {
		return nil, err
	}

	// User info
	userInfo := &UserInfo{
		UserID:    user.ID,
		Email:     email,
		Username:  username,
		Verified:  false,
		CreatedAt: now,
	}

	// User-created outbox event
	outboxPayload, err := json.Marshal(userInfo)
	if err != nil {
		return nil, err
	}

	userCreatedEventID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	userCreatedEvent := &models.OutboxEvent{
		ID:          userCreatedEventID,
		EventType:   models.UserCreated,
		Payload:     outboxPayload,
		Status:      models.StatusPending,
		NextRetryAt: now,
		CreatedAt:   now,
	}

	// Email verification outbox event
	emailVerificationEventID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	verificationURL := VerifyEmailURLConstructor(s.app_url, emailPlainToken)

	payloadData := models.EmailVerificationRequestPayload{
		VerificationUrl: verificationURL,
		ExpiresAt:       emailVerificationToken.ExpiresAt,
	}

	emailPayload := models.EmailPayloadContext{
		Tenant:      tenantN,
		UserID:      user.ID,
		Email:       email,
		Username:    user.Username,
		EventID:     emailVerificationEventID,
		PayloadData: payloadData,
	}

	emailOutboxPayload, err := json.Marshal(emailPayload)
	if err != nil {
		return nil, err
	}

	emailVerificationEvent := &models.OutboxEvent{
		ID:          emailVerificationEventID,
		EventType:   models.EmailVerificationRequested,
		Payload:     emailOutboxPayload,
		Status:      models.StatusPending,
		NextRetryAt: now,
		CreatedAt:   now,
	}

	return &SignUpDataBundle{
		User:                   user,
		EmailVerificationToken: emailVerificationToken,
		RefreshToken:           refreshToken,
		UserCreatedEvent:       userCreatedEvent,
		EmailVerificationEvent: emailVerificationEvent,
		UserInfoDTO:            userInfo,
		PlainRefreshToken:      plainRefreshToken,
		PlainEmailToken:        emailPlainToken,
	}, nil
}

// signUpTransaction transaction takes the prebuilt models and commits them
// in a single atomic transaction
func (s *Service) signUpTransaction(
	ctx context.Context,
	user *models.User,
	emailtoken *models.EmailVerificationToken,
	refresh *models.RefreshToken,
	outbox *models.OutboxEvent,
	outbox_mail *models.OutboxEvent,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := s.app.UserRepo.CreateTx(ctx, tx, user); err != nil {
		return wrapUserCreateError(err)
	}
	if err := s.app.EmailRepo.CreateTx(ctx, tx, emailtoken); err != nil {
		return err
	}
	if err := s.app.RefreshRepo.CreateTx(ctx, tx, refresh); err != nil {
		return err
	}
	if err := s.app.OutboxRepo.CreateTx(ctx, tx, outbox); err != nil {
		return err
	}
	if err := s.app.OutboxRepo.CreateTx(ctx, tx, outbox_mail); err != nil {
		return err
	}

	return tx.Commit()
}

// signupResponseBuilder builds the JSON response to be returned to the
// SignupHandler and sent back the requester/client
func (s *Service) signupResponseBuilder(
	user *models.User, userinfo UserInfo, refreshToken string,
) (*SignupResponseRefactor, error) {
	accessToken, err := GenerateAccessToken(user.ID, user.Email, user.TenantID, s.app.PrivateKey)
	if err != nil {
		return nil, err
	}

	return &SignupResponseRefactor{
		UserToken: SignupResponseTokens{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			TokenType:    "bearer",
		},
		UserInfo: userinfo,
	}, nil
}

func (s *Service) SignupService(
	ctx context.Context,
	email, username, password string,
	tenant uuid.UUID,
) (*SignupResponseRefactor, error) {

	cId, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	clientID := signClientID(cId, []byte(s.app.TokenSecret))
	tenant_model, OK := TenantFromContext(ctx)
	if !OK {
		return nil, errors.New("couldnt get tenant")
	}

	/* comparing_username, err := s.app.UserRepo.FindByEmail(ctx, email, tenant)
	if   */

	tenant_name := tenant_model.TenantName

	sud, err := s.signUpDataBuilder(
		email, username, password,
		clientID, tenant_name, tenant,
	)
	if err != nil {
		return nil, err
	}

	err2 := s.signUpTransaction(
		ctx, sud.User,
		sud.EmailVerificationToken, sud.RefreshToken,
		sud.UserCreatedEvent, sud.EmailVerificationEvent,
	)
	if err2 != nil {
		return nil, err2
	}

	metrics.SignupsTotal.WithLabelValues("success").Inc()
	return s.signupResponseBuilder(sud.User, *sud.UserInfoDTO, sud.PlainRefreshToken)

}

func (s *Service) VerifyEmail(ctx context.Context, rawToken string) error {
	tokenHash := crypto.HashToken(rawToken, s.app.TokenSecret)

	token, err := s.app.EmailRepo.FindValidByHash(ctx, tokenHash)
	if err != nil {
		return ErrInvalidVerificationToken
	}

	if token.UsedAt != nil || time.Now().After(token.ExpiresAt) {
		return ErrInvalidVerificationToken
	}

	now := time.Now()

	if err := s.app.EmailRepo.MarkUsed(ctx, token.ID, now); err != nil {
		return err
	}

	return s.app.UserRepo.ActivateUser(ctx, token.UserID)
}

func (s *Service) ResendVerification(ctx context.Context, email string) error {
	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return ErrTenantNotFound
	}
	user, err := s.app.UserRepo.FindByEmail(ctx, email, tenant.ID)
	if err != nil {
		return nil
	}

	// No matching account, or already verified: don't reveal which case
	// this is, just behave as if the resend succeeded.
	if user == nil || user.IsActive {
		return nil
	}

	_ = s.app.EmailRepo.DeleteByUserID(ctx, user.ID) //invalidate previous

	EmailEventID, err := uuid.NewV7()
	if err != nil {
		return err
	}
	emailPlainToken, emailVerificationToken,
		err := GenerateEmailVerificationToken(user.ID, s.app.TokenSecret)
	if err != nil {
		return err
	}

	verificationURL := VerifyEmailURLConstructor(s.app_url, emailPlainToken)

	payloadData := models.EmailVerificationRequestPayload{
		VerificationUrl: verificationURL,
		ExpiresAt:       emailVerificationToken.ExpiresAt,
	}

	emailPayload := models.EmailPayloadContext{
		Tenant:      tenant.TenantName,
		UserID:      user.ID,
		Email:       user.Email,
		Username:    user.Username,
		EventID:     EmailEventID,
		PayloadData: payloadData,
	}

	jsoned_payload, err := json.Marshal(emailPayload)
	if err != nil {
		return err
	}
	now := time.Now()

	emailVerificationEvent := &models.OutboxEvent{
		ID:          EmailEventID,
		EventType:   models.EmailConsumerVerificationRequested,
		Status:      models.StatusPending,
		Payload:     jsoned_payload,
		NextRetryAt: now,
		CreatedAt:   now,
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := s.app.OutboxRepo.CreateTx(ctx, tx, emailVerificationEvent); err != nil {
		return err
	}

	if err := s.app.EmailRepo.Create(ctx, emailVerificationToken); err != nil {
		return err
	}

	err = tx.Commit()
	if err != nil {
		return err
	}

	return nil
}

/*
	nts todo: write Lockout trigger logic
			  also IP catching to send the email correctly:
			  	"Hey user we detected a loggin from {IP} at {time}
				 We wanted to confirm it was you,
				 if it wasnt reset your password here {url}
				"
			  also when doing a login it should revoke the previous refresh token,
			  to do the revoke:
			  	- need to determine with session and which family to kill
				- different device shouldn't kill another's device session
*/

func susloginfailure(user *models.User, tenant *models.Tenant, req_ip string) (*models.OutboxEvent, error) {
	susloginEventID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	payload_suslogin_raw := models.EmailPayloadContext{
		Tenant:   tenant.TenantName,
		UserID:   user.ID,
		Email:    user.Email,
		Username: user.Username,

		EventID: susloginEventID,
		IP:      req_ip,
	}

	payload_suslogin_json, err := json.Marshal(payload_suslogin_raw)
	if err != nil {
		return nil, err
	}

	SusLoginOutbox := &models.OutboxEvent{
		ID:          susloginEventID,
		EventType:   models.UserLoginSucceeded,
		Payload:     payload_suslogin_json,
		Status:      models.StatusPending,
		CreatedAt:   time.Now(),
		NextRetryAt: time.Now().Add(1 * time.Minute),
	}

	return SusLoginOutbox, nil
}

func (s *Service) Login(
	ctx context.Context,
	email, password,
	req_ip string,
) (string, string, string, error) {

	var send_suspiciousactivityemail int
	var errf error

	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return "", "", "", ErrTenantNotFound
	}
	loginFailed := func() error {
		metrics.LoginAttemptsTotal.WithLabelValues("failure").Inc()
		return ErrInvalidCredentials
	}

	user, err := s.app.UserRepo.FindByEmail(ctx, email, tenant.ID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return "", "", "", err
		}
		user = nil
	}

	if user == nil || user.PasswordHash == nil {
		_, errf = s.app.RedisLimiter.RecordLoginFailure(ctx, req_ip, email, suspiciousLoginNotifyAt) // nts: TODO: consumer policy enters here
		if errf != nil {
			return "", "", "", errf
		}
		_ = crypto.ComparePassword(dummyPasswordHash, password)
		return "", "", "", loginFailed()
	}

	if err := crypto.ComparePassword(*user.PasswordHash, password); err != nil {
		send_suspiciousactivityemail, errf = s.app.RedisLimiter.RecordLoginFailure(ctx, req_ip, email, suspiciousLoginNotifyAt) // nts: TODO: consumer policy enters here
		if errf != nil {
			return "", "", "", errf
		}

		if send_suspiciousactivityemail == 2 {
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				return "", "", "", err
			}

			susloginevent, errf2 := susloginfailure(user, tenant, req_ip)
			if errf2 != nil {
				return "", "", "", loginFailed()
			}

			if err := s.app.OutboxRepo.CreateTx(ctx, tx, susloginevent); err != nil {
				return "", "", "", err
			}

			defer func() {
				_ = tx.Rollback()
			}()
		}

		return "", "", "", loginFailed()
	}

	if user.LockedAt != nil {
		//s.rateLimiter.RecordLoginFailure(ctx, req_ip, email, suspiciousLoginNotifyAt) // nts: TODO: consumer policy enters here
		return "", "", "", ErrUserLockedout
	}

	access, err := GenerateAccessToken(user.ID, user.Email, user.TenantID, s.app.PrivateKey)
	if err != nil {
		return "", "", "", err
	}

	cId, err := uuid.NewV7()
	if err != nil {
		return "", "", "", err
	}
	clientID := signClientID(cId, []byte(s.app.TokenSecret))

	familyID, err := uuid.NewV7()
	if err != nil {
		return "", "", "", err
	}
	// nts uuid.nil is used here but further down in the repository layer it is converted to nil and stored that way in the DB
	refreshPlain, refreshModel, err := GenerateRefreshToken(user.ID, familyID, uuid.Nil, user.TenantID, clientID, s.app.TokenSecret)
	if err != nil {
		return "", "", "", err
	}

	// Succesful Event Event
	loginEventID, err := uuid.NewV7()
	if err != nil {
		return "", "", "", err
	}

	payload_raw := models.EmailPayloadContext{
		Tenant:   tenant.TenantName,
		UserID:   user.ID,
		Email:    user.Email,
		Username: user.Username,

		EventID: loginEventID,
		IP:      req_ip,
	}

	payload_json, err := json.Marshal(payload_raw)
	if err != nil {
		return "", "", "", err
	}
	LoginOutbox := &models.OutboxEvent{
		ID:          loginEventID,
		EventType:   models.UserLoginSucceeded,
		Payload:     payload_json,
		Status:      models.StatusPending,
		CreatedAt:   time.Now(),
		NextRetryAt: time.Now().Add(1 * time.Minute),
	}

	// search and invalidate previous tokens

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", "", err
	}

	defer func() {
		_ = tx.Rollback()
	}()

	if err := s.app.OutboxRepo.CreateTx(ctx, tx, LoginOutbox); err != nil {
		return "", "", "", err
	}

	if err := s.app.RefreshRepo.CreateTx(ctx, tx, refreshModel); err != nil {
		return "", "", "", err
	}

	if err := tx.Commit(); err != nil {
		return "", "", "", err
	}
	metrics.LoginAttemptsTotal.WithLabelValues("success").Inc()
	return access, refreshPlain, clientID, nil
}

func (s *Service) rotateHelper(ctx context.Context, refreshToken string) (string, *models.RefreshToken, error) {
	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return "", nil, ErrTenantNotFound
	}

	hash := crypto.HashToken(refreshToken, s.app.TokenSecret)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	old, err := s.app.RefreshRepo.FindbyHash(ctx, tx, hash, tenant.ID)
	if err != nil {
		return "", nil, ErrInvalidToken
	}

	if old.ExpiresAt.Before(time.Now()) {
		return "", nil, ErrInvalidToken
	}

	if old.RevokedAt != nil {
		err = s.app.RefreshRepo.RevokeAllForFamily(ctx, tx, old.FamilyID, tenant.ID)
		if err != nil {
			return "", nil, err
		}
		err = tx.Commit()
		if err != nil {
			return "", nil, err
		}

		metrics.RefreshReuseDetectedTotal.Inc()
		return "", nil, ErrRefreshReuse
	}

	if err := s.app.RefreshRepo.Revoke(ctx, tx, old.ID, tenant.ID); err != nil {
		return "", nil, err
	}

	plain, model, err := GenerateRefreshToken(
		old.UserID,
		old.FamilyID,
		old.ID,
		tenant.ID,
		old.ClientID,
		s.app.TokenSecret,
	)

	if err != nil {
		return "", nil, err
	}

	if err := s.app.RefreshRepo.CreateTx(ctx, tx, model); err != nil {
		return "", nil, err
	}

	if err := tx.Commit(); err != nil {
		return "", nil, err
	}

	return plain, model, nil
}

func (s *Service) Refresh(ctx context.Context, refreshToken string) (string, string, time.Time, error) {
	newPlain, newModel, err := s.rotateHelper(ctx, refreshToken)
	if err != nil {
		return "", "", time.Time{}, err
	}

	user, err := s.app.UserRepo.FindByID(ctx, newModel.UserID)
	if err != nil {
		return "", "", time.Time{}, err
	}

	access, err := GenerateAccessToken(
		user.ID,
		user.Email,
		user.TenantID,
		s.app.PrivateKey,
	)
	if err != nil {
		return "", "", time.Time{}, err
	}

	return access, newPlain, newModel.ExpiresAt, nil
}

func (s *Service) Logout(ctx context.Context, refreshToken string) error {

	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return ErrTenantNotFound
	}

	hash := crypto.HashToken(refreshToken, s.app.TokenSecret)

	rt, err := s.app.RefreshRepo.FindValidByHash(ctx, hash, tenant.ID)
	if err != nil {
		return ErrInvalidToken
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() {
		_ = tx.Rollback()
	}()

	if err := s.app.RefreshRepo.Revoke(ctx, tx, rt.ID, tenant.ID); err != nil {
		return err
	}
	err = tx.Commit()
	if err != nil {
		return err
	}
	return nil
}

func (s *Service) RevokeAll(ctx context.Context, userID uuid.UUID) error {
	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return ErrTenantNotFound
	}
	return s.app.RefreshRepo.RevokeAllForUser(ctx, userID, tenant.ID)
}

/*
requires a JWT session and a user

implement IP picking and email send
*/

/*
Change password:

	Used when user wants to change its password willingly
	User knows its password and account isnt stolen
*/
func (s *Service) ChangePassword(ctx context.Context, req ChangePasswordRequest, ip string) error {

	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return ErrTenantNotFound
	}

	user, err := s.app.UserRepo.FindByEmail(ctx, req.Email, tenant.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidCredentials
		}
		return err
	}

	if err := crypto.ComparePassword(*user.PasswordHash, req.OldPassword); err != nil {
		return ErrInvalidCredentials
	}

	hashedpassword, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	err = s.app.UserRepo.ChangePassword(ctx, tx, user.ID, hashedpassword)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidCredentials
		}
		return err
	}

	outboxEvent_createID, err := uuid.NewV7()
	if err != nil {
		return err
	}

	WrapperPayload := models.EmailPayloadContext{
		Tenant:   tenant.TenantName,
		UserID:   user.ID,
		Email:    user.Email,
		Username: user.Username,

		IP:      ip,
		EventID: outboxEvent_createID,
	}

	outboxPayload, err := json.Marshal(WrapperPayload)
	if err != nil {
		return err
	}

	now := time.Now()

	newoutboxevent := &models.OutboxEvent{
		ID:          outboxEvent_createID,
		EventType:   models.EmailPasswordResetRequested,
		Payload:     outboxPayload,
		Status:      models.StatusPending,
		CreatedAt:   now,
		NextRetryAt: now.Add(time.Minute * 5),
	}

	err = s.app.OutboxRepo.CreateTx(ctx, tx, newoutboxevent)
	if err != nil {
		return err
	}

	err = tx.Commit()
	if err != nil {
		// nts: TODO: add logger here
		println("db error: ", err.Error())
		return err
	}
	return nil

}

/*
nts: TODO: rn it creates a new token and done, instead it should create and then invalidate the previous one
*/

/*
When a user forgets their password and wants to change it voluntarily, sends an email to the user's email
with a link to change it
*/
func (s *Service) RequestResetPassword(ctx context.Context, email string, ip string) error {
	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return ErrTenantNotFound
	}
	user, err := s.app.UserRepo.FindByEmail(ctx, email, tenant.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}

	plainToken, resetModel, err := GeneratePasswordResetToken(user.ID, tenant.ID, s.app.TokenSecret)

	if err != nil {
		return err
	}

	resetLink := s.app_url + "/auth/reset-password?t=" + plainToken
	println("resetlink: ", resetLink)

	outboxEvent_ID, err := uuid.NewV7()
	if err != nil {
		return err
	}

	PasswordRRPayload := models.PasswordResetRequestedPayload{
		ResetLink: resetLink,
	}

	PayloadRaw := models.EmailPayloadContext{
		Tenant: tenant.TenantName,
		UserID: user.ID,
		Email:  user.Email,

		EventID:     outboxEvent_ID,
		IP:          ip,
		PayloadData: PasswordRRPayload,
	}

	payload, err := json.Marshal(PayloadRaw)
	if err != nil {
		return err
	}

	now := time.Now()

	newoutbox := &models.OutboxEvent{
		ID:          outboxEvent_ID,
		EventType:   models.EmailPasswordResetRequested,
		Status:      models.StatusPending,
		Payload:     payload,
		CreatedAt:   now,
		NextRetryAt: now.Add(time.Minute * 5),
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := s.app.RefreshRepo.CreateResetTokenTx(ctx, tx, *resetModel); err != nil {
		return err
	}

	if err := s.app.OutboxRepo.CreateTx(ctx, tx, newoutbox); err != nil {
		return err
	}

	if err := s.app.RefreshRepo.RevokePreviousResetTokens(ctx, tx, tenant.ID, user.ID); err != nil {
		return err
	}

	err = tx.Commit()
	if err != nil {
		// nts: TODO: add logger here
		println("db error: ", err.Error())
		return nil
	}

	return nil
}

/*
Recieves the token from the request password reset endpoint and allows the user to enter a new password
*/
func (s *Service) ResetPassword(ctx context.Context, rawToken string, newPassword string, ip string) error {
	tenant, ok := TenantFromContext(ctx)
	if !ok || tenant == nil {
		return ErrTenantNotFound
	}

	hash := crypto.HashToken(rawToken, s.app.TokenSecret)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	resetToken, err := s.app.RefreshRepo.FindValidResetTokenTx(ctx, tx, hash, tenant.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			println("ping")
			return ErrInvalidToken
		}
		return err
	}

	hashedPassword, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}

	if err := s.app.UserRepo.ChangePassword(ctx, tx, resetToken.UserID, hashedPassword); err != nil {
		return err
	}

	if err := s.app.RefreshRepo.MarkResetTokenUsedTx(ctx, tx, resetToken.ID); err != nil {
		return err
	}

	if err := s.app.RefreshRepo.RevokeAllForUser(ctx, resetToken.UserID, tenant.ID); err != nil {
		return err
	}

	user, err := s.app.UserRepo.FindByID(ctx, resetToken.UserID)
	if err != nil {
		return err
	}

	outboxEventID, err := uuid.NewV7()
	if err != nil {
		return err
	}

	rawpayload := models.EmailPayloadContext{
		Tenant:   tenant.TenantName,
		UserID:   user.ID,
		Email:    user.Email,
		Username: user.Username,

		EventID: outboxEventID,
		IP:      ip,
	}

	payload, err := json.Marshal(rawpayload)
	if err != nil {
		return err
	}

	now := time.Now()
	confirmEvent := &models.OutboxEvent{
		ID:          outboxEventID,
		EventType:   models.UserPasswordResetSucceeded,
		Status:      models.StatusPending,
		Payload:     payload,
		CreatedAt:   now,
		NextRetryAt: now.Add(time.Minute * 5),
	}

	if err := s.app.OutboxRepo.CreateTx(ctx, tx, confirmEvent); err != nil {
		return err
	}

	return tx.Commit()
}

type consumersignupbundle struct {
	create      *models.OutboxEvent
	createemail *models.OutboxEvent
}

func (s *Service) consumerSignupOutboxing(newconsumer *models.Tenant) (*consumersignupbundle, error) {

	OBXE_CrteID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	OBXE_CrtdEmailID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	// Consumer Create Outbox Event
	obxe_crte_payload, err := json.Marshal(newconsumer)
	if err != nil {
		return nil, err
	}

	// nts: TODO: Create EmailVerificationToken specific method
	emailPlainToken, emailVerificationToken,
		err := GenerateEmailVerificationToken(newconsumer.ID, s.app.TokenSecret)
	if err != nil {
		return nil, err
	}
	verificationURL := VerifyEmailURLConstructor(s.app_url, emailPlainToken)
	EmailpayloadData := models.EmailVerificationRequestPayload{
		VerificationUrl: verificationURL,
		ExpiresAt:       emailVerificationToken.ExpiresAt,
	}

	emailPayload := models.EmailPayloadContext{
		Tenant:      newconsumer.Name,
		UserID:      uuid.Nil,
		Email:       newconsumer.Email,
		Username:    nil,
		EventID:     OBXE_CrtdEmailID,
		PayloadData: EmailpayloadData,
	}

	emailPayloadMarshalled, err := json.Marshal(emailPayload)
	if err != nil {
		return nil, err
	}

	bundle := &consumersignupbundle{}
	now := time.Now()

	bundle.create = &models.OutboxEvent{
		ID:          OBXE_CrteID,
		EventType:   models.ConsumerCreated,
		Payload:     obxe_crte_payload,
		Status:      models.StatusPending,
		NextRetryAt: now,
		CreatedAt:   now,
	}

	bundle.createemail = &models.OutboxEvent{
		ID:          OBXE_CrtdEmailID,
		EventType:   models.EmailConsumerVerificationRequested,
		Payload:     emailPayloadMarshalled,
		Status:      models.StatusPending,
		NextRetryAt: now,
		CreatedAt:   now,
	}

	return bundle, nil
}

func (s *Service) ConsumerSignup(ctx context.Context, newconsumer models.Tenant) error {

	DuplicateCheck, err := s.app.ConsumerRepo.FindByTenantName(ctx, newconsumer.TenantName)
	if err != nil {
		return err
	}

	if DuplicateCheck != nil {
		return errors.New("duplicate Slug")
	}

	var err2 error
	newconsumer.ID, err2 = uuid.NewV7()
	if err2 != nil {
		return err2
	}

	newconsumer.Status = models.TenantStatusPending
	now := time.Now()
	newconsumer.UpdatedAt, newconsumer.CreatedAt = now, now

	bundle, err := s.consumerSignupOutboxing(&newconsumer)
	if err != nil {
		return err
	}

	// Outboxing
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Add Consumer Interface to Service

	if err := s.app.ConsumerRepo.CreateConsumerTx(ctx, tx, &newconsumer); err != nil {
		return err
	}

	if err := s.app.OutboxRepo.CreateTx(ctx, tx, bundle.createemail); err != nil {
		return err
	}

	if err := s.app.OutboxRepo.CreateTx(ctx, tx, bundle.create); err != nil {
		return err
	}

	err = tx.Commit()
	if err != nil {
		return err
	}

	return nil
}

// Helpers

func wrapUserCreateError(err error) error {
	if err == nil {
		return nil
	}
	if isUniqueConstraintError(err) {
		return ErrEmailAlreadyExists
	}
	return err
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")
}
