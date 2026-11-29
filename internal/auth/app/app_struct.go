package app

import (
	"AuthAPI/main/internal/auth/mail"
	"AuthAPI/main/internal/auth/ratelimiter"
	"AuthAPI/main/internal/auth/repos/refresh"
	"AuthAPI/main/internal/auth/repos/tenants"
	"AuthAPI/main/internal/outbox"
	"AuthAPI/main/internal/users"
	"crypto/rsa"
	"log/slog"

	"github.com/redis/go-redis/v9"
)

type App struct {
	UserRepo     users.Repository
	RefreshRepo  refresh.RefreshTokenRepository
	EmailRepo    mail.EmailVerificationRepository
	ConsumerRepo tenants.ConsumerRepository
	Mailer       *mail.SMTPMailer
	PrivateKey   *rsa.PrivateKey
	PublicKey    *rsa.PublicKey
	TokenSecret  string
	OutboxRepo   outbox.OutboxRepo
	Logger       *slog.Logger
	Redisclient  *redis.Client
	RedisLimiter ratelimiter.RedisLimiter
}
