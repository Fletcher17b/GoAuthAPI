package apikeyrepo

import (
	"AuthAPI/main/internal/auth/dbtx"
	"AuthAPI/main/internal/models"
	"context"
	"database/sql"

	"github.com/google/uuid"
)

type ApiKeyRepository interface {
	CreateTx(ctx context.Context, exec dbtx.DBTX, t *models.Apikey_model) error
	UpdateTx(ctx context.Context, exec dbtx.DBTX, t *models.Apikey_model) error
	FindbyHash(ctx context.Context, exec dbtx.DBTX, hash string, consumerID uuid.UUID) (*models.Apikey_model, error)
	//FindbyOwner(ctx context.Context, exec dbtx.DBTX, consumerID uuid.UUID) (*models.Apikey_model, error)
	RegisterUse(ctx context.Context, exec dbtx.DBTX, apikey_id uuid.UUID) error
	Revoke(ctx context.Context, exec dbtx.DBTX, apikey_id uuid.UUID, consumerID uuid.UUID) error
}

func NewApiKeyRepo(driver string, db *sql.DB) ApiKeyRepository {
	switch driver {
	case "sqlite":
		panic("unsupported database driver")
	case "postgres":
		return NewPostgresApiKeyRepo()
	default:
		panic("unsupported database driver")
	}
}
