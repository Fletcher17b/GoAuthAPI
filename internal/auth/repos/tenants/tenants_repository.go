package tenants

import (
	"context"
	"database/sql"

	"AuthAPI/main/internal/auth/dbtx"
	"AuthAPI/main/internal/models"

	"github.com/google/uuid"
)

// Repository provides read access to tenants for request-time resolution.
// Write operations (provisioning new tenants, rotating API keys, etc.) are
// deliberately out of scope for now per the staged rollout - see the
// public_key/api_key_hash fields on models.Tenant, left for a later stage.
type ConsumerRepository interface {
	FindByTenantName(ctx context.Context, tenantName string) (*models.Tenant, error)
	FindByID(ctx context.Context, id string) (*models.Tenant, error)

	CreateConsumerTx(ctx context.Context, exec dbtx.DBTX, newconsumer *models.Tenant) error
	UpdateConsumerTx(ctx context.Context, exec dbtx.DBTX, target *models.Tenant) error
	DeactivateConsumerTx(ctx context.Context, exec dbtx.DBTX, target *models.Tenant) error
	ConfirmConsumerTx(ctx context.Context, exec dbtx.DBTX, id uuid.UUID) error
}

func NewConsumerRepo(driver string, db *sql.DB) ConsumerRepository {
	switch driver {
	case "sqlite":
		/* sqlite_repo := NewSQLiteRepository(db) */

		/* if sqlite_repo == nil {
			panic("Unable to Spin up EmailVerification Repository")
		}
		return sqlite_repo */
		panic("Sqlite Deprecated in this version")
	case "postgres":
		psql_repo := NewPostgresRepository(db)
		if psql_repo == nil {
			panic("Unable to Spin up EmailVerification Repository")
		}

		return psql_repo
	default:
		panic("unsupported database driver")
	}
}
