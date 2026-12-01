package tenants

import (
	"AuthAPI/main/internal/auth/dbtx"
	"AuthAPI/main/internal/models"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// nts: should format this, looks ugly horizontally

type postgresRepo struct {
	db *sql.DB
}

func NewPostgresRepository(db *sql.DB) ConsumerRepository {
	return &postgresRepo{db}
}

func (r *postgresRepo) FindByTenantName(ctx context.Context, tenantName string) (*models.Tenant, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT tenant_id, tenant_name, name, url, email, status,
		       public_key, apikey_id, allowed_origins,
		       created_at, updated_at
		FROM tenants
		WHERE tenant_name = $1`,
		tenantName,
	)
	return scanTenant(row)
}

func (r *postgresRepo) FindByID(ctx context.Context, id string) (*models.Tenant, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT tenant_id, tenant_name, name, url, email, status,
		       public_key, apikey_id, allowed_origins,
		       created_at, updated_at
		FROM tenants
		WHERE tenant_id = $1`,
		id,
	)
	return scanTenant(row)
}

func (r *postgresRepo) SetApiKeyTx(
	ctx context.Context,
	exec dbtx.DBTX,
	tenantName string,
	apikey uuid.UUID,
) error {
	result, err := exec.ExecContext(ctx, `
		UPDATE tenants
		SET apikey_id = $1,
			updated_at = $2
		WHERE tenant_name = $3`,
		apikey,
		time.Now().UTC(),
		tenantName,
	)

	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows == 0 {
		return errors.New("tenant not found")
	}
	return nil
}

func (r *postgresRepo) CreateConsumerTx(ctx context.Context, exec dbtx.DBTX, t *models.Tenant) error {
	origins, err := marshalOrigins(t.AllowedOrigins)
	if err != nil {
		return err
	}

	_, err = exec.ExecContext(ctx, `
		INSERT INTO tenants (
			tenant_id,
			tenant_name,
			name,
			url,
			email,
			status,
			public_key,
			allowed_origins,
			created_at,
			updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		t.ID,
		t.TenantName,
		t.Name,
		t.URL,
		t.Email,
		string(t.Status),
		t.PublicKey,
		origins,
		t.CreatedAt,
		t.UpdatedAt,
	)
	return err
}

func (r *postgresRepo) UpdateConsumerTx(ctx context.Context, exec dbtx.DBTX, t *models.Tenant) error {
	origins, err := marshalOrigins(t.AllowedOrigins)
	if err != nil {
		return err
	}

	res, err := exec.ExecContext(ctx, `
		UPDATE tenants
		SET name = $1, url = $2, email = $3, allowed_origins = $4, updated_at = $5
		WHERE tenant_id = $6`,
		t.Name,
		t.URL,
		t.Email,
		origins,
		time.Now().UTC(),
		t.ID,
	)
	return expectOne(res, err)
}

func (r *postgresRepo) DeactivateConsumerTx(ctx context.Context, exec dbtx.DBTX, t *models.Tenant) error {
	res, err := exec.ExecContext(ctx, `
		UPDATE tenants
		SET status = $1, updated_at = $2
		WHERE tenant_id = $3 AND status <> $1`,
		string(models.TenantStatusSuspended),
		time.Now().UTC(),
		t.ID,
	)
	return expectOne(res, err)
}

// ConfirmConsumerTx activates a pending tenant (email confirmed).
func (r *postgresRepo) ConfirmConsumerTx(ctx context.Context, exec dbtx.DBTX, id uuid.UUID) error {
	res, err := exec.ExecContext(ctx, `
		UPDATE tenants
		SET status = $1, updated_at = $2
		WHERE tenant_id = $3 AND status = $4`,
		string(models.TenantStatusActive),
		time.Now().UTC(),
		id,
		string(models.TenantStatusPending),
	)
	return expectOne(res, err)
}

type row interface {
	Scan(dest ...any) error
}

func scanTenant(row row) (*models.Tenant, error) {
	var t models.Tenant
	var status string
	var name sql.NullString
	var apikeyID uuid.NullUUID
	var allowedOriginsRaw []byte

	if err := row.Scan(
		&t.ID, &t.TenantName, &name, &t.URL, &t.Email, &status,
		&t.PublicKey, &apikeyID, &allowedOriginsRaw,
		&t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}

	t.Name = name.String
	t.Status = models.TenantStatus(status)
	if apikeyID.Valid {
		t.APIKeyID = apikeyID.UUID
	}

	if len(allowedOriginsRaw) > 0 {
		if err := json.Unmarshal(allowedOriginsRaw, &t.AllowedOrigins); err != nil {
			return nil, err
		}
	}
	return &t, nil
}

func marshalOrigins(o []string) ([]byte, error) {
	if o == nil {
		o = []string{}
	}
	return json.Marshal(o)
}

func expectOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
