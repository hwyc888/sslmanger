package storage

import (
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func (s *Store) ListCustomACMEProviders() ([]domain.CustomACMEProvider, error) {
	rows, err := s.db.Query(`SELECT id,name,directory_url,eab_required,created_at,updated_at
FROM custom_acme_providers ORDER BY name COLLATE NOCASE,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]domain.CustomACMEProvider, 0)
	for rows.Next() {
		var item domain.CustomACMEProvider
		var eabRequired int
		var createdAt, updatedAt string
		if err = rows.Scan(&item.ID, &item.Name, &item.DirectoryURL, &eabRequired, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		item.EABRequired = eabRequired != 0
		item.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		item.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) SaveCustomACMEProvider(item domain.CustomACMEProvider) error {
	_, err := s.db.Exec(`INSERT INTO custom_acme_providers(id,name,directory_url,eab_required,created_at,updated_at)
VALUES(?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET name=excluded.name,directory_url=excluded.directory_url,
eab_required=excluded.eab_required,updated_at=excluded.updated_at`,
		item.ID, item.Name, item.DirectoryURL, boolToInt(item.EABRequired),
		item.CreatedAt.UTC().Format(time.RFC3339Nano), item.UpdatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) DeleteCustomACMEProvider(id string) (bool, error) {
	result, err := s.db.Exec("DELETE FROM custom_acme_providers WHERE id=?", id)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected > 0, err
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
