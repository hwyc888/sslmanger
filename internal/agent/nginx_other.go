//go:build !linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
)

func deployNginx(context.Context, nginxDeployPayload, certificateBundle) (json.RawMessage, error) {
	return nil, errors.New("Nginx certificate deployment is supported only by the Linux Agent")
}
