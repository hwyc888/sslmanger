//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
)

func deployIIS(context.Context, iisDeployPayload, certificateBundle) (json.RawMessage, error) {
	return nil, errors.New("IIS certificate deployment is supported only by the Windows Agent")
}
