package common

import (
	"errors"
	"time"
)

const (
	// Requeue is the standard requeue delay for consistent error handling across controllers
	Requeue = 15 * time.Second

	// RequeueImmediate is the delay used to re-reconcile as soon as practical after the
	// controller itself changed state
	RequeueImmediate = 100 * time.Millisecond
)

var (
	// ErrAPIClientNotReady indicates the API client cannot be created yet
	ErrAPIClientNotReady = errors.New("api client not ready")
	// ErrSecretsCreateDisabled indicates a spec that needs a Secret the operator may not write
	ErrSecretsCreateDisabled = errors.New("creating Secrets is disabled in the operator")
)
