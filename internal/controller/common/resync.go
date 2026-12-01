package common

import (
	"fmt"
	"math/rand"
	"os"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

var ResyncInterval = 10 * time.Minute

// Percentage of ResyncInterval to use as max jitter
var JitterFactor = 0.25

// LoadResyncInterval applies RESYNC_INTERVAL, if set, to ResyncInterval.
func LoadResyncInterval() error {
	v := os.Getenv("RESYNC_INTERVAL")
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fmt.Errorf("RESYNC_INTERVAL %q must be a positive duration", v)
	}
	ResyncInterval = d
	logf.Log.Info("Using custom resync interval", "interval", d)
	return nil
}

// jitter returns a random duration between 0 and maxJitter.
func jitter(maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(maxJitter)))
}

// ApplyResync sets the RequeueAfter to ResyncInterval with jitter applied.
// Ignores jitter when reconciling due to an error
func ApplyResync(result ctrl.Result) ctrl.Result {
	if result.RequeueAfter > 0 && result.RequeueAfter < ResyncInterval {
		return result
	}
	maxJitter := time.Duration(float64(ResyncInterval) * JitterFactor)
	result.RequeueAfter = ResyncInterval + jitter(maxJitter)
	return result
}
