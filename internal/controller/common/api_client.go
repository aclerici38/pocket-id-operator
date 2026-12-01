package common

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

// externalCredentials caches client credentials, so their token outlives the API clients
// built every reconcile. A rotated secret replaces its entry rather than adding one.
var externalCredentials sync.Map // credentialsKey -> *cachedCredentials

type credentialsKey struct{ baseURL, clientID string }

type cachedCredentials struct {
	secret string
	cc     *pid.ClientCredentials
}

// GetAPIClient retrieves an API client for the given instance.
// For external instances the URL and credentials come from spec.external; otherwise
// the operator-managed in-cluster service + static API key Secret are used.
func GetAPIClient(ctx context.Context, k8sClient client.Client, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
	baseURL, clientID, auth, err := resolveAPIClientAuth(ctx, k8sClient, apiReader, instance)
	if err != nil {
		return nil, err
	}

	var opts []pocketid.ClientOption
	if internalTLSConfig(instance) != nil {
		opts = append(opts, internalTLS)
	}
	apiClient, err := pocketid.NewClient(baseURL, auth, opts...)
	if err != nil {
		return nil, fmt.Errorf("create pocketid client: %w", err)
	}
	apiClient.ClientID = clientID

	return apiClient, nil
}

// internalTLSSettings reach a managed instance that terminates TLS itself.
// Does NOT verify certificates intentionally.
var internalTLSSettings = &tls.Config{
	InsecureSkipVerify: true,
	MinVersion:         tls.VersionTLS12,
}

// internalTLS is one option for every such instance, so their clients share a transport and
// its connections instead of handshaking on every reconcile.
var internalTLS = pocketid.WithTLSConfig(internalTLSSettings)

// internalTLSConfig returns the TLS settings for reaching a managed instance that
// terminates TLS itself, and nil when there is nothing to configure.
func internalTLSConfig(instance *pocketidinternalv1alpha1.PocketIDInstance) *tls.Config {
	if instance.Spec.External != nil || instance.Spec.TLS == nil {
		return nil
	}
	return internalTLSSettings
}

// resolveAPIClientAuth returns the URL and credential for the instance: an external
// instance's client credentials and their client ID, or else the API key from
// resolveAPIClientCredentials.
func resolveAPIClientAuth(ctx context.Context, cached, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance) (string, string, pid.ClientOption, error) {
	if ext := instance.Spec.External; ext != nil && ext.ClientCredentials != nil {
		clientID := ext.ClientCredentials.ClientID.Value
		if ref := ext.ClientCredentials.ClientID.ValueFrom; clientID == "" && ref != nil {
			var err error
			if clientID, err = getExternalSecret(ctx, apiReader, instance, *ref); err != nil {
				return "", "", nil, err
			}
		}
		secret, err := getExternalSecret(ctx, apiReader, instance, ext.ClientCredentials.ClientSecretRef)
		if err != nil {
			return "", "", nil, err
		}
		key := credentialsKey{cmp.Or(ext.APIURL, ext.URL), clientID}
		entry, ok := externalCredentials.Load(key)
		if !ok || entry.(*cachedCredentials).secret != secret {
			entry = &cachedCredentials{secret, pocketid.NewClientCredentials(key.baseURL, clientID, secret)}
			externalCredentials.Store(key, entry)
		}
		return key.baseURL, clientID, pid.WithClientCredentials(entry.(*cachedCredentials).cc), nil
	}
	baseURL, apiKey, err := resolveAPIClientCredentials(ctx, cached, apiReader, instance)
	return baseURL, "", pid.WithAPIKey(apiKey), err
}

// resolveAPIClientCredentials returns the URL + API key for the instance, branching
// between deployed and externally-adopted instances.
func resolveAPIClientCredentials(ctx context.Context, cached, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance) (string, string, error) {
	if instance.Spec.External != nil {
		apiKey, err := getExternalSecret(ctx, apiReader, instance, *instance.Spec.External.APIKeySecretRef)
		if err != nil {
			return "", "", err
		}
		return cmp.Or(instance.Spec.External.APIURL, instance.Spec.External.URL), apiKey, nil
	}
	apiKey, err := getAPIKeyForInstance(ctx, cached, apiReader, instance)
	if err != nil {
		return "", "", err
	}
	return InternalServiceURL(instance), apiKey, nil
}

// getExternalSecret reads a user-provided credential for an externally-adopted instance.
func getExternalSecret(ctx context.Context, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance, ref corev1.SecretKeySelector) (string, error) {
	if apiReader == nil {
		return "", fmt.Errorf("%w: apiReader is nil", ErrAPIClientNotReady)
	}
	secret := &corev1.Secret{}
	if err := apiReader.Get(ctx, client.ObjectKey{Namespace: instance.Namespace, Name: ref.Name}, secret); err != nil {
		return "", fmt.Errorf("%w: get external credentials secret %q: %w", ErrAPIClientNotReady, ref.Name, err)
	}
	token, ok := secret.Data[ref.Key]
	if !ok || len(token) == 0 {
		return "", fmt.Errorf("%w: external credentials secret %q missing key %q", ErrAPIClientNotReady, ref.Name, ref.Key)
	}
	return string(token), nil
}

// getAPIKeyForInstance retrieves the static API key for authenticating with the instance.
func getAPIKeyForInstance(ctx context.Context, cached, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance) (string, error) {
	secret, err := GetStaticAPIKeySecret(ctx, cached, apiReader, instance)
	if err != nil {
		return "", fmt.Errorf("%w: get static API key secret: %w", ErrAPIClientNotReady, err)
	}

	token, ok := secret.Data["token"]
	if !ok || len(token) == 0 {
		return "", fmt.Errorf("%w: static API key secret token is missing", ErrAPIClientNotReady)
	}

	return string(token), nil
}

// GetStaticAPIKeySecret reads the instance's static API key Secret from the cache, and from
// the API server only when the cache has no copy: just after the Secret was created, or once
// its managed-by label is removed, which drops it from the cache. A nil cached skips the cache.
func GetStaticAPIKeySecret(ctx context.Context, cached, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance) (*corev1.Secret, error) {
	key := client.ObjectKey{Namespace: instance.Namespace, Name: StaticAPIKeySecretName(instance.Name)}
	secret := &corev1.Secret{}
	if cached != nil {
		err := cached.Get(ctx, key, secret)
		if err == nil {
			return secret, nil
		}
		if !apierrors.IsNotFound(err) {
			return nil, err
		}
	}
	if apiReader == nil {
		return nil, errors.New("apiReader is nil")
	}
	if err := apiReader.Get(ctx, key, secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// StaticAPIKeySecretName returns the secret name for the instance's static API key.
func StaticAPIKeySecretName(instanceName string) string {
	return fmt.Sprintf("%s-static-api-key", instanceName)
}

// InternalServiceURL returns the internal Kubernetes service URL for the instance.
// Pocket-ID serves either plaintext or TLS on the one port, so spec.tls decides the scheme.
func InternalServiceURL(instance *pocketidinternalv1alpha1.PocketIDInstance) string {
	scheme := "http"
	if instance.Spec.TLS != nil {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s.%s.svc:1411", scheme, instance.Name, instance.Namespace)
}
