package user

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	corev1apply "k8s.io/client-go/applyconfigurations/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
)

const (
	APIKeySecretKey    = "token"
	apiKeyIDAnnotation = "pocketid.internal/api-key-id"

	LoginCodeSecretKeyCode = "code"
	LoginCodeSecretKeyURL  = "url"

	UserInfoSecretKeyUsername    = "username"
	UserInfoSecretKeyFirstName   = "firstName"
	UserInfoSecretKeyLastName    = "lastName"
	UserInfoSecretKeyEmail       = "email"
	UserInfoSecretKeyDisplayName = "displayName"
)

func userInfoInputSecretName(user *pocketidinternalv1alpha1.PocketIDUser) string {
	if user.Spec.UserInfoSecretRef == nil {
		return ""
	}
	return user.Spec.UserInfoSecretRef.Name
}

func userInfoOutputSecretName(userName string) string {
	return fmt.Sprintf("%s-user-data", userName)
}

var errSecretConflict = errors.New("user Secret conflict")

// checkSecretWritable returns errSecretConflict when the Secret at name exists and isn't controlled by the user.
// The cache holds only managed Secrets, so a miss is confirmed against the API server.
func (r *Reconciler) checkSecretWritable(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, name string) error {
	key := client.ObjectKey{Namespace: user.Namespace, Name: name}
	secret := &corev1.Secret{}
	err := r.Get(ctx, key, secret)
	if apierrors.IsNotFound(err) {
		err = r.APIReader.Get(ctx, key, secret)
	}
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !metav1.IsControlledBy(secret, user) {
		return fmt.Errorf("%w: Secret %s belongs to another owner", errSecretConflict, name)
	}
	return nil
}

// applyUserSecret applies a Secret owned by the user.
func applyUserSecret(ctx context.Context, c client.Client, scheme *runtime.Scheme, user *pocketidinternalv1alpha1.PocketIDUser, name string, annotations map[string]string, data map[string][]byte) error {
	ownerRef, err := common.ControllerOwnerReference(user, scheme)
	if err != nil {
		return err
	}

	return common.Apply(ctx, c, corev1apply.Secret(name, user.Namespace).
		WithLabels(common.ManagedByLabels(nil)).
		WithOwnerReferences(ownerRef).
		WithType(corev1.SecretTypeOpaque).
		WithAnnotations(annotations).
		WithData(data))
}

func ensureAPIKeySecret(ctx context.Context, c client.Client, scheme *runtime.Scheme, user *pocketidinternalv1alpha1.PocketIDUser, secretName, id, token string) error {
	return applyUserSecret(ctx, c, scheme, user, secretName, map[string]string{apiKeyIDAnnotation: id}, map[string][]byte{APIKeySecretKey: []byte(token)})
}

func mergeAPIKeyStatus(user *pocketidinternalv1alpha1.PocketIDUser, keyStatus pocketidinternalv1alpha1.APIKeyStatus) {
	for i := range user.Status.APIKeys {
		if user.Status.APIKeys[i].Name == keyStatus.Name {
			user.Status.APIKeys[i] = keyStatus
			return
		}
	}

	user.Status.APIKeys = append(user.Status.APIKeys, keyStatus)
}

func ensureUserInfoSecret(ctx context.Context, c client.Client, scheme *runtime.Scheme, user *pocketidinternalv1alpha1.PocketIDUser, secretName string, pUser pid.UserDto) error {
	return applyUserSecret(ctx, c, scheme, user, secretName, nil, map[string][]byte{
		UserInfoSecretKeyUsername:    []byte(pUser.Username),
		UserInfoSecretKeyFirstName:   []byte(pUser.FirstName),
		UserInfoSecretKeyLastName:    []byte(pUser.LastName),
		UserInfoSecretKeyEmail:       []byte(pUser.Email),
		UserInfoSecretKeyDisplayName: []byte(pUser.DisplayName),
	})
}

var errSecretsCreateDisabled = errors.New("creating Secrets is disabled in the operator")

// deleteSecret deletes a Secret the user owns, or leaves it to garbage collection when creating Secrets is disabled.
func (r *Reconciler) deleteSecret(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, name string) error {
	if r.Disabled.SecretsCreate {
		return nil
	}
	return helpers.DeleteSecretIfManaged(ctx, r.Client, user, name)
}

func loginCodeSecretName(user string) string { return user + "-login-code" }

func apiKeySecretName(user, key string) string { return user + "-" + key + "-key" }

// Confirm a missing token live before renewing: a Secret that lost its managed-by label drops out
// of the cache, and that miss must not invalidate a working token.
func (r *Reconciler) apiKeyToken(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, name string) (string, error) {
	key := client.ObjectKey{Namespace: user.Namespace, Name: apiKeySecretName(user.Name, name)}
	secret := &corev1.Secret{}
	err := r.Get(ctx, key, secret)
	if client.IgnoreNotFound(err) != nil {
		return "", err
	}
	if err != nil || len(secret.Data[APIKeySecretKey]) == 0 {
		if err := r.APIReader.Get(ctx, key, secret); err != nil {
			return "", client.IgnoreNotFound(err)
		}
	}
	if !metav1.IsControlledBy(secret, user) {
		return "", fmt.Errorf("API key Secret %s belongs to another owner", key)
	}
	return string(secret.Data[APIKeySecretKey]), nil
}
