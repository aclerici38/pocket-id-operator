/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package user

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	UserFinalizer = "pocketid.internal/user-finalizer"
	// legacyUserGroupRefFinalizer was added to users that a user group referenced. It is only removed now.
	legacyUserGroupRefFinalizer = "pocketid.internal/user-group-finalizer"
	// DefaultLoginTokenExpiryMin must stay above 15 for a full-length token
	DefaultLoginTokenExpiryMin = 60
	loginTokenTTL              = DefaultLoginTokenExpiryMin * time.Minute
	apiKeysPageSize            = 100

	// DeleteFromPocketIDAnnotation when set to "true" will delete the user from Pocket-ID
	// when the PocketIDUser resource is deleted from Kubernetes. By default, users are
	// NOT deleted from Pocket-ID when the resource is deleted.
	DeleteFromPocketIDAnnotation = "pocketid.internal/delete-from-pocket-id"

	// GenerateLoginCodeAnnotation when set to "true" generates a one-time login code, and is then removed.
	GenerateLoginCodeAnnotation = "pocketid.internal/generate-login-code"
)

// Reconciler reconciles a PocketIDUser object
type Reconciler struct {
	common.BaseReconciler

	// apiKeysChecked holds the UIDs of users whose keys this process has compared with Pocket-ID,
	// so a restart or rollout checks every user's keys once.
	apiKeysChecked sync.Map
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusers,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusers/status,verbs=patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusers/finalizers,verbs=update
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusergroups,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get,roleName=pocket-id-operator-secret-refs-role
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=list;watch;create;update;patch;delete,roleName=pocket-id-operator-secrets-create-role

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	user := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := r.Get(ctx, req.NamespacedName, user); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDUser", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDUser", "name", user.Name)

	if !user.DeletionTimestamp.IsZero() {
		return r.ReconcileDelete(ctx, user)
	}

	// Runs before anything that needs Pocket-ID, so an outage can't keep an expired code around.
	if err := r.cleanupLoginCode(ctx, user); err != nil {
		log.Error(err, "Failed to clean up login code")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	instance, err := common.SelectInstance(ctx, r.Client, user.Spec.InstanceSelector)
	if err != nil {
		log.Error(err, "Failed to select PocketIDInstance")
		_ = r.SetReadyCondition(ctx, user, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if err := common.AddFinalizer(ctx, r.Client, user, UserFinalizer); err != nil {
		log.Error(err, "Failed to add user finalizer")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	// Validate instance is ready using base reconciler
	if !r.ValidateInstanceReady(ctx, user, instance) {
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	apiClient, result, err := r.GetAPIClientOrRequeue(ctx, user, instance)
	if result != nil {
		return *result, err
	}

	// No user ID yet, create or adopt
	if user.Status.UserID == "" {
		requeue, err := r.createOrAdoptUser(ctx, user, apiClient)
		if err != nil {
			log.Error(err, "Failed to create or adopt user")
			_ = r.SetReadyCondition(ctx, user, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
			return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
		}
		if requeue {
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		return common.ApplyResync(ctrl.Result{}), nil
	}

	pUser, err := r.pushUserState(ctx, user, apiClient)
	if err != nil {
		if pocketid.IsNotFoundError(err) {
			log.Info("User was deleted externally, will recreate", "userID", user.Status.UserID)
			metrics.ExternalDeletions.WithLabelValues("PocketIDUser").Inc()
			if err := r.clearUserStatus(ctx, user); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		log.Error(err, "Failed to push user state")
		_ = r.SetReadyCondition(ctx, user, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.updateUserStatus(ctx, user, pUser); err != nil {
		log.Error(err, "Failed to update user status")
		reason := "ReconcileError"
		if stderrors.Is(err, errSecretConflict) {
			reason = "SecretConflict"
		}
		_ = r.SetReadyCondition(ctx, user, metav1.ConditionFalse, reason, err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if err := r.generateLoginCode(ctx, user, apiClient, instance); err != nil {
		log.Error(err, "Failed to generate login code")
		_ = r.SetReadyCondition(ctx, user, metav1.ConditionFalse, common.ErrorReason(err, "LoginCodeError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.reconcileAPIKeys(ctx, user, apiClient, instance.Namespace, instance.Name); err != nil {
		log.Error(err, "Failed to reconcile API keys")
		_ = r.SetReadyCondition(ctx, user, metav1.ConditionFalse, common.ErrorReason(err, "APIKeyError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	_ = r.SetReadyCondition(ctx, user, metav1.ConditionTrue, "Reconciled", "User and API keys are in sync")

	if code := user.Status.LoginCode; code != nil {
		return common.ApplyResync(ctrl.Result{RequeueAfter: max(time.Until(code.ExpiresAt.Time), common.RequeueImmediate)}), nil
	}
	return common.ApplyResync(ctrl.Result{}), nil
}

// ReconcileDelete handles user deletion
func (r *Reconciler) ReconcileDelete(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	r.apiKeysChecked.Delete(user.UID)

	// Check if user is referenced by user groups
	referencedByUserGroup, err := common.IsReferenced(ctx, r.Client, &pocketidinternalv1alpha1.PocketIDUserGroupList{},
		common.UserGroupUserRefIndexKey, client.ObjectKeyFromObject(user).String())
	if err != nil {
		log.Error(err, "Failed to check PocketIDUserGroup references")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if referencedByUserGroup {
		log.Info("User is referenced by PocketIDUserGroup, blocking deletion", "user", user.Name)
		// The resource still exists in Pocket-ID, so it must stay Ready for dependents to resolve it.
		_ = r.SetReadyCondition(ctx, user, metav1.ConditionTrue, "DeletionBlocked", "Deletion is blocked while referenced by a PocketIDUserGroup")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	// Only delete user from Pocket-ID if the annotation is set to "true"
	shouldDeleteFromPocketID := helpers.HasAnnotation(user, DeleteFromPocketIDAnnotation, "true")
	if user.Status.UserID != "" && !shouldDeleteFromPocketID {
		log.Info("Skipping Pocket-ID user deletion (annotation not set)", "userID", user.Status.UserID, "annotation", DeleteFromPocketIDAnnotation)
	}

	if user.Status.UserID != "" && (shouldDeleteFromPocketID || len(user.Status.APIKeys) > 0) {
		instance, err := common.SelectInstance(ctx, r.Client, user.Spec.InstanceSelector)
		if err != nil {
			if stderrors.Is(err, common.ErrNoInstance) {
				log.Info("No PocketIDInstance found; skipping Pocket-ID deletion", "userID", user.Status.UserID)
			} else {
				log.Error(err, "Failed to select PocketIDInstance for delete")
				return ctrl.Result{}, err
			}
		} else if reason, _, blocked := common.InstanceVersionBlocked(instance); blocked {
			log.Info("Instance version unknown or unsupported, delaying delete", "userID", user.Status.UserID, "reason", reason)
			return ctrl.Result{RequeueAfter: common.Requeue}, nil
		} else {
			apiClient, err := common.GetAPIClient(ctx, r.Client, r.APIReader, instance)
			if err != nil {
				if stderrors.Is(err, common.ErrAPIClientNotReady) {
					log.Info("API client not ready for delete, requeuing", "userID", user.Status.UserID)
					return ctrl.Result{RequeueAfter: common.Requeue}, nil
				}
				log.Error(err, "Failed to get API client for delete")
				return ctrl.Result{}, err
			}
			if shouldDeleteFromPocketID {
				log.Info("Deleting user from Pocket-ID", "userID", user.Status.UserID)
				// A user already gone from Pocket-ID must not hold the finalizer.
				if err := pid.Check(apiClient.DeleteUser(ctx, user.Status.UserID)); err != nil {
					if !pocketid.IsNotFoundError(err) {
						log.Error(err, "Failed to delete user from Pocket-ID")
						return ctrl.Result{}, err
					}
					log.Info("User already absent from Pocket-ID, treating delete as complete", "userID", user.Status.UserID)
				} else {
					metrics.ResourceOperations.WithLabelValues("PocketIDUser", "deleted").Inc()
				}
			} else if user.Spec.Disabled {
				log.Info("Leaving the API keys of a disabled user; Pocket-ID rejects them until it is re-enabled", "userID", user.Status.UserID)
			} else {
				// A kept user's keys would outlive the resource, so prune them all.
				// A user already gone from Pocket-ID took its keys with it.
				user.Spec.APIKeys = nil
				if err := r.reconcileAPIKeys(ctx, user, apiClient, instance.Namespace, instance.Name); err != nil && !pocketid.IsNotFoundError(err) {
					log.Error(err, "Failed to revoke API keys")
					return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
				}
			}
		}
	}

	metrics.DeleteReadinessGauge("PocketIDUser", user.Namespace, user.Name)

	if err := common.RemoveFinalizers(ctx, r.Client, user, UserFinalizer, legacyUserGroupRefFinalizer); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

// FindExistingUser checks if a user already exists in Pocket-ID.
// If id is non-empty, it looks up by ID directly. Otherwise it searches by username
// and then email. Returns the existing user if found, or nil if no match exists.
func (r *Reconciler) FindExistingUser(ctx context.Context, apiClient *pocketid.Client, id, username, email string) (*pid.UserDto, error) {
	log := logf.FromContext(ctx)

	if id != "" {
		log.Info("Looking up user by ID", "userID", id)
		existingUser, err := pid.Decode[*pid.UserDto](apiClient.GetUserByID(ctx, id))
		if err != nil {
			if pocketid.IsNotFoundError(err) {
				log.Info("User not found in Pocket-ID", "userID", id)
				return nil, nil
			}
			return nil, fmt.Errorf("get user: %w", err)
		}
		log.Info("Found existing user in Pocket-ID", "userID", id)
		return existingUser, nil
	}

	// Check if user with username already exists
	log.Info("Checking if user exists in Pocket-ID", "username", username)
	for existingUser, err := range apiClient.SearchUsers(ctx, username) {
		if err != nil {
			return nil, fmt.Errorf("list users: %w", err)
		}
		if strings.EqualFold(existingUser.Username, username) {
			log.Info("Found existing user with matching username", "username", username, "userID", existingUser.ID)
			return &existingUser, nil
		}
	}

	// Check if email already exists
	if email != "" {
		for existingUser, err := range apiClient.SearchUsers(ctx, email) {
			if err != nil {
				return nil, fmt.Errorf("list users by email: %w", err)
			}
			if strings.EqualFold(existingUser.Email, email) {
				log.Info("Found existing user with matching email", "email", email, "userID", existingUser.ID)
				return &existingUser, nil
			}
		}
	}

	return nil, nil
}

// userInput is the user's profile, resolved from spec and secrets.
type userInput struct {
	username, firstName, lastName, email, displayName string
}

// buildUserInput resolves all user fields from spec and secrets into a userInput.
func (r *Reconciler) buildUserInput(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser) (userInput, error) {
	userInfoInputSecret := userInfoInputSecretName(user)
	reader := helpers.SecretMemo(r.APIReader)
	username, err := helpers.ResolveStringValue(ctx, reader, user.Namespace, user.Spec.Username, userInfoInputSecret, UserInfoSecretKeyUsername)
	if err != nil {
		return userInput{}, fmt.Errorf("resolve username: %w", err)
	}
	if username == "" {
		username = user.Name
	}

	firstName, err := helpers.ResolveStringValue(ctx, reader, user.Namespace, user.Spec.FirstName, userInfoInputSecret, UserInfoSecretKeyFirstName)
	if err != nil {
		return userInput{}, fmt.Errorf("resolve firstName: %w", err)
	}
	// FirstName is required by Pocket-ID, default to username if not set
	if firstName == "" {
		firstName = username
	}

	lastName, err := helpers.ResolveStringValue(ctx, reader, user.Namespace, user.Spec.LastName, userInfoInputSecret, UserInfoSecretKeyLastName)
	if err != nil {
		return userInput{}, fmt.Errorf("resolve lastName: %w", err)
	}

	email, err := helpers.ResolveStringValue(ctx, reader, user.Namespace, user.Spec.Email, userInfoInputSecret, UserInfoSecretKeyEmail)
	if err != nil {
		return userInput{}, fmt.Errorf("resolve email: %w", err)
	}

	displayName, err := helpers.ResolveStringValue(ctx, reader, user.Namespace, user.Spec.DisplayName, userInfoInputSecret, UserInfoSecretKeyDisplayName)
	if err != nil {
		return userInput{}, fmt.Errorf("resolve displayName: %w", err)
	}
	// Default displayName to "FirstName LastName" if not set
	if displayName == "" {
		displayName = firstName
		if lastName != "" {
			if displayName != "" {
				displayName += " "
			}
			displayName += lastName
		}
		// Fallback to username if still empty
		if displayName == "" {
			displayName = username
		}
	}

	return userInput{username: username, firstName: firstName, lastName: lastName, email: email, displayName: displayName}, nil
}

// userPatch is every profile field the operator manages. An unset emailVerified is left to
// Pocket-ID, and the ID can only be set at creation.
func userPatch(user *pocketidinternalv1alpha1.PocketIDUser, input userInput) pid.PatchUserJSONRequestBody {
	return pid.PatchUserJSONRequestBody{
		Username:      &input.username,
		FirstName:     &input.firstName,
		LastName:      &input.lastName,
		Email:         pocketid.NullIfEmpty(input.email),
		EmailVerified: user.Spec.EmailVerified,
		DisplayName:   &input.displayName,
		IsAdmin:       &user.Spec.Admin,
		Disabled:      &user.Spec.Disabled,
		Locale:        pocketid.NullIfEmpty(user.Spec.Locale),
	}
}

// emailsVerified reads the instance's emailsVerified setting, which the Pocket-ID UI also
// defaults a new user's emailVerified to.
func emailsVerified(ctx context.Context, apiClient *pocketid.Client) (bool, error) {
	configs, err := pid.Decode[[]pid.AppConfigVariableDto](apiClient.ListAllApplicationConfigurations(ctx))
	if err != nil {
		return false, fmt.Errorf("read application configuration: %w", err)
	}
	i := slices.IndexFunc(configs, func(c pid.AppConfigVariableDto) bool { return c.Key == "emailsVerified" })
	return i >= 0 && configs[i].Value == "true", nil
}

// createOrAdoptUser handles creation or adoption when no status ID exists.
// Returns (requeue, error). On success, sets the status ID and signals a requeue.
func (r *Reconciler) createOrAdoptUser(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, apiClient *pocketid.Client) (bool, error) {
	log := logf.FromContext(ctx)

	input, err := r.buildUserInput(ctx, user)
	if err != nil {
		return false, err
	}

	// A declarative ID identifies the user directly, so adopt an existing one up front
	id := user.Spec.UserID
	if id != "" {
		existing, err := r.FindExistingUser(ctx, apiClient, id, "", "")
		if err != nil {
			return false, fmt.Errorf("search for existing user by ID: %w", err)
		}
		if existing != nil {
			log.Info("Found existing user by ID, adopting", "userID", existing.ID)
			metrics.ResourceOperations.WithLabelValues("PocketIDUser", "adopted").Inc()
			return true, r.setUserID(ctx, user, existing.ID, false)
		}
	}

	patch := userPatch(user, input)
	pUser, created, err := common.CreateOrAdopt(ctx, "PocketIDUser", input.username,
		func() (*pid.UserDto, error) {
			body := pid.UserCreateDto{
				Username:      input.username,
				FirstName:     patch.FirstName,
				LastName:      patch.LastName,
				Email:         patch.Email,
				EmailVerified: patch.EmailVerified,
				DisplayName:   patch.DisplayName,
				IsAdmin:       patch.IsAdmin,
				Disabled:      patch.Disabled,
				Locale:        patch.Locale,
			}
			if body.EmailVerified == nil {
				verified, err := emailsVerified(ctx, apiClient)
				if err != nil {
					return nil, err
				}
				body.EmailVerified = &verified
			}
			// Pocket-ID generates an ID unless the spec declares one.
			if id != "" {
				body.ID = &id
			}
			return pid.Decode[*pid.UserDto](apiClient.CreateUser(ctx, body))
		},
		func() (*pid.UserDto, error) {
			return r.FindExistingUser(ctx, apiClient, id, input.username, input.email)
		},
	)
	if err != nil {
		return false, err
	}
	return true, r.setUserID(ctx, user, pUser.ID, created)
}

// pushUserState writes the spec's profile and custom claims, and returns the user as it stands
// afterwards.
func (r *Reconciler) pushUserState(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, apiClient *pocketid.Client) (pid.UserDto, error) {
	input, err := r.buildUserInput(ctx, user)
	if err != nil {
		return pid.UserDto{}, err
	}

	pUser, err := pid.Decode[pid.UserDto](apiClient.PatchUser(ctx, user.Status.UserID, userPatch(user, input)))
	if err != nil {
		return pUser, fmt.Errorf("update user: %w", err)
	}

	if pUser.CustomClaims, err = pid.Decode[[]pid.CustomClaimDto](apiClient.UpdateCustomClaimsForUser(ctx, user.Status.UserID,
		helpers.CustomClaimsToPocketID(user.Spec.CustomClaims))); err != nil {
		return pUser, fmt.Errorf("update user custom claims: %w", err)
	}
	return pUser, nil
}

// setUserID persists the user ID to status, along with a pending login code if a created user should get one.
func (r *Reconciler) setUserID(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, id string, created bool) error {
	if err := common.CheckUnmanaged(ctx, r.Client, &pocketidinternalv1alpha1.PocketIDUserList{}, user, user.Spec.InstanceSelector, id,
		func(o client.Object) (string, *metav1.LabelSelector) {
			other := o.(*pocketidinternalv1alpha1.PocketIDUser)
			return other.Status.UserID, other.Spec.InstanceSelector
		}); err != nil {
		return err
	}
	base := user.DeepCopy()
	user.Status.UserID = id
	if created && user.Spec.LoginCodeOnCreate {
		user.Status.LoginCode = &pocketidinternalv1alpha1.LoginCodeStatus{}
	}
	return common.PatchStatus(ctx, r.Client, user, base)
}

// clearUserStatus clears the UserID from status, triggering recreation on next reconcile.
func (r *Reconciler) clearUserStatus(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser) error {
	return r.ClearStatusField(ctx, user, func() {
		user.Status.UserID = ""
		user.Status.APIKeys = nil
		user.Status.LoginCode = nil
	})
}

// updateUserStatus updates the User CR status from Pocket-ID response
func (r *Reconciler) updateUserStatus(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, pUser pid.UserDto) error {
	base := user.DeepCopy()

	secretName := userInfoOutputSecretName(user.Name)
	if r.Disabled.SecretsCreate {
		logf.FromContext(ctx).Info("Skipping user data Secret because enable-secrets-create is false", "secret", secretName)
		secretName = ""
	} else if err := r.checkSecretWritable(ctx, user, secretName); err != nil {
		return err
	} else if err := ensureUserInfoSecret(ctx, r.Client, r.Scheme(), user, secretName, pUser); err != nil {
		return fmt.Errorf("ensure user info secret: %w", err)
	}

	user.Status.UserID = pUser.ID
	user.Status.UserInfoSecretName = secretName
	user.Status.IsAdmin = pUser.IsAdmin
	user.Status.Disabled = pUser.Disabled
	user.Status.Locale = pUser.Locale
	user.Status.EmailVerified = pUser.EmailVerified
	user.Status.CustomClaims = helpers.CustomClaimsFromPocketID(pUser.CustomClaims)

	return common.PatchStatus(ctx, r.Client, user, base)
}

// generateLoginCode stores a new one-time login code in a Secret if one is pending or requested by annotation.
func (r *Reconciler) generateLoginCode(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, apiClient *pocketid.Client, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	pending := user.Status.LoginCode != nil && user.Status.LoginCode.ExpiresAt == nil
	if !pending && !helpers.HasAnnotation(user, GenerateLoginCodeAnnotation, "true") {
		return nil
	}
	if r.Disabled.SecretsCreate {
		return fmt.Errorf("%w, so login codes can't be used", errSecretsCreateDisabled)
	}

	secretName := loginCodeSecretName(user.Name)
	if err := r.checkSecretWritable(ctx, user, secretName); err != nil {
		return err
	}

	expiresAt := metav1.NewTime(time.Now().Add(loginTokenTTL))
	token, err := pid.Decode[pid.TokenCreatedDto](apiClient.CreateOneTimeAccessTokenForUserAdmin(ctx, user.Status.UserID,
		pid.TokenCreateDto{TTL: new(int64(loginTokenTTL.Seconds()))}))
	if err != nil {
		return fmt.Errorf("create login code: %w", err)
	}

	data := map[string][]byte{LoginCodeSecretKeyCode: []byte(token.Token)}
	if appURL := instance.EffectiveAppURL(); appURL != "" {
		data[LoginCodeSecretKeyURL] = []byte(appURL + "/lc/" + token.Token)
	}
	if err := applyUserSecret(ctx, r.Client, r.Scheme(), user, secretName, nil, data); err != nil {
		return fmt.Errorf("write login code secret: %w", err)
	}

	base := user.DeepCopy()
	user.Status.LoginCode = &pocketidinternalv1alpha1.LoginCodeStatus{SecretName: secretName, ExpiresAt: &expiresAt}
	if err := common.PatchStatus(ctx, r.Client, user, base); err != nil {
		return err
	}
	// Removed last, so a failure above is retried.
	_, err = helpers.CheckAndRemoveAnnotation(ctx, r.Client, user, GenerateLoginCodeAnnotation, "true")
	return err
}

// cleanupLoginCode removes the login code's Secret and status, unless the code is still wanted or live.
func (r *Reconciler) cleanupLoginCode(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser) error {
	secretName := loginCodeSecretName(user.Name)
	now := metav1.Now()
	switch code := user.Status.LoginCode; {
	case code == nil:
	case code.ExpiresAt == nil && user.Spec.LoginCodeOnCreate:
		return nil
	case now.Before(code.ExpiresAt) && !r.Disabled.SecretsCreate:
		// A live code whose Secret was deleted is gone too.
		if err := r.Get(ctx, client.ObjectKey{Namespace: user.Namespace, Name: secretName}, &corev1.Secret{}); !apierrors.IsNotFound(err) {
			return err
		}
	}
	if err := r.deleteSecret(ctx, user, secretName); err != nil {
		return err
	}
	return r.ClearStatusField(ctx, user, func() { user.Status.LoginCode = nil })
}

// reconcileAPIKeys converges the user's API keys in Pocket-ID, and the Secrets holding their tokens, onto the spec.
// Keys are only managed in a session as their owner, which Pocket-ID rate-limits and may email the user about,
// so it is skipped once a reconcile of the current spec has converged them and this process has checked their tokens.
func (r *Reconciler) reconcileAPIKeys(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, apiClient *pocketid.Client, instanceNamespace, instanceName string) error {
	// Pocket-ID won't open a session for a disabled user, and keys are only managed in one.
	// Re-enabling the user changes the spec, which checks the keys again.
	if user.Spec.Disabled || (len(user.Spec.APIKeys) == 0 && len(user.Status.APIKeys) == 0) {
		return nil
	}
	if r.Disabled.SecretsCreate && len(user.Spec.APIKeys) > 0 {
		return fmt.Errorf("%w, so spec.apiKeys can't be used", errSecretsCreateDisabled)
	}
	missing := make(map[string]bool)
	tokens := make(map[string]string)
	for _, key := range user.Spec.APIKeys {
		// Fail before a session creates a key whose token can't be saved.
		secretName := apiKeySecretName(user.Name, key.Name)
		if errs := validation.IsDNS1123Subdomain(secretName); len(errs) > 0 {
			return fmt.Errorf("API key %s: invalid Secret name %q: %s", key.Name, secretName, strings.Join(errs, ", "))
		}
		token, err := r.apiKeyToken(ctx, user, key.Name)
		if err != nil {
			return err
		}
		if token == "" {
			missing[key.Name] = true
		}
		// An expired token always fails the check, and a session wouldn't change that.
		if expiresAt, _ := time.Parse(time.RFC3339, apiKeyStatus(user, key.Name).ExpiresAt); expiresAt.After(time.Now()) {
			tokens[key.Name] = token
		}
	}
	if len(missing) == 0 && apiKeysConverged(user) {
		// A new process checks the tokens rather than starting a session, which emails the user.
		if _, checked := r.apiKeysChecked.Load(user.UID); checked {
			return nil
		}
		// A rejected token is renewed like a missing one.
		for name, token := range tokens {
			valid, err := apiClient.APIKeyValid(ctx, token)
			if err != nil {
				return fmt.Errorf("check API key token: %w", err)
			}
			if !valid {
				missing[name] = true
			}
		}
		if len(missing) == 0 {
			r.apiKeysChecked.Store(user.UID, struct{}{})
			return nil
		}
	}
	err := apiClient.WithUserSession(ctx, user.Status.UserID, loginTokenTTL, func(session *pid.Client) error {
		current := make(map[string]pid.APIKeyDto)
		for key, err := range pid.All[pid.APIKeyDto](func(page int) (*http.Response, error) {
			return session.ListAPIKeys(ctx, &pid.ListAPIKeysParams{PaginationPage: &page, PaginationLimit: new(apiKeysPageSize)})
		}) {
			if err != nil {
				return fmt.Errorf("list API keys: %w", err)
			}
			current[key.ID] = key
		}

		recordOp := func(operation string) {
			metrics.APIKeyOperations.WithLabelValues(instanceNamespace, instanceName, operation).Inc()
		}
		for _, spec := range user.Spec.APIKeys {
			if err := r.reconcileAPIKey(ctx, user, session, spec, current, missing[spec.Name], recordOp); err != nil {
				return fmt.Errorf("API key %s: %w", spec.Name, err)
			}
		}
		return r.pruneAPIKeys(ctx, user, session, current, recordOp)
	})
	if err == nil {
		r.apiKeysChecked.Store(user.UID, struct{}{})
	}
	return err
}

// reconcileAPIKey creates the key if Pocket-ID doesn't have it, then pushes any drift from the spec.
func (r *Reconciler) reconcileAPIKey(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, session *pid.Client, spec pocketidinternalv1alpha1.APIKeySpec, current map[string]pid.APIKeyDto, missingToken bool, recordOp func(string)) error {
	log := logf.FromContext(ctx)

	status := apiKeyStatus(user, spec.Name)
	secretName := apiKeySecretName(user.Name, spec.Name)
	key, exists := current[status.ID]

	if !exists {
		var err error
		key, err = r.recoverAPIKey(ctx, user, session, spec.Name, secretName, current)
		if err != nil {
			return err
		}
		exists = key.ID != ""
		if exists {
			// Save the recovered ID before any renewal, so status keeps the expiry of the token in the Secret.
			status = pocketidinternalv1alpha1.APIKeyStatus{Name: spec.Name, ID: key.ID, ExpiresAt: key.ExpiresAt.Format(time.RFC3339), SecretName: secretName}
			base := user.DeepCopy()
			mergeAPIKeyStatus(user, status)
			if err := common.PatchStatus(ctx, r.Client, user, base); err != nil {
				return err
			}
		}
	}
	var issued pid.APIKeyResponseDto
	switch {
	case !exists:
		if status.ID != "" {
			log.Info("API key was deleted externally, will recreate", "name", spec.Name, "id", status.ID)
			metrics.ExternalDeletions.WithLabelValues("APIKey").Inc()
		}
		log.Info("Creating API key", "name", spec.Name)
		expiresAt, err := apiKeyExpiry(spec.ExpiresAt)
		if err != nil {
			return err
		}
		// Record intent before the POST so removal from spec can also finish an interrupted issuance.
		if status.Name == "" {
			base := user.DeepCopy()
			mergeAPIKeyStatus(user, pocketidinternalv1alpha1.APIKeyStatus{Name: spec.Name, SecretName: secretName})
			if err := common.PatchStatus(ctx, r.Client, user, base); err != nil {
				return err
			}
		}
		if issued, err = pid.Decode[pid.APIKeyResponseDto](session.CreateAPIKey(ctx, pid.APIKeyCreateDto{
			Name:        spec.Name,
			ExpiresAt:   expiresAt,
			Description: pocketid.NullIfEmpty(issuanceMarker(user, spec.Name)),
			Scopes:      spec.Scopes,
		})); err != nil {
			return fmt.Errorf("create API key: %w", err)
		}
		recordOp("created")
	// Status records the expiry whose token was saved, so a renewal whose token never reached the Secret is retried.
	case missingToken || expiryDrifted(spec.ExpiresAt, key.ExpiresAt.Format(time.RFC3339)) || expiryDrifted(spec.ExpiresAt, status.ExpiresAt):
		log.Info("Renewing API key", "name", spec.Name, "expiresAt", spec.ExpiresAt)
		expiresAt, err := apiKeyExpiry(spec.ExpiresAt)
		if err != nil {
			return err
		}
		// Pocket-ID only renews to a future expiry, so an expired key takes the default.
		if missingToken && spec.ExpiresAt == "" && key.ExpiresAt.After(time.Now()) {
			expiresAt = key.ExpiresAt
		}
		if issued, err = pid.Decode[pid.APIKeyResponseDto](session.RenewAPIKey(ctx, key.ID, pid.APIKeyRenewDto{
			ExpiresAt:        expiresAt,
			GracePeriodHours: new(0),
		})); err != nil {
			return fmt.Errorf("renew API key: %w", err)
		}
		recordOp("renewed")
	}
	if issued.Token != "" {
		key = issued.APIKey
		if err := ensureAPIKeySecret(ctx, r.Client, r.Scheme(), user, secretName, key.ID, issued.Token); err != nil {
			return fmt.Errorf("write token secret: %w", err)
		}
	}

	saveStatus := func() error {
		lastUsedAt := ""
		if key.LastUsedAt != nil {
			lastUsedAt = key.LastUsedAt.Format(time.RFC3339)
		}
		base := user.DeepCopy()
		mergeAPIKeyStatus(user, pocketidinternalv1alpha1.APIKeyStatus{
			Name:       spec.Name,
			ID:         key.ID,
			CreatedAt:  key.CreatedAt.Format(time.RFC3339),
			ExpiresAt:  key.ExpiresAt.Format(time.RFC3339),
			LastUsedAt: lastUsedAt,
			SecretName: secretName,
		})
		return common.PatchStatus(ctx, r.Client, user, base)
	}
	// Clear the recovery marker only after status holds the ID.
	if key.Description == issuanceMarker(user, spec.Name) {
		if err := saveStatus(); err != nil {
			return err
		}
	}

	if key.Name != spec.Name || key.Description != spec.Description || !scopesEqual(key.Scopes, spec.Scopes) {
		log.Info("Updating API key", "name", spec.Name)
		updated, err := pid.Decode[pid.APIKeyDto](session.PatchAPIKey(ctx, key.ID, pid.PatchAPIKeyJSONRequestBody{
			Name:        &spec.Name,
			Description: pocketid.NullIfEmpty(spec.Description),
			Scopes:      &spec.Scopes,
		}))
		if err != nil {
			return fmt.Errorf("update API key: %w", err)
		}
		key = updated
		recordOp("updated")
	}

	return saveStatus()
}

// apiKeyExpiry returns the spec's expiry, or the default when it sets none.
func apiKeyExpiry(spec string) (time.Time, error) {
	if spec == "" {
		return pocketid.DefaultAPIKeyExpiry(), nil
	}
	expiresAt, err := time.Parse(time.RFC3339, spec)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse expiresAt: %w", err)
	}
	return expiresAt, nil
}

// revokeAPIKey revokes an API key, treating one that's already gone as revoked.
func revokeAPIKey(ctx context.Context, session *pid.Client, id string) error {
	if err := pid.Check(session.RevokeAPIKey(ctx, id)); err != nil && !pocketid.IsNotFoundError(err) {
		return fmt.Errorf("revoke API key: %w", err)
	}
	return nil
}

func issuanceMarker(user *pocketidinternalv1alpha1.PocketIDUser, name string) string {
	return fmt.Sprintf("pocketid.internal/pending/%s/%s", user.UID, name)
}

// Until status holds the ID, recover the key whose token the Secret holds, revoking a pending issuance it doesn't.
func (r *Reconciler) recoverAPIKey(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, session *pid.Client, name, secretName string, current map[string]pid.APIKeyDto) (pid.APIKeyDto, error) {
	secret := &corev1.Secret{}
	err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: user.Namespace, Name: secretName}, secret)
	if client.IgnoreNotFound(err) != nil {
		return pid.APIKeyDto{}, err
	}
	savedID := ""
	if err == nil && metav1.IsControlledBy(secret, user) && len(secret.Data[APIKeySecretKey]) > 0 {
		savedID = secret.Annotations[apiKeyIDAnnotation]
	}
	pending, err := pendingAPIKey(user, name, current)
	if err != nil {
		return pid.APIKeyDto{}, err
	}
	if pending.ID != "" && pending.ID != savedID {
		if err := revokeAPIKey(ctx, session, pending.ID); err != nil {
			return pid.APIKeyDto{}, err
		}
	}
	return current[savedID], nil
}

func pendingAPIKey(user *pocketidinternalv1alpha1.PocketIDUser, name string, current map[string]pid.APIKeyDto) (pid.APIKeyDto, error) {
	var found pid.APIKeyDto
	marker := issuanceMarker(user, name)
	for _, key := range current {
		if key.Name == name && key.Description == marker {
			if found.ID != "" {
				return found, fmt.Errorf("multiple pending issuances for API key %q", name)
			}
			found = key
		}
	}
	return found, nil
}

// pruneAPIKeys revokes the keys recorded in status that are no longer in the spec.
func (r *Reconciler) pruneAPIKeys(ctx context.Context, user *pocketidinternalv1alpha1.PocketIDUser, session *pid.Client, current map[string]pid.APIKeyDto, recordOp func(string)) error {
	log := logf.FromContext(ctx)

	wantedKeys := make(map[string]bool, len(user.Spec.APIKeys))
	for _, spec := range user.Spec.APIKeys {
		wantedKeys[spec.Name] = true
	}

	for _, keyStatus := range slices.Clone(user.Status.APIKeys) {
		name := keyStatus.Name
		if wantedKeys[name] {
			continue
		}

		log.Info("Deleting API key", "name", name)
		id := keyStatus.ID
		if _, exists := current[id]; !exists {
			pending, err := pendingAPIKey(user, name, current)
			if err != nil {
				return err
			}
			if pending.ID != "" {
				id = pending.ID
			}
		}
		if id != "" {
			if err := revokeAPIKey(ctx, session, id); err != nil {
				return fmt.Errorf("delete API key %s: %w", name, err)
			}
			recordOp("deleted")
		}

		// Keep the status entry on failure so the next reconcile retries the delete.
		if keyStatus.SecretName != "" {
			if err := r.deleteSecret(ctx, user, keyStatus.SecretName); err != nil {
				return err
			}
		}

		base := user.DeepCopy()
		user.Status.APIKeys = slices.DeleteFunc(user.Status.APIKeys, func(k pocketidinternalv1alpha1.APIKeyStatus) bool {
			return k.Name == name
		})
		if err := common.PatchStatus(ctx, r.Client, user, base); err != nil {
			return fmt.Errorf("update status after deleting API key %s: %w", name, err)
		}
	}

	return nil
}

// apiKeysConverged reports whether every key in the spec has been created, and Ready says the current spec was reconciled.
func apiKeysConverged(user *pocketidinternalv1alpha1.PocketIDUser) bool {
	if len(user.Spec.APIKeys) != len(user.Status.APIKeys) {
		return false
	}
	for _, spec := range user.Spec.APIKeys {
		if apiKeyStatus(user, spec.Name).ID == "" {
			return false
		}
	}
	ready := meta.FindStatusCondition(user.Status.Conditions, "Ready")
	return ready != nil && ready.Status == metav1.ConditionTrue && ready.ObservedGeneration == user.Generation
}

func apiKeyStatus(user *pocketidinternalv1alpha1.PocketIDUser, name string) pocketidinternalv1alpha1.APIKeyStatus {
	for _, status := range user.Status.APIKeys {
		if status.Name == name {
			return status
		}
	}
	return pocketidinternalv1alpha1.APIKeyStatus{}
}

// expiryDrifted reports whether an explicit expiry in the spec differs from the key's.
// An unparsable one counts as drift so Pocket-ID's rejection of it surfaces. Sqlite stores whole seconds.
func expiryDrifted(desired, actual string) bool {
	if desired == "" {
		return false
	}
	want, wantErr := time.Parse(time.RFC3339, desired)
	got, gotErr := time.Parse(time.RFC3339, actual)
	return wantErr != nil || gotErr != nil || !want.Truncate(time.Second).Equal(got.Truncate(time.Second))
}

// scopesEqual compares scopes as sets, since Pocket-ID sorts and dedupes the scopes it stores.
func scopesEqual(a, b []string) bool {
	return slices.Equal(slices.Compact(slices.Sorted(slices.Values(a))), slices.Compact(slices.Sorted(slices.Values(b))))
}

// loginCodeRequested passes an update that sets the generate-login-code annotation, which doesn't bump the generation.
func loginCodeRequested() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		return !helpers.HasAnnotation(e.ObjectOld, GenerateLoginCodeAnnotation, "true") &&
			helpers.HasAnnotation(e.ObjectNew, GenerateLoginCodeAnnotation, "true")
	}}
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDUser{}, builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, loginCodeRequested())))
	if !r.Disabled.SecretsCreate {
		b = b.Owns(&corev1.Secret{}, builder.WithPredicates(common.OwnedSecretChanged()))
	}
	return b.
		Watches(&pocketidinternalv1alpha1.PocketIDInstance{}, common.EnqueueInstanceDependents(r.Client, &pocketidinternalv1alpha1.PocketIDUserList{}),
			builder.WithPredicates(common.InstanceBecameUsable())).
		Named("pocketiduser").
		Complete(r)
}
