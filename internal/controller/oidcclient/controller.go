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

package oidcclient

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"github.com/oapi-codegen/nullable"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	oidcClientFinalizer          = "pocketid.internal/oidc-client-finalizer"
	UserGroupOIDCClientFinalizer = "pocketid.internal/user-group-oidc-client-finalizer"
	lastRotatedAtAnnotation      = "pocketid.internal/last-rotated-at"
	// lastScheduledRotationAtAnnotation records only scheduled rotations and is the sole driver
	// of the instance-wide min-spacing aggregate. Manual rotations update lastRotatedAtAnnotation
	// (which gates the per-client interval) but deliberately leave this one untouched, so an
	// out-of-band rotation never perturbs the instance's scheduled-rotation spacing.
	lastScheduledRotationAtAnnotation = "pocketid.internal/last-scheduled-rotation-at"
	// regenerateClientSecretAnnotation is set by a user to force an immediate secret
	// rotation, bypassing the scheduled-rotation gates.
	regenerateClientSecretAnnotation = "pocketid.internal/regenerate-client-secret"
	// refreshClientMetadataAnnotation is set by a user to force a CIMD client to re-fetch
	// its metadata document ahead of the cache TTL.
	refreshClientMetadataAnnotation = "pocketid.internal/refresh-client-metadata"

	// failedLogoURLTTL is how long a URL Pocket-ID refused stays suppressed.
	failedLogoURLTTL = 24 * time.Hour
	// scimSyncTimeout bounds the inline SCIM sync, so a slow endpoint can't stall the controller.
	scimSyncTimeout = 30 * time.Second
)

// errAwaitingCIMD reports that a metadata-document client does not exist in Pocket-ID yet.
// The row appears when the app first authorizes, so this is a normal waiting state rather
// than a misconfiguration, and it is requeued on the resync interval instead of the much
// shorter error interval.
var errAwaitingCIMD = stderrors.New(
	"CIMD client does not exist yet; Pocket-ID creates it on the app's first authorization request")

// errSecretConflict reports a credentials Secret this client cannot write: one the operator
// doesn't manage, or one another resource controls.
var errSecretConflict = stderrors.New("credentials Secret conflict")

// Reconciler reconciles a PocketIDOIDCClient object
type Reconciler struct {
	client.Client
	common.BaseReconciler
	APIReader client.Reader
	Scheme    *runtime.Scheme

	// DefaultAutoGenerateLogos is the default for logo.autoGenerate when not set per-client (from AUTOGENERATE_LOGOS env var).
	DefaultAutoGenerateLogos bool
	// DefaultLogoTemplate is the URL template for light logos (from DEFAULT_LOGO_URL env var).
	// Empty means no light logo is generated.
	DefaultLogoTemplate string
	// DefaultDarkLogoTemplate is the same for dark logos (from DEFAULT_DARK_LOGO_URL env var).
	DefaultDarkLogoTemplate string

	// failedLogoURLs records logo URLs Pocket-ID refused, which are not retried until the whole set is dropped on the failedLogoURLTTL deadline below.
	// This is safe as long as max concurrent reconciles is 1
	failedLogoURLs map[string]struct{}
	// failedLogoURLsResetAt is when failedLogoURLs was last dropped. The zero value expires immediately, so the first reconcile after startup stamps it.
	failedLogoURLsResetAt time.Time

	// pendingInitialMint marks clients created (not adopted) by the operator whose client
	// secret has not yet been stored. It lets storeClientSecret=false permit the one-time
	// initial mint for brand-new clients while never regenerating pre-existing credentials.
	// The value is the secret Pocket-ID generated with the client, if any, which the initial
	// mint adopts rather than minting another.
	pendingInitialMint map[types.NamespacedName]*pid.OIDCClientSecretCreatedDto
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidoidcclients,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidoidcclients/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidoidcclients/finalizers,verbs=update
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusergroups,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusers,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidapis,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidclaimmappingpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=configmaps,verbs=get

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	r.EnsureClient(r.Client)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := r.Get(ctx, req.NamespacedName, oidcClient); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDOIDCClient", req.Namespace, req.Name)
			metrics.DeleteOIDCClientAllowedGroupCount(req.Namespace, req.Name)
			metrics.DeleteOIDCClientPKCESupported(req.Namespace, req.Name)
			metrics.DeleteOIDCClientRotationMetrics(req.Namespace, req.Name)
			delete(r.pendingInitialMint, req.NamespacedName)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDOIDCClient", "name", oidcClient.Name)

	if !oidcClient.DeletionTimestamp.IsZero() {
		return r.ReconcileDelete(ctx, oidcClient)
	}

	updatedFinalizers, err := r.ReconcileOIDCClientFinalizers(ctx, oidcClient)
	if err != nil {
		log.Error(err, "Failed to reconcile OIDC client finalizers")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if updatedFinalizers {
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	instance, err := common.SelectInstance(ctx, r.Client, oidcClient.Spec.InstanceSelector)
	if err != nil {
		log.Error(err, "Failed to select PocketIDInstance")
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if validationResult := r.ValidateInstanceReady(ctx, oidcClient, instance); validationResult.ShouldRequeue {
		return ctrl.Result{RequeueAfter: validationResult.RequeueAfter}, validationResult.Error
	}

	apiClient, result, err := r.GetAPIClientOrRequeue(ctx, oidcClient, instance)
	if result != nil {
		return *result, err
	}

	if err := r.refreshClientMetadata(ctx, oidcClient, apiClient); err != nil {
		log.Error(err, "Failed to refresh client metadata document")
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, "MetadataRefreshError", err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	// No client ID yet, create or adopt
	if oidcClient.Status.ClientID == "" {
		requeue, err := r.createOrAdoptOIDCClient(ctx, oidcClient, apiClient)
		if stderrors.Is(err, errAwaitingCIMD) {
			// The first authorization creates the client but fails any API scope granted per
			// client, so adopt promptly to let the retry succeed.
			log.V(1).Info("Waiting for Pocket-ID to materialize the CIMD client", "clientID", oidcClient.Spec.ClientID)
			_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, reconcileErrorReason(err), err.Error())
			return ctrl.Result{RequeueAfter: common.Requeue}, nil
		}
		if err != nil {
			log.Error(err, "Failed to create or adopt OIDC client")
			_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, reconcileErrorReason(err), err.Error())
			return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
		}
		if requeue {
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		return common.ApplyResync(ctrl.Result{}), nil
	}

	current, err := r.pushOIDCClientState(ctx, oidcClient, apiClient)
	if err != nil {
		if pocketid.IsNotFoundError(err) && !pocketid.IsClaimMappingPolicyNotFoundError(err) {
			log.Info("OIDC client was deleted externally, will recreate", "clientID", oidcClient.Status.ClientID)
			metrics.ExternalDeletions.WithLabelValues("PocketIDOIDCClient").Inc()
			if err := r.clearClientStatus(ctx, oidcClient); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		log.Error(err, "Failed to push OIDC client state")
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, reconcileErrorReason(err), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.UpdateOIDCClientStatus(ctx, oidcClient, current); err != nil {
		log.Error(err, "Failed to update OIDC client status")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	secrets := current.Credentials.Secrets
	if !isPublicClient(oidcClient) {
		metrics.OIDCClientSecretCount.WithLabelValues(oidcClient.Namespace, oidcClient.Name).Set(float64(len(secrets)))
	}

	if err := r.ReconcileSCIM(ctx, oidcClient, apiClient); err != nil {
		log.Error(err, "Failed to reconcile SCIM service provider")
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, "SCIMReconcileError", err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.ReconcileAPIAccess(ctx, oidcClient, apiClient); err != nil {
		log.Error(err, "Failed to reconcile API access")
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, "APIAccessReconcileError", err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	declared, err := r.SyncDeclaredClientSecret(ctx, oidcClient, apiClient, secrets)
	if err != nil {
		log.Error(err, "Failed to sync declared client secret")
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, "ClientSecretSyncError", err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, secrets, declared); err != nil {
		log.Error(err, "Failed to reconcile OIDC client secret")
		reason := "SecretReconcileError"
		if stderrors.Is(err, errSecretConflict) {
			reason = "SecretConflict"
		}
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, reason, err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.clearRegenerateClientSecretAnnotation(ctx, oidcClient); err != nil {
		log.Error(err, "Failed to remove regenerate-client-secret annotation")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if oidcClient.Spec.SCIM != nil {
		if err := syncSCIM(ctx, apiClient, oidcClient.Status.SCIMProviderID); err != nil {
			log.Error(err, "Failed to sync SCIM service provider")
			_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionFalse, "SCIMSyncError", err.Error())
			return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
		}
	}

	_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionTrue, "Reconciled", "OIDC client is in sync")

	if r.logoDeletePending(oidcClient) {
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	return common.ApplyResync(ctrl.Result{}), nil
}

// clearRegenerateClientSecretAnnotation services the regenerate-client-secret annotation and
// records why the request was honoured or ignored. The annotation is removed even when it was
// ignored, so it cannot fire unexpectedly once the condition that ignored it no longer holds.
func (r *Reconciler) clearRegenerateClientSecretAnnotation(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) error {
	removed, err := helpers.CheckAndRemoveAnnotation(ctx, r.Client, oidcClient, regenerateClientSecretAnnotation, "true")
	if err != nil || !removed {
		return err
	}

	log := logf.FromContext(ctx)
	switch {
	case hasDeclaredClientSecret(oidcClient):
		log.Info("Removed regenerate-client-secret annotation without regenerating: spec.clientSecretRef is set")
	case !storeClientSecret(oidcClient):
		log.Info("Removed regenerate-client-secret annotation without regenerating: secret.storeClientSecret is false")
	default:
		log.Info("Removed regenerate-client-secret annotation after secret regeneration")
	}
	return nil
}

// refreshClientMetadata services the refresh-client-metadata annotation by forcing an
// adopted CIMD client to re-fetch its metadata document ahead of the cache TTL.
func (r *Reconciler) refreshClientMetadata(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apiClient *pocketid.Client) error {
	removed, err := helpers.CheckAndRemoveAnnotation(ctx, r.Client, oidcClient, refreshClientMetadataAnnotation, "true")
	if err != nil || !removed {
		return err
	}

	id := oidcClient.Status.ClientID
	if id == "" {
		return stderrors.New("cannot refresh client metadata: the client has not been adopted yet")
	}

	if err := pid.Check(apiClient.RefreshClientMetadataDocument(ctx, pid.OIDCClientID(id))); err != nil {
		return fmt.Errorf("refresh client metadata document: %w", err)
	}

	logf.FromContext(ctx).Info("Refreshed client metadata document", "clientID", id)
	return nil
}

// findExistingOIDCClient returns the ID of the client to adopt, or "" if there is none.
// With specClientID set it looks the client up directly; otherwise it takes an exact name
// match. A CIMD client is only ever adopted through an explicit spec.clientID: name matches
// skip them so a document-supplied client_name colliding with a CR name cannot silently pull
// an unrelated self-registered client under management.
func (r *Reconciler) findExistingOIDCClient(ctx context.Context, apiClient *pocketid.Client, specClientID, name string) (string, error) {
	log := logf.FromContext(ctx)

	if specClientID != "" {
		log.Info("Looking up OIDC client by ID", "clientID", specClientID)
		existing, err := pid.Decode[pid.OIDCClientWithAllowedUserGroupsDto](apiClient.GetOIDCClient(ctx, pid.OIDCClientID(specClientID)))
		if err != nil {
			if pocketid.IsNotFoundError(err) {
				log.Info("OIDC client not found in Pocket-ID", "clientID", specClientID)
				return "", nil
			}
			return "", fmt.Errorf("get OIDC client: %w", err)
		}
		log.Info("Found existing OIDC client in Pocket-ID", "clientID", specClientID)
		return existing.ID, nil
	}

	log.Info("Searching for OIDC client by name", "name", name)
	for c, err := range pid.All[pid.OIDCClientWithAllowedGroupsDto](func(page int) (*http.Response, error) {
		return apiClient.ListOIDCClients(ctx, &pid.ListOIDCClientsParams{Search: &name, PaginationPage: &page})
	}) {
		if err != nil {
			return "", fmt.Errorf("list OIDC clients: %w", err)
		}
		if c.Name != name {
			continue
		}
		// A CIMD client's name comes from a document the app publishes about itself, so a
		// collision is not the operator's to resolve: skipping keeps a self-registered app
		// from blocking an unrelated client that only ever wanted to be created by name.
		if c.ClientType == pocketid.ClientTypeCIMD {
			log.Info("Skipping CIMD client with matching name; set spec.clientID to its metadata document URL to manage it",
				"name", name, "clientID", c.ID)
			continue
		}
		log.Info("Found existing OIDC client with matching name", "name", name, "clientID", c.ID)
		return c.ID, nil
	}

	log.Info("No OIDC client found with matching name", "name", name)
	return "", nil
}

// createOrAdoptOIDCClient handles creation or adoption when no ID exists in the status.
// Returns (requeue, error). On success, sets the status ID and signals a requeue so the
// next reconcile pushes the spec.
func (r *Reconciler) createOrAdoptOIDCClient(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apiClient *pocketid.Client) (bool, error) {
	log := logf.FromContext(ctx)

	identities, err := r.federatedIdentities(ctx, oidcClient)
	if err != nil {
		return false, err
	}

	// Aggregate all allowed groups
	groupIDs, err := r.aggregateAllowedUserGroupIDs(ctx, oidcClient, apiClient)
	if err != nil {
		return false, fmt.Errorf("aggregate allowed user groups: %w", err)
	}

	resourceID := oidcClient.Spec.ClientID
	if resourceID == "" {
		resourceID = "(auto-generated)"
	}

	name := oidcClientName(oidcClient)

	// When spec.clientID is not set, search by name first to adopt
	if oidcClient.Spec.ClientID == "" {
		log.Info("No clientID specified, searching for existing OIDC client by name", "name", name)
		existingID, err := r.findExistingOIDCClient(ctx, apiClient, "", name)
		if err != nil {
			return false, fmt.Errorf("search for existing OIDC client by name: %w", err)
		}
		if existingID != "" {
			log.Info("Found existing OIDC client by name, adopting", "name", name, "clientID", existingID)
			metrics.ResourceOperations.WithLabelValues("PocketIDOIDCClient", "adopted").Inc()
			if err := r.setClientID(ctx, oidcClient, existingID); err != nil {
				return false, err
			}
			return true, nil
		}
		log.Info("No existing OIDC client found by name, creating new", "name", name)
	}

	// Pocket-ID materializes a CIMD client from its metadata document on the app's first
	// authorization request; the operator can only ever adopt one. Falling through to
	// CreateOrAdopt would try to register a standard client under the document URL.
	if pocketid.LooksLikeCIMDID(oidcClient.Spec.ClientID) {
		existingID, err := r.findExistingOIDCClient(ctx, apiClient, oidcClient.Spec.ClientID, name)
		if err != nil {
			return false, err
		}
		if existingID == "" {
			return false, errAwaitingCIMD
		}
		log.Info("Adopting CIMD client", "clientID", existingID)
		metrics.ResourceOperations.WithLabelValues("PocketIDOIDCClient", "adopted").Inc()
		if err := r.setClientID(ctx, oidcClient, existingID); err != nil {
			return false, err
		}
		return true, nil
	}

	result, err := common.CreateOrAdopt(ctx, common.CreateOrAdoptConfig[*pid.OIDCClientCreatedDto]{
		ResourceKind: "OIDC client",
		ResourceID:   resourceID,
		Create: func() (*pid.OIDCClientCreatedDto, error) {
			return pid.Decode[*pid.OIDCClientCreatedDto](apiClient.CreateOIDCClient(ctx,
				oidcClientCreate(oidcClient, oidcClientPatch(oidcClient, len(groupIDs) > 0, identities))))
		},
		// Only the ID of an adopted client is used.
		FindExisting: func() (*pid.OIDCClientCreatedDto, error) {
			id, err := r.findExistingOIDCClient(ctx, apiClient, oidcClient.Spec.ClientID, name)
			if id == "" {
				return nil, err
			}
			return &pid.OIDCClientCreatedDto{ID: id}, nil
		},
		IsNil: func(c *pid.OIDCClientCreatedDto) bool {
			return c == nil
		},
	})
	if err != nil {
		return false, err
	}

	if result.Resource == nil {
		return true, nil
	}

	operation := "adopted"
	if result.IsNewlyCreated {
		operation = "created"
		// A brand-new client has no externally-managed secret to protect, so the initial
		// mint is allowed even when storeClientSecret is false. A declared secret is pushed
		// by SyncDeclaredClientSecret instead, so one must never be minted for it.
		if !hasDeclaredClientSecret(oidcClient) {
			if r.pendingInitialMint == nil {
				r.pendingInitialMint = make(map[types.NamespacedName]*pid.OIDCClientSecretCreatedDto)
			}
			// The generated secret is only adopted when its value came back with it.
			initial := result.Resource.CreatedSecret
			if initial != nil && initial.Secret == "" {
				initial = nil
			}
			r.pendingInitialMint[client.ObjectKeyFromObject(oidcClient)] = initial
		}
	}
	metrics.ResourceOperations.WithLabelValues("PocketIDOIDCClient", operation).Inc()

	if err := r.setClientID(ctx, oidcClient, result.Resource.ID); err != nil {
		return false, err
	}
	return true, nil
}

// pushOIDCClientState writes the spec's configuration, allowed groups and logos, and returns
// the client as it stands afterwards. A CIMD client gets the same update: Pocket-ID ignores
// the columns its metadata document owns.
func (r *Reconciler) pushOIDCClientState(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apiClient *pocketid.Client) (pid.OIDCClientWithAllowedUserGroupsDto, error) {
	groupIDs, err := r.aggregateAllowedUserGroupIDs(ctx, oidcClient, apiClient)
	if err != nil {
		return pid.OIDCClientWithAllowedUserGroupsDto{}, fmt.Errorf("aggregate allowed user groups: %w", err)
	}
	metrics.OIDCClientAllowedGroupCount.WithLabelValues(oidcClient.Namespace, oidcClient.Name).Set(float64(len(groupIDs)))

	identities, err := r.federatedIdentities(ctx, oidcClient)
	if err != nil {
		return pid.OIDCClientWithAllowedUserGroupsDto{}, err
	}

	policyID, err := helpers.ResolveClaimMappingPolicyID(ctx, r.Client, apiClient, oidcClient)
	if err != nil {
		return pid.OIDCClientWithAllowedUserGroupsDto{}, err
	}

	// Pocket-ID clears groups when a PATCH leaves the client unrestricted. Write the
	// desired groups before enabling restriction so allowed users stay signed in.
	// For an already restricted client, skip a matching groups write because even
	// an unchanged write logs out users outside the allowed groups.
	id := pid.OIDCClientID(oidcClient.Status.ClientID)
	restricted := len(groupIDs) > 0
	patch := oidcClientPatch(oidcClient, restricted, identities)
	// An unset ref sends "", which moves the client to the default policy.
	patch.ClaimMappingPolicyID = &policyID
	if restricted {
		patch.IsGroupRestricted = nil
	}
	current, err := pid.Decode[pid.OIDCClientWithAllowedUserGroupsDto](apiClient.PatchOIDCClient(ctx, id, patch))
	if err != nil {
		return current, fmt.Errorf("update OIDC client: %w", err)
	}

	if restricted && (!current.IsGroupRestricted || !hasAllowedGroups(current, groupIDs)) {
		if err := updateAllowedGroups(ctx, apiClient, id, groupIDs); err != nil {
			return current, err
		}
		// The groups write doesn't answer with the groups; restricting afterwards does.
		current, err = pid.Decode[pid.OIDCClientWithAllowedUserGroupsDto](apiClient.PatchOIDCClient(ctx, id,
			pid.PatchOIDCClientJSONRequestBody{IsGroupRestricted: new(true)}))
		if err != nil {
			return current, fmt.Errorf("restrict OIDC client: %w", err)
		}
	}

	return r.reconcileLogos(ctx, oidcClient, apiClient, current)
}

// hasAllowedGroups reports whether the client allows exactly groupIDs, which must be sorted and
// unique, as aggregateAllowedUserGroupIDs returns them.
func hasAllowedGroups(c pid.OIDCClientWithAllowedUserGroupsDto, groupIDs []string) bool {
	return len(c.AllowedUserGroups) == len(groupIDs) && !slices.ContainsFunc(c.AllowedUserGroups, func(g pid.UserGroupMinimalDto) bool {
		_, found := slices.BinarySearch(groupIDs, g.ID)
		return !found
	})
}

// updateAllowedGroups replaces the client's allowed groups, retrying a 500, which is usually
// transient.
func updateAllowedGroups(ctx context.Context, apiClient *pocketid.Client, id pid.OIDCClientID, groupIDs []string) error {
	var err error
	for _, delay := range []time.Duration{0, 150 * time.Millisecond, 350 * time.Millisecond} {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		err = pid.Check(apiClient.UpdateAllowedUserGroups(ctx, id, pid.OIDCUpdateAllowedUserGroupsDto{UserGroupIDs: groupIDs}))
		if !pocketid.IsServerError(err) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("update OIDC client allowed groups: %w", err)
	}
	return nil
}

// aggregateAllowedUserGroupIDs returns the union of:
// 1. Direct refs from spec.allowedUserGroups
// 2. UserGroups whose spec.allowedOIDCClients references this client
// Returns nil if neither source contributes.
//
// The reverse direction can only come from a PocketIDUserGroup in this cluster, so
// only the direct refs need lookup to resolve groups that have no CR here.
func (r *Reconciler) aggregateAllowedUserGroupIDs(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, lookup *pocketid.Client) ([]string, error) {
	// Find UserGroups whose spec.allowedOIDCClients references this client
	clientKey := fmt.Sprintf("%s/%s", oidcClient.Namespace, oidcClient.Name)
	userGroups := &pocketidinternalv1alpha1.PocketIDUserGroupList{}
	if err := r.List(ctx, userGroups, client.MatchingFields{
		common.UserGroupAllowedOIDCClientIndexKey: clientKey,
	}); err != nil {
		return nil, fmt.Errorf("list user groups referencing OIDC client: %w", err)
	}

	hasDirectRefs := len(oidcClient.Spec.AllowedUserGroups) > 0
	hasReverseRefs := len(userGroups.Items) > 0

	if !hasDirectRefs && !hasReverseRefs {
		return nil, nil
	}

	groupIDSet := make(map[string]struct{})

	if hasDirectRefs {
		directIDs, err := helpers.ResolveUserGroupReferences(ctx, r.Client, lookup, oidcClient.Spec.AllowedUserGroups, oidcClient.Namespace)
		if err != nil {
			return nil, fmt.Errorf("resolve allowed user groups: %w", err)
		}
		for _, id := range directIDs {
			groupIDSet[id] = struct{}{}
		}
	}

	// Extract status.GroupID from UserGroups that reference this client. A group without one
	// must fail the reconcile: skipping it could leave no groups and lift the restriction.
	for _, group := range userGroups.Items {
		if group.Status.GroupID == "" {
			return nil, fmt.Errorf("user group %s/%s has no GroupID in status", group.Namespace, group.Name)
		}
		groupIDSet[group.Status.GroupID] = struct{}{}
	}

	groupIDs := make([]string, 0, len(groupIDSet))
	for id := range groupIDSet {
		groupIDs = append(groupIDs, id)
	}
	sort.Strings(groupIDs)
	return groupIDs, nil
}

// reconcileErrorReason classifies a reconcile failure for the Ready condition, so a
// reference to a user group that does not exist reads as a spec error rather than a
// transient one.
func reconcileErrorReason(err error) string {
	if stderrors.Is(err, helpers.ErrUserGroupNotFound) {
		return "UserGroupNotFound"
	}
	if stderrors.Is(err, errAwaitingCIMD) {
		return "AwaitingFirstAuthorization"
	}
	if stderrors.Is(err, errPublicKeys) {
		return "PublicKeyError"
	}
	return "ReconcileError"
}

// setClientID persists only the client ID to status.
func (r *Reconciler) setClientID(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, id string) error {
	base := oidcClient.DeepCopy()
	oidcClient.Status.ClientID = id
	return common.PatchStatus(ctx, r.Client, oidcClient, base)
}

// isPublicClient reports whether the client has no client secret to manage. A CIMD client
// is always public — its metadata document must declare token_endpoint_auth_method "none",
// since Pocket-ID does not persist key material for one — so the operator must never try
// to mint or rotate a secret for it, regardless of what spec.isPublic says.
func isPublicClient(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) bool {
	return oidcClient.Spec.IsPublic || oidcClient.Status.ClientType == pocketid.ClientTypeCIMD
}

// oidcClientName returns the Pocket-ID name for the given OIDC client:
// spec.name if set, otherwise metadata.name.
func oidcClientName(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) string {
	if oidcClient.Spec.Name != "" {
		return oidcClient.Spec.Name
	}
	return oidcClient.Name
}

// oidcClientPatch is every client field the operator manages. Logos are pushed separately by
// reconcileLogos, and disabled and the claim mapping policy are left to Pocket-ID.
func oidcClientPatch(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, groupRestricted bool, identities []pid.OIDCClientFederatedIdentityInputDto) pid.PatchOIDCClientJSONRequestBody {
	spec := oidcClient.Spec
	return pid.PatchOIDCClientJSONRequestBody{
		Name:                                new(oidcClientName(oidcClient)),
		Notes:                               &spec.Notes,
		BackchannelLogoutURL:                &spec.BackchannelLogoutURL,
		LaunchURL:                           pocketid.NullIfEmpty(spec.LaunchURL),
		IsPublic:                            &spec.IsPublic,
		IsGroupRestricted:                   &groupRestricted,
		PKCEEnabled:                         &spec.PKCEEnabled,
		RequiresReauthentication:            &spec.RequiresReauthentication,
		RequiresPushedAuthorizationRequests: &spec.RequiresPushedAuthorizationRequests,
		SkipConsent:                         &spec.SkipConsent,
		AccessTokenDurationMinutes:          &spec.AccessTokenDurationMinutes,
		RefreshTokenDurationMinutes:         &spec.RefreshTokenDurationMinutes,
		// Unset callback URLs clear any set in Pocket-ID. It no longer registers them on first
		// login, so clients with no callbacks (client credentials, device code) stay valid.
		CallbackURLs:       nullable.NewNullableWithValue(orEmpty(spec.CallbackURLs)),
		LogoutCallbackURLs: nullable.NewNullableWithValue(orEmpty(spec.LogoutCallbackURLs)),
		// Secrets are left out, since they have their own endpoints.
		Credentials: &pid.OIDCClientCredentialsInputDto{FederatedIdentities: nullable.NewNullableWithValue(identities)},
	}
}

// orEmpty sends an unset list as [] rather than null.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// oidcClientCreate is the patch as a new client, with the spec's client ID when it sets one.
// No logo is sent at creation: Pocket-ID downloads it only after the client row is committed,
// so a rejected URL would fail the response that carries the new client's ID.
func oidcClientCreate(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, patch pid.PatchOIDCClientJSONRequestBody) pid.OIDCClientCreateDto {
	create := pid.OIDCClientCreateDto{
		Name:                                *patch.Name,
		Notes:                               patch.Notes,
		CallbackURLs:                        patch.CallbackURLs,
		LogoutCallbackURLs:                  patch.LogoutCallbackURLs,
		BackchannelLogoutURL:                patch.BackchannelLogoutURL,
		LaunchURL:                           patch.LaunchURL,
		IsPublic:                            patch.IsPublic,
		IsGroupRestricted:                   patch.IsGroupRestricted,
		PKCEEnabled:                         patch.PKCEEnabled,
		RequiresReauthentication:            patch.RequiresReauthentication,
		RequiresPushedAuthorizationRequests: patch.RequiresPushedAuthorizationRequests,
		SkipConsent:                         patch.SkipConsent,
		AccessTokenDurationMinutes:          patch.AccessTokenDurationMinutes,
		RefreshTokenDurationMinutes:         patch.RefreshTokenDurationMinutes,
		Credentials:                         patch.Credentials,
	}
	if oidcClient.Spec.ClientID != "" {
		create.ID = &oidcClient.Spec.ClientID
	}
	return create
}

// logoPlan is the outcome of reconcileLogos: the URLs to push and the record of what the
// operator has applied.
type logoPlan struct {
	resolvedLight, resolvedDark string
	pushLight, pushDark         string
	appliedLight, appliedDark   string
}

// logoReachable reports whether Pocket-ID holds the logo the spec asks for on one side.
func logoReachable(resolved, applied string) *bool {
	if resolved == "" {
		return nil
	}
	return new(applied == resolved)
}

// reconcileLogos decides what each logo side needs, issues any deletion and pushes any logo,
// returning the client as it stands afterwards. Ownership is per side and lasts only as long as
// a URL resolves for it, so a logo uploaded through the UI — which never gets an applied
// record — is never deleted, and a client that resolves only a light URL keeps its uploaded
// dark logo.
func (r *Reconciler) reconcileLogos(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apiClient *pocketid.Client, current pid.OIDCClientWithAllowedUserGroupsDto) (pid.OIDCClientWithAllowedUserGroupsDto, error) {
	r.expireFailedLogoURLs()
	light, dark := r.resolveLogoURLs(oidcClient)

	plan := logoPlan{
		resolvedLight: light, resolvedDark: dark,
		appliedLight: oidcClient.Status.LogoURL, appliedDark: oidcClient.Status.DarkLogoURL,
	}
	var err error
	plan.pushLight, plan.appliedLight, err = r.reconcileLogoSide(
		ctx, apiClient, current.ID, true, light, plan.appliedLight, current.HasLogo)
	if err == nil {
		plan.pushDark, plan.appliedDark, err = r.reconcileLogoSide(
			ctx, apiClient, current.ID, false, dark, plan.appliedDark, current.HasDarkLogo)
	}

	// A deletion cannot be taken back, so drop the applied record now rather than after the
	// push. Anything failing in between would otherwise leave status owning a logo that is
	// gone, and delete whatever was uploaded in its place on the next pass.
	if statusErr := r.applyLogoStatus(ctx, oidcClient, plan); statusErr != nil {
		err = stderrors.Join(err, statusErr)
	}
	if err != nil {
		return current, err
	}

	// Pocket-ID fetches the light logo first and gives up before the dark one, reporting both
	// under the same code, so an update carrying both could not say which side failed.
	for _, side := range []struct {
		url     string
		applied *string
		patch   pid.PatchOIDCClientJSONRequestBody
	}{
		{plan.pushLight, &plan.appliedLight, pid.PatchOIDCClientJSONRequestBody{LogoURL: nullable.NewNullableWithValue(plan.pushLight)}},
		{plan.pushDark, &plan.appliedDark, pid.PatchOIDCClientJSONRequestBody{DarkLogoURL: nullable.NewNullableWithValue(plan.pushDark)}},
	} {
		if side.url == "" {
			continue
		}
		updated, err := pid.Decode[pid.OIDCClientWithAllowedUserGroupsDto](apiClient.PatchOIDCClient(ctx, pid.OIDCClientID(current.ID), side.patch))
		switch {
		case err == nil:
			current, *side.applied = updated, side.url
		// A refused logo leaves the client as it was; failing the reconcile would re-push every
		// resync and never let the CR go Ready.
		case pocketid.IsLogoError(err):
			logf.FromContext(ctx).Info("Pocket-ID rejected the logo", "error", err.Error(), "url", side.url)
			r.markLogoURLsFailed(side.url)
		default:
			return current, fmt.Errorf("update OIDC client logo: %w", err)
		}
	}

	if err := r.applyLogoStatus(ctx, oidcClient, plan); err != nil {
		return current, fmt.Errorf("record applied logos: %w", err)
	}
	return current, nil
}

// reconcileLogoSide resolves one side of the logo state, deleting a logo the operator
// applied that no later pass can replace. It returns the URL to send with the client
// update ("" sends nothing) and the applied record as it stands after any deletion.
func (r *Reconciler) reconcileLogoSide(ctx context.Context, apiClient *pocketid.Client, clientID string, light bool, resolved, applied string, serverHasLogo bool) (push, stillApplied string, err error) {
	switch {
	case resolved == "" || r.logoURLFailed(resolved):
		// Nothing will be pushed here: the spec asks for no logo, or for a URL Pocket-ID already refused
		if !logoStranded(resolved, applied) {
			return "", applied, nil
		}
		logf.FromContext(ctx).Info("Removing logo the spec no longer asks for", "url", applied, "light", light)
		// One already gone counts as deleted, so a retried removal converges.
		err := pid.Check(apiClient.DeleteClientLogo(ctx, pid.OIDCClientID(clientID), &pid.DeleteClientLogoParams{Light: &light}))
		if err != nil && !pocketid.IsNotFoundError(err) {
			return "", applied, fmt.Errorf("delete OIDC client logo: %w", err)
		}
		return "", "", nil
	case resolved != applied || !serverHasLogo:
		return resolved, applied, nil
	default:
		return "", applied, nil
	}
}

// expireFailedLogoURLs drops the whole refusal set once per TTL.
func (r *Reconciler) expireFailedLogoURLs() {
	if time.Since(r.failedLogoURLsResetAt) < failedLogoURLTTL {
		return
	}
	r.failedLogoURLs = nil
	r.failedLogoURLsResetAt = time.Now()
}

// logoStranded reports an applied logo the spec has moved away from. A refused URL that is
// still the applied one leaves nothing stranded.
func logoStranded(resolved, applied string) bool {
	return applied != "" && applied != resolved
}

// logoDeletePending reports a logo stranded by a URL refused during this pass.
func (r *Reconciler) logoDeletePending(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) bool {
	light, dark := r.resolveLogoURLs(oidcClient)
	return (r.logoURLFailed(light) && logoStranded(light, oidcClient.Status.LogoURL)) ||
		(r.logoURLFailed(dark) && logoStranded(dark, oidcClient.Status.DarkLogoURL))
}

func (r *Reconciler) logoURLFailed(url string) bool {
	_, failed := r.failedLogoURLs[url]
	return failed
}

func (r *Reconciler) markLogoURLsFailed(url string) {
	if r.failedLogoURLs == nil {
		r.failedLogoURLs = make(map[string]struct{})
	}
	r.failedLogoURLs[url] = struct{}{}
}

// applyLogoStatus records which logo URLs the operator has successfully applied.
func (r *Reconciler) applyLogoStatus(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, plan logoPlan) error {
	light := logoReachable(plan.resolvedLight, plan.appliedLight)
	dark := logoReachable(plan.resolvedDark, plan.appliedDark)
	if plan.appliedLight == oidcClient.Status.LogoURL && plan.appliedDark == oidcClient.Status.DarkLogoURL &&
		ptr.Equal(light, oidcClient.Status.LogoReachable) && ptr.Equal(dark, oidcClient.Status.DarkLogoReachable) {
		return nil
	}
	base := oidcClient.DeepCopy()
	oidcClient.Status.LogoURL = plan.appliedLight
	oidcClient.Status.LogoReachable = light
	oidcClient.Status.DarkLogoURL = plan.appliedDark
	oidcClient.Status.DarkLogoReachable = dark
	return common.PatchStatus(ctx, r.Client, oidcClient, base)
}

// resolveLogoURLs determines the logo URL desired for each side of the OIDC client.
// The name used for {{name}} substitution is metadata.name, overridable via logo.nameOverride.
// An empty side means the spec asks for no logo there, which is not the same as asserting
// the client has none: only reconcileLogos decides what that absence implies.
func (r *Reconciler) resolveLogoURLs(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) (logoURL, darkLogoURL string) {
	logo := oidcClient.Spec.Logo

	autoGenerate := r.DefaultAutoGenerateLogos
	if logo != nil && logo.AutoGenerate != nil {
		autoGenerate = *logo.AutoGenerate
	}

	logoName := oidcClient.Name
	if logo != nil && logo.NameOverride != "" {
		logoName = logo.NameOverride
	}

	// Explicit per-client templates are always used regardless of autoGenerate.
	// autoGenerate only controls whether default templates fill in when no
	// explicit URL is set, independently for light and dark logos.
	var logoTemplate, darkLogoTemplate string
	if logo != nil {
		logoTemplate = logo.LogoURL
		darkLogoTemplate = logo.DarkLogoURL
	}
	if logoTemplate == "" && autoGenerate {
		logoTemplate = r.DefaultLogoTemplate
	}
	if darkLogoTemplate == "" && autoGenerate {
		darkLogoTemplate = r.DefaultDarkLogoTemplate
	}

	if logoTemplate != "" {
		logoURL = strings.ReplaceAll(logoTemplate, "{{name}}", logoName)
	}
	if darkLogoTemplate != "" {
		darkLogoURL = strings.ReplaceAll(darkLogoTemplate, "{{name}}", logoName)
	}
	return logoURL, darkLogoURL
}

// clearClientStatus clears the ClientID from status, triggering recreation on next reconcile.
func (r *Reconciler) clearClientStatus(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) error {
	return r.ClearStatusField(ctx, oidcClient, func() {
		oidcClient.Status.ClientID = ""
		// The replacement client is created without a secret, so a declared one must be
		// pushed again rather than assumed still applied.
		oidcClient.Status.ClientSecretSourceVersion = ""
	})
}

// ReconcileSCIM ensures the SCIM service provider in pocket-id matches the desired spec.
func (r *Reconciler) ReconcileSCIM(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apiClient *pocketid.Client) error {
	log := logf.FromContext(ctx)

	// If SCIM is not desired, delete any existing provider
	if oidcClient.Spec.SCIM == nil {
		if oidcClient.Status.SCIMProviderID != "" {
			log.Info("SCIM removed from spec, deleting service provider", "scimProviderID", oidcClient.Status.SCIMProviderID)
			if err := deleteSCIMProvider(ctx, apiClient, oidcClient.Status.SCIMProviderID); err != nil {
				return err
			}
			return r.clearSCIMProviderID(ctx, oidcClient)
		}
		// Clean up stale providers only on first reconcile.
		if !helpers.IsResourceReady(oidcClient.Status.Conditions) {
			existing, err := getSCIMProvider(ctx, apiClient, oidcClient.Status.ClientID)
			if err != nil {
				return err
			}
			if existing != nil {
				log.Info("Deleting untracked SCIM service provider found on adopted OIDC client", "scimProviderID", existing.ID)
				return deleteSCIMProvider(ctx, apiClient, existing.ID)
			}
		}
		return nil
	}

	token, err := helpers.ResolveSecretKeySelector(ctx, r.Client, r.APIReader, oidcClient.Namespace, oidcClient.Spec.SCIM.TokenSecretRef)
	if err != nil {
		return fmt.Errorf("resolve SCIM token secret: %w", err)
	}

	// Always send the token: the spec owns it, and upstream rejects an endpoint change that omits a stored one.
	body := pid.SCIMServiceProviderCreateDTO{
		Endpoint:     oidcClient.Spec.SCIM.Endpoint,
		OIDCClientID: oidcClient.Status.ClientID,
		Token:        nullable.NewNullableWithValue(token),
	}

	if id := oidcClient.Status.SCIMProviderID; id != "" {
		err := pid.Check(apiClient.UpdateSCIMServiceProvider(ctx, id, body))
		if err == nil {
			return nil
		}
		if !pocketid.IsNotFoundError(err) {
			return fmt.Errorf("update SCIM service provider: %w", err)
		}
	}

	// Look up the client's provider before creating one, since pocket-id allows several per client.
	current, err := getSCIMProvider(ctx, apiClient, oidcClient.Status.ClientID)
	if err != nil {
		return err
	}
	if current != nil {
		log.Info("Adopting existing SCIM service provider", "scimProviderID", current.ID)
		if err := pid.Check(apiClient.UpdateSCIMServiceProvider(ctx, current.ID, body)); err != nil {
			return fmt.Errorf("update adopted SCIM service provider: %w", err)
		}
		return r.setSCIMProviderID(ctx, oidcClient, current.ID)
	}
	log.Info("Creating SCIM service provider", "endpoint", body.Endpoint)
	created, err := pid.Decode[pid.SCIMServiceProviderDTO](apiClient.CreateSCIMServiceProvider(ctx, body))
	if err != nil {
		return fmt.Errorf("create SCIM service provider: %w", err)
	}
	return r.setSCIMProviderID(ctx, oidcClient, created.ID)
}

// syncSCIM pushes users and groups to the SCIM endpoint now. Pocket-ID's own debounced sync is
// postponed by every user, group and membership write, which the operator makes each reconcile.
func syncSCIM(ctx context.Context, apiClient *pocketid.Client, id string) error {
	ctx, cancel := context.WithTimeout(ctx, scimSyncTimeout)
	defer cancel()
	if err := pid.Check(apiClient.SyncSCIMServiceProvider(ctx, id)); err != nil {
		return fmt.Errorf("sync SCIM service provider: %w", err)
	}
	return nil
}

// getSCIMProvider returns the client's SCIM service provider, or nil if it has none.
func getSCIMProvider(ctx context.Context, apiClient *pocketid.Client, clientID string) (*pid.SCIMServiceProviderDTO, error) {
	provider, err := pid.Decode[*pid.SCIMServiceProviderDTO](apiClient.GetSCIMServiceProvider(ctx, pid.OIDCClientID(clientID)))
	if pocketid.IsNotFoundError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get SCIM service provider: %w", err)
	}
	return provider, nil
}

// deleteSCIMProvider deletes a SCIM service provider, treating one already gone as deleted.
func deleteSCIMProvider(ctx context.Context, apiClient *pocketid.Client, id string) error {
	if err := pid.Check(apiClient.DeleteSCIMServiceProvider(ctx, id)); err != nil && !pocketid.IsNotFoundError(err) {
		return fmt.Errorf("delete SCIM service provider: %w", err)
	}
	return nil
}

func (r *Reconciler) setSCIMProviderID(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, id string) error {
	base := oidcClient.DeepCopy()
	oidcClient.Status.SCIMProviderID = id
	return common.PatchStatus(ctx, r.Client, oidcClient, base)
}

func (r *Reconciler) clearSCIMProviderID(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) error {
	return r.ClearStatusField(ctx, oidcClient, func() {
		oidcClient.Status.SCIMProviderID = ""
	})
}

// UpdateOIDCClientStatus updates the OIDCClient status with values returned from pocket-id
func (r *Reconciler) UpdateOIDCClientStatus(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, current pid.OIDCClientWithAllowedUserGroupsDto) error {
	var groupIDs []string
	for _, group := range current.AllowedUserGroups {
		groupIDs = append(groupIDs, group.ID)
	}
	// Pocket-ID returns relations unordered; sort so status stays stable.
	slices.Sort(groupIDs)

	base := oidcClient.DeepCopy()
	oidcClient.Status.ClientID = current.ID
	oidcClient.Status.Name = current.Name
	oidcClient.Status.ClientType = current.ClientType
	oidcClient.Status.CallbackURLs = current.CallbackURLs
	oidcClient.Status.LogoutCallbackURLs = current.LogoutCallbackURLs
	oidcClient.Status.AllowedUserGroupIDs = groupIDs
	oidcClient.Status.ClaimMappingPolicyID = current.ClaimMappingPolicyID
	// Pocket-ID keeps PKCESupported set even after PKCE is enabled, so gate on
	// PKCEEnabled to mean "PKCE can be enabled". Only surface the status field when
	// the recommendation is active.
	pkceRecommended := current.PKCESupported && !current.PKCEEnabled
	if pkceRecommended {
		oidcClient.Status.PKCESupported = &pkceRecommended
	} else {
		oidcClient.Status.PKCESupported = nil
	}
	metrics.SetOIDCClientPKCESupported(oidcClient.Namespace, oidcClient.Name, pkceRecommended)
	return common.PatchStatus(ctx, r.Client, oidcClient, base)
}

func (r *Reconciler) ReconcileOIDCClientFinalizers(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) (bool, error) {
	referencedByUserGroup, err := r.isOIDCClientReferencedByUserGroup(ctx, oidcClient)
	if err != nil {
		return false, err
	}

	updates := []helpers.FinalizerUpdate{
		{Name: oidcClientFinalizer, ShouldAdd: true},
		{Name: UserGroupOIDCClientFinalizer, ShouldAdd: referencedByUserGroup},
	}

	return helpers.ReconcileFinalizers(ctx, r.Client, oidcClient, updates)
}

func (r *Reconciler) isOIDCClientReferencedByUserGroup(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) (bool, error) {
	clientKey := fmt.Sprintf("%s/%s", oidcClient.Namespace, oidcClient.Name)
	return common.IsReferencedByList(
		ctx,
		r.Client,
		common.UserGroupAllowedOIDCClientIndexKey,
		clientKey,
		&pocketidinternalv1alpha1.PocketIDUserGroupList{},
		func(item client.Object) bool {
			group := item.(*pocketidinternalv1alpha1.PocketIDUserGroup)
			return userGroupAllowsOIDCClient(group, oidcClient.Namespace, oidcClient.Name)
		},
	)
}

func userGroupAllowsOIDCClient(group *pocketidinternalv1alpha1.PocketIDUserGroup, clientNamespace, clientName string) bool {
	for _, ref := range group.Spec.AllowedOIDCClients {
		if ref.Name == "" {
			continue
		}
		namespace := ref.Namespace
		if namespace == "" {
			namespace = group.Namespace
		}
		if ref.Name == clientName && namespace == clientNamespace {
			return true
		}
	}
	return false
}

func (r *Reconciler) ReconcileDelete(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) (ctrl.Result, error) {
	r.EnsureClient(r.Client)
	referencedByUserGroup, err := r.isOIDCClientReferencedByUserGroup(ctx, oidcClient)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to check PocketIDUserGroup references")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if referencedByUserGroup {
		logf.FromContext(ctx).Info("OIDC client is referenced by PocketIDUserGroup, blocking deletion", "oidcClient", oidcClient.Name)
		// The resource still exists in Pocket-ID, so it must stay Ready for dependents to resolve it.
		_ = r.SetReadyCondition(ctx, oidcClient, metav1.ConditionTrue, "DeletionBlocked", "Deletion is blocked while referenced by a PocketIDUserGroup")
		if _, err := helpers.EnsureFinalizer(ctx, r.Client, oidcClient, UserGroupOIDCClientFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	// Remove UserGroupOIDCClientFinalizer if not referenced
	if controllerutil.ContainsFinalizer(oidcClient, UserGroupOIDCClientFinalizer) {
		if err := helpers.RemoveFinalizers(ctx, r.Client, oidcClient, UserGroupOIDCClientFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	// SCIM service providers are cascade-deleted by pocket-id when the
	// OIDC client is removed, so no explicit SCIM cleanup is needed here.
	result, err := r.ReconcileDeleteWithPocketID(
		ctx,
		oidcClient,
		oidcClient.Status.ClientID,
		oidcClient.Spec.InstanceSelector,
		oidcClientFinalizer,
		func(ctx context.Context, apiClient *pocketid.Client, id string) error {
			// Deleting the client the instance authenticates with would lock the operator out of it.
			if id == apiClient.ClientID {
				logf.FromContext(ctx).Info("Leaving the client its instance authenticates with in Pocket-ID", "clientID", id)
				return nil
			}
			if err := pid.Check(apiClient.DeleteOIDCClient(ctx, pid.OIDCClientID(id))); err != nil {
				return err
			}
			metrics.ResourceOperations.WithLabelValues("PocketIDOIDCClient", "deleted").Inc()
			return nil
		},
	)
	if err == nil && result == (ctrl.Result{}) {
		metrics.DeleteReadinessGauge("PocketIDOIDCClient", oidcClient.Namespace, oidcClient.Name)
		metrics.DeleteOIDCClientAllowedGroupCount(oidcClient.Namespace, oidcClient.Name)
		metrics.DeleteOIDCClientPKCESupported(oidcClient.Namespace, oidcClient.Name)
		metrics.DeleteOIDCClientRotationMetrics(oidcClient.Namespace, oidcClient.Name)
	}
	return result, err
}

func (r *Reconciler) ReconcileSecret(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, instance *pocketidinternalv1alpha1.PocketIDInstance, apiClient *pocketid.Client, observed []pid.OIDCClientSecretDto, declared string) error {
	enabled := true
	if oidcClient.Spec.Secret != nil && oidcClient.Spec.Secret.Enabled != nil {
		enabled = *oidcClient.Spec.Secret.Enabled
	}

	secretName := r.GetSecretName(oidcClient)

	if !enabled {
		// Delete the secret if it exists but is now disabled. Only delete a
		// secret the operator manages: a user may point spec.secret.name at a
		// secret they own, and we must never delete a resource we don't manage.
		secret := &corev1.Secret{}
		err := r.Get(ctx, client.ObjectKey{Name: secretName, Namespace: oidcClient.Namespace}, secret)
		if err == nil {
			if !common.IsManagedByOperator(secret) {
				return nil
			}
			if err := r.Delete(ctx, secret); err != nil {
				return fmt.Errorf("failed to delete disabled secret: %w", err)
			}
		}
		return nil
	}

	// Checked before minting: a mint whose Secret write then fails is retried every reconcile.
	if err := r.checkSecretWritable(ctx, oidcClient, secretName); err != nil {
		return err
	}

	keys := r.GetSecretKeys(oidcClient)

	secretData := make(map[string][]byte)

	if oidcClient.Status.ClientID != "" {
		secretData[keys.ClientID] = []byte(oidcClient.Status.ClientID)
	}

	// Include client_secret for non-public clients that store it.
	// Only regenerate if the secret doesn't exist yet or if explicitly requested via annotation.
	var minted *pid.OIDCClientSecretDto
	var scheduledRotation bool
	if !isPublicClient(oidcClient) && oidcClient.Status.ClientID != "" {
		var err error
		minted, scheduledRotation, err = r.reconcileClientSecretData(ctx, oidcClient, instance, apiClient, observed, declared, secretName, keys, secretData)
		if err != nil {
			return err
		}
	}

	rotatedAt := rotationTimestamp(minted)

	addInstanceURLData(instance.EffectiveAppURL(), keys, secretData)

	if len(oidcClient.Spec.CallbackURLs) > 0 {
		callbackURLsJSON, err := json.Marshal(oidcClient.Spec.CallbackURLs)
		if err != nil {
			return fmt.Errorf("failed to marshal callback URLs: %w", err)
		}
		secretData[keys.CallbackURLs] = callbackURLsJSON
	}

	if len(oidcClient.Spec.LogoutCallbackURLs) > 0 {
		logoutCallbackURLsJSON, err := json.Marshal(oidcClient.Spec.LogoutCallbackURLs)
		if err != nil {
			return fmt.Errorf("failed to marshal logout callback URLs: %w", err)
		}
		secretData[keys.LogoutCallbackURLs] = logoutCallbackURLsJSON
	}

	if err := r.addAPITokenParams(ctx, oidcClient, keys, secretData); err != nil {
		return err
	}

	secretLabels := r.GetSecretLabels(oidcClient)
	secretAnnotations := r.GetSecretAnnotations(oidcClient)

	// Create or update the secret
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: oidcClient.Namespace,
		},
	}

	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		if secret.Labels == nil {
			secret.Labels = make(map[string]string, len(secretLabels))
		}
		maps.Copy(secret.Labels, secretLabels)

		// Add user annotations
		reconcileSecretAnnotations(secret, secretAnnotations)

		secret.Data = secretData
		secret.Type = corev1.SecretTypeOpaque

		if rotatedAt != nil {
			if secret.Annotations == nil {
				secret.Annotations = make(map[string]string)
			}
			secret.Annotations[lastRotatedAtAnnotation] = rotatedAt.UTC().Format(time.RFC3339)
			// Only scheduled rotations advance the instance-wide aggregate.
			if scheduledRotation {
				secret.Annotations[lastScheduledRotationAtAnnotation] = rotatedAt.UTC().Format(time.RFC3339)
			}
		}

		if err := controllerutil.SetControllerReference(oidcClient, secret, r.Scheme); err != nil {
			return fmt.Errorf("failed to set owner reference: %w", err)
		}

		return nil
	})

	if err != nil {
		discardRejectedMint(ctx, oidcClient, apiClient, minted, err)
		return fmt.Errorf("failed to create or update secret: %w", err)
	}

	delete(r.pendingInitialMint, client.ObjectKeyFromObject(oidcClient))

	// Retirement waits until the credential is durably stored. The declared-secret path does its
	// own, since it must also run when spec.secret.enabled is false.
	if apiClient != nil && !hasDeclaredClientSecret(oidcClient) && !isPublicClient(oidcClient) {
		if err := r.reconcileClientSecretRetention(ctx, oidcClient, apiClient, observed, minted,
			string(secretData[keys.ClientSecret])); err != nil {
			return fmt.Errorf("failed to retire superseded client secrets: %w", err)
		}
	}

	r.applyRotationStatus(ctx, oidcClient, rotatedAt)

	// Set instance rotation status each reconcile to self-correct
	// when secret write succeeds but instance.status write fails.
	// rotatedThisReconcile distinguishes the expected advance that follows a rotation we just
	// performed from a genuine lost-write recovered on a later reconcile.
	rotatedThisReconcile := rotatedAt != nil && scheduledRotation
	if err := r.advanceInstanceRotationStatus(ctx, instance, secret, rotatedThisReconcile); err != nil {
		return fmt.Errorf("failed to advance instance rotation status: %w", err)
	}

	return nil
}

// recordRotationSchedule updates the rotation schedule gauges for a client from a rotation
// evaluation. When rotation is disabled it records enabled=0 and clears the interval/last/next
// gauges so stale series do not linger.
func (r *Reconciler) recordRotationSchedule(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, eval rotationEval) {
	ns, name := oidcClient.Namespace, oidcClient.Name
	metrics.SetOIDCClientRotationEnabled(ns, name, eval.enabled)
	if !eval.enabled {
		metrics.DeleteOIDCClientRotationSchedule(ns, name)
		return
	}
	var lastUnix float64
	if !eval.lastRotated.IsZero() {
		lastUnix = float64(eval.lastRotated.Unix())
	}
	var nextUnix float64
	if next := eval.nextEligible(); !next.IsZero() {
		nextUnix = float64(next.Unix())
	}
	metrics.SetOIDCClientRotationSchedule(ns, name, eval.interval.Seconds(), lastUnix, nextUnix)

	// Maintenance window gauges, when a window is configured.
	win := oidcClient.Spec.ClientSecretRotation.Window
	if win == nil {
		metrics.DeleteOIDCClientRotationWindow(ns, name)
		return
	}
	open, nextOpen, nextClose, err := windowState(time.Now(), win.Opens, win.ClosesAfter.Duration)
	if err != nil {
		// Invalid window config; the rotationDue path records window_error when due.
		metrics.DeleteOIDCClientRotationWindow(ns, name)
		return
	}
	var nextOpenUnix float64
	if !nextOpen.IsZero() {
		nextOpenUnix = float64(nextOpen.Unix())
	}
	var nextCloseUnix float64
	if !nextClose.IsZero() {
		nextCloseUnix = float64(nextClose.Unix())
	}
	metrics.SetOIDCClientRotationWindow(ns, name, open, nextOpenUnix, nextCloseUnix)
}

// applyRotationStatus mirrors the rotation timestamp onto the oidcclient status after a
// secret rotation.
func (r *Reconciler) applyRotationStatus(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, rotatedAt *metav1.Time) {
	if rotatedAt == nil {
		return
	}
	base := oidcClient.DeepCopy()
	oidcClient.Status.LastRotatedAt = rotatedAt
	if err := common.PatchStatus(ctx, r.Client, oidcClient, base); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to mirror LastRotatedAt to status")
	}
}

// advanceInstanceRotationStatus moves instance.Status.LastRotatedClientSecret forward to the
// secret's lastScheduledRotationAtAnnotation when that annotation is newer. Running this on every
// reconcile decouples recording the aggregate from the rotation event, so a lost status write
// self-heals on a subsequent reconcile instead of leaving min-spacing permanently blind. Manual
// rotations never set that annotation, so they cannot move the aggregate.
//
// Check cached first, then verify via apiReader. The advance is monotonic.
//
// rotatedThisReconcile reports whether the caller performed the scheduled rotation in this same
// reconcile. When true, the aggregate trailing the rotation is expected (this call is its first
// writer) and the advance is logged at V(1). When false, a trailing aggregate means a prior
// reconcile rotated but failed to persist it.
func (r *Reconciler) advanceInstanceRotationStatus(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, secret *corev1.Secret, rotatedThisReconcile bool) error {
	ts, ok := secret.Annotations[lastScheduledRotationAtAnnotation]
	if !ok {
		return nil
	}
	rotatedAt, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return nil
	}

	// Cheap cached gate: in steady state the aggregate already reflects this rotation, so we
	// skip the API read and write entirely.
	if cur := instance.Status.LastRotatedClientSecret; cur != nil && !rotatedAt.After(cur.Time) {
		return nil
	}

	// Cached aggregate is behind. Confirm against a strongly-consistent read before advancing
	// so we never regress a value another client already moved past us.
	fresh := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.APIReader.Get(ctx, client.ObjectKeyFromObject(instance), fresh); err != nil {
		return fmt.Errorf("failed to read fresh instance status for rotation aggregate: %w", err)
	}
	if cur := fresh.Status.LastRotatedClientSecret; cur != nil && !rotatedAt.After(cur.Time) {
		return nil
	}

	// The strongly-consistent read still trails the recorded rotation. If we rotated in this
	// reconcile, that's the expected first write of the aggregate (debug). Otherwise a prior
	// reconcile rotated but failed to persist the aggregate, leaving min-spacing blind until now.
	if rotatedThisReconcile {
		logf.FromContext(ctx).V(1).Info("Advancing instance rotation aggregate after rotation",
			"instance", client.ObjectKeyFromObject(fresh),
			"advancingTo", rotatedAt.UTC().Format(time.RFC3339))
	} else {
		logf.FromContext(ctx).Info("WARNING: instance rotation aggregate fell behind a recorded rotation, advancing to self-heal",
			"instance", client.ObjectKeyFromObject(fresh),
			"cachedLastRotatedClientSecret", fresh.Status.LastRotatedClientSecret,
			"advancingTo", rotatedAt.UTC().Format(time.RFC3339))
	}

	base := fresh.DeepCopy()
	fresh.Status.LastRotatedClientSecret = &metav1.Time{Time: rotatedAt}
	if err := common.PatchStatus(ctx, r.Client, fresh, base); err != nil {
		return fmt.Errorf("failed to advance instance LastRotatedClientSecret: %w", err)
	}
	return nil
}

// reconcileClientSecretData owns the client_secret key of the credentials Secret: it decides
// whether the secret must be regenerated, fills secretData accordingly, and maintains the
// rotation metrics. When storeClientSecret is false the operator never regenerates an existing
// credential: a previously stored value is carried forward untouched, an adopted client's
// externally-managed secret is left alone (no client_secret key), and only a client the
// operator just created may mint and store its initial secret. Returns the rotation timestamp
// (nil when nothing was rotated) and whether the rotation was scheduled.
// Extracted to keep ReconcileSecret under the cyclomatic complexity limit.
func (r *Reconciler) reconcileClientSecretData(
	ctx context.Context,
	oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient,
	instance *pocketidinternalv1alpha1.PocketIDInstance,
	apiClient *pocketid.Client,
	observed []pid.OIDCClientSecretDto,
	declared string,
	secretName string,
	keys pocketidinternalv1alpha1.OIDCClientSecretKeys,
	secretData map[string][]byte,
) (minted *pid.OIDCClientSecretDto, scheduledRotation bool, err error) {
	if hasDeclaredClientSecret(oidcClient) {
		// SyncDeclaredClientSecret owns the value in Pocket-ID; here it only needs mirroring
		// into the managed Secret. Rotation never applies, so report the schedule as disabled
		// rather than leaving gauges from a previously rotating configuration behind.
		r.recordRotationSchedule(oidcClient, rotationEval{})
		if !storeClientSecret(oidcClient) {
			return nil, false, nil
		}
		secretData[keys.ClientSecret] = []byte(declared)
		return nil, false, nil
	}

	if _, pending := r.pendingInitialMint[client.ObjectKeyFromObject(oidcClient)]; !storeClientSecret(oidcClient) && !pending {
		// Record the rotation schedule as disabled so gauges from a previously enabled
		// schedule cannot linger when rotation and storeClientSecret are turned off in
		// the same update.
		r.recordRotationSchedule(oidcClient, rotationEval{})

		// A stored client_secret can only have been minted by the operator (created
		// client); keep it. Adopted clients never have one.
		existing := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Name: secretName, Namespace: oidcClient.Namespace}, existing); err == nil {
			if v, ok := existing.Data[keys.ClientSecret]; ok {
				secretData[keys.ClientSecret] = v
			}
		}

		if helpers.HasAnnotation(oidcClient, regenerateClientSecretAnnotation, "true") {
			logf.FromContext(ctx).Info("Ignoring regenerate-client-secret annotation: secret.storeClientSecret is false",
				"name", oidcClient.Name)
		}
		return nil, false, nil
	}

	// Seed the rotation counters at 0 so this client's first rotation of each kind registers
	// as a visible 0→1 step for increase()/rate() rather than a dropped first sample.
	metrics.InitOIDCClientRotationCounters(oidcClient.Namespace, oidcClient.Name)

	decision, err := r.secretRegenDecision(ctx, oidcClient, instance, secretName)
	if err != nil {
		return nil, false, err
	}
	scheduledRotation = decision.scheduled

	// Refresh the schedule gauges from the evaluation so the dashboard reflects the
	// current state even on reconciles that do not rotate.
	if decision.evaluated {
		r.recordRotationSchedule(oidcClient, decision.eval)
	}

	stored := string(decision.existing.Data[keys.ClientSecret])

	// The stored value matches none of the client's secrets, so it authenticates nothing and the
	// client is broken until replaced — rotation gates do not apply. This asks whether the value
	// is present rather than which secret it is: an unresolvable but present value would otherwise
	// mint a replacement every reconcile. An externally-managed secret cannot reach here:
	// storeClientSecret false returns above.
	if !decision.regenerate && stored != "" && !clientSecretPresent(stored, observed) {
		decision.regenerate, decision.trigger, decision.scheduled = true, "drift", false
		scheduledRotation = false
		logf.FromContext(ctx).Info("Stored client secret no longer exists in Pocket-ID; minting a replacement",
			"name", oidcClient.Name, "clientID", oidcClient.Status.ClientID)
	}

	if !decision.regenerate {
		// update existing secret
		secretData[keys.ClientSecret] = decision.existing.Data[keys.ClientSecret]
		return nil, scheduledRotation, nil
	}

	if apiClient == nil {
		return nil, false, fmt.Errorf("apiClient is required to regenerate client secret")
	}

	// A generated secret exists only in the credentials Secret, so nothing that could be it may be
	// retired to make space for its replacement.
	if err := r.makeRoomForClientSecret(ctx, oidcClient, apiClient, stored, false, observed); err != nil {
		return nil, false, err
	}

	logf.FromContext(ctx).Info("Rotating client secret",
		"name", oidcClient.Name, "clientID", oidcClient.Status.ClientID, "trigger", decision.trigger)

	created, clientSecret, err := r.mintClientSecret(ctx, oidcClient, apiClient, observed)
	if err != nil {
		metrics.OIDCClientSecretRotations.WithLabelValues(oidcClient.Namespace, oidcClient.Name, "error", decision.trigger).Inc()
		return nil, false, fmt.Errorf("failed to create client secret: %w", err)
	}
	metrics.OIDCClientSecretRotations.WithLabelValues(oidcClient.Namespace, oidcClient.Name, "success", decision.trigger).Inc()
	secretData[keys.ClientSecret] = []byte(clientSecret)

	return &created, scheduledRotation, nil
}

// rotationTimestamp stamps a rotation for the Secret's annotations and the instance aggregate. A
// rotation is exactly a mint, so there is nothing to record when the stored credential was reused.
func rotationTimestamp(minted *pid.OIDCClientSecretDto) *metav1.Time {
	if minted == nil {
		return nil
	}
	now := metav1.NewTime(time.Now())
	return &now
}

// regenDecision is the outcome of secretRegenDecision: whether to regenerate the client
// secret, what triggered it, whether it was a scheduled rotation (which drives the instance
// aggregate), the existing secret, and the rotation evaluation when one was performed.
type regenDecision struct {
	regenerate bool
	// trigger is "initial", "manual", or "scheduled"; only meaningful when regenerate is true.
	trigger string
	// scheduled is true for any automatic scheduled rotation (interval- or window-driven);
	// false for "initial" and "manual" triggers. Only scheduled rotations advance the
	// instance-wide aggregate.
	scheduled bool
	existing  *corev1.Secret
	// eval holds the rotation evaluation. evaluated reports whether it was populated (i.e.
	// rotationDue ran), so the schedule gauges are only recorded from a real evaluation.
	eval      rotationEval
	evaluated bool
}

// secretRegenDecision fetches the existing client secret (if any) and decides whether it
// needs to be regenerated and what triggered the regeneration. When a scheduled rotation was
// due but deferred by a downstream gate, it records the deferral metric.
// Extracted to keep ReconcileSecret under the cyclomatic complexity limit.
func (r *Reconciler) secretRegenDecision(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, instance *pocketidinternalv1alpha1.PocketIDInstance, secretName string) (regenDecision, error) {
	d := regenDecision{existing: &corev1.Secret{}}
	getErr := r.Get(ctx, client.ObjectKey{Name: secretName, Namespace: oidcClient.Namespace}, d.existing)
	if getErr != nil {
		d.regenerate, d.trigger = true, "initial"
		return d, nil
	}
	keys := r.GetSecretKeys(oidcClient)
	if _, exists := d.existing.Data[keys.ClientSecret]; !exists {
		d.regenerate, d.trigger = true, "initial"
		return d, nil
	}
	if helpers.HasAnnotation(oidcClient, regenerateClientSecretAnnotation, "true") {
		d.regenerate, d.trigger = true, "manual"
		return d, nil
	}
	eval, err := r.rotationDue(ctx, oidcClient, instance, d.existing)
	d.eval, d.evaluated = eval, true
	if err != nil {
		// A due rotation hit a window/config error; record it before propagating.
		if eval.deferReason != "" {
			metrics.OIDCClientRotationDeferred.WithLabelValues(oidcClient.Namespace, oidcClient.Name, eval.deferReason).Inc()
		}
		return d, err
	}
	if eval.due {
		d.regenerate, d.trigger, d.scheduled = true, "scheduled", true
	} else if eval.deferReason != "" {
		metrics.OIDCClientRotationDeferred.WithLabelValues(oidcClient.Namespace, oidcClient.Name, eval.deferReason).Inc()
	}
	return d, nil
}

// rotationTrigger reports whether a rotation is owed — its time-based trigger has fired since the
// anchor (last rotation, or creation when never rotated) — and the current state of any configured
// maintenance window. The two trigger modes are selected by whether interval is set:
//   - interval set:   owed once the interval has elapsed. The window, if configured, is evaluated
//     only when owed (its open state confines the rotation but never triggers it).
//   - interval unset: window-driven. The window opening is the trigger, so owed and the window's
//     open state are derived together from the same schedule: owed means a window
//     has opened since the anchor that has not been acted on.
//
// hasWindow reports whether a window is configured. An invalid window returns an error.
func rotationTrigger(rot *pocketidinternalv1alpha1.ClientSecretRotation, lastRotated, creation, now time.Time) (owed, windowOpen, hasWindow bool, err error) {
	hasWindow = rot.Window != nil
	if rot.Interval != nil {
		owed = intervalElapsed(now, lastRotated, creation, rot.Interval.Duration)
		if owed && hasWindow {
			windowOpen, err = withinWindow(now, rot.Window.Opens, rot.Window.ClosesAfter.Duration)
		}
		return owed, windowOpen, hasWindow, err
	}
	// Interval unset: the window is the sole trigger, so it must be configured. Admission (CEL)
	// guarantees this for enabled rotations, but guard the dereference so a malformed object
	// surfaces a clear error instead of panicking the reconcile loop.
	if !hasWindow {
		return false, false, false, fmt.Errorf("rotation has neither interval nor window configured")
	}
	windowOpen, owed, err = windowRotationDue(now, rotationAnchor(lastRotated, creation), rot.Window.Opens, rot.Window.ClosesAfter.Duration)
	return owed, windowOpen, hasWindow, err
}

// rotationDue checks whether all rotation gates pass: the time-based trigger (interval-driven or
// window-driven), the optional maintenance window, and instance-wide min-spacing. It returns a
// rotationEval describing the decision (and, when an owed rotation was blocked, which gate
// deferred it) so callers can drive logging, metrics, and the schedule gauges.
// The min-spacing check fetches a fresh instance status directly from the API server
// (bypassing the cache) so a rotation written by a previous reconcile is visible immediately.
func (r *Reconciler) rotationDue(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, instance *pocketidinternalv1alpha1.PocketIDInstance, existingSecret *corev1.Secret) (rotationEval, error) {
	log := logf.FromContext(ctx)
	eval := rotationEval{}

	rot := oidcClient.Spec.ClientSecretRotation
	if rot == nil || !rot.Enabled {
		return eval, nil
	}
	eval.enabled = true
	now := time.Now()
	creation := oidcClient.CreationTimestamp.Time

	// Read the last rotation timestamp; the zero value means the secret has never been rotated.
	if ts, ok := existingSecret.Annotations[lastRotatedAtAnnotation]; ok {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			eval.lastRotated = t
		}
	}
	eval.anchor = rotationAnchor(eval.lastRotated, creation)
	if rot.Interval != nil {
		eval.interval = rot.Interval.Duration
	}

	// Gate 1: trigger. A rotation is "owed" when its time-based trigger has fired since the anchor
	// — an elapsed interval (interval-driven) or a maintenance-window opening (window-driven).
	owed, windowOpen, hasWindow, err := rotationTrigger(rot, eval.lastRotated, creation, now)
	if err != nil {
		eval.deferReason = "window_error"
		return eval, err
	}
	if !owed {
		if rot.Interval != nil {
			log.V(1).Info("Secret rotation not due: interval not yet elapsed", "nextEligible", eval.nextEligible())
		} else {
			log.V(1).Info("Secret rotation not due: no maintenance window has opened since the last rotation",
				"lastRotated", eval.lastRotated)
		}
		return eval, nil
	}

	// Gate 2: maintenance window. When configured, an owed rotation may only fire while the window
	// is open; otherwise it is deferred. The two modes record distinct reasons because they mean
	// opposite things: interval-driven "window_closed" is healthy waiting (the interval elapsed
	// ahead of the window and will rotate at the next opening), whereas window-driven
	// "window_missed" means an opening passed unserved (operator down, min-spacing starvation, or
	// a freshly adopted secret) and the rotation has fallen a full cycle behind.
	if hasWindow && !windowOpen {
		eval.deferReason = "window_closed"
		if rot.Interval == nil {
			eval.deferReason = "window_missed"
		}
		log.V(1).Info("Secret rotation deferred: maintenance window closed",
			"reason", eval.deferReason, "windowOpens", rot.Window.Opens, "closesAfter", rot.Window.ClosesAfter.Duration)
		return eval, nil
	}

	// Gate 3: instance-wide min-spacing. Bypass the cache for a fresh status read
	// so a rotation written by a previous reconcile is visible immediately.
	fresh := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.APIReader.Get(ctx, client.ObjectKeyFromObject(instance), fresh); err != nil {
		return eval, fmt.Errorf("failed to get fresh instance status for min-spacing check: %w", err)
	}
	var minSpacing time.Duration
	if fresh.Spec.OIDCClientRotation != nil {
		minSpacing = fresh.Spec.OIDCClientRotation.MinSpacing.Duration
	}
	if !minSpacingOK(now, fresh.Status.LastRotatedClientSecret, minSpacing) {
		eval.deferReason = "min_spacing"
		log.Info("Secret rotation deferred: instance min-spacing not satisfied",
			"minSpacing", minSpacing, "lastGlobalRotation", fresh.Status.LastRotatedClientSecret)
		return eval, nil
	}

	eval.due = true
	return eval, nil
}

// storeClientSecret reports whether the client secret should be stored in the
// Secret (and therefore regenerated when needed). Defaults to true.
func storeClientSecret(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) bool {
	if oidcClient.Spec.Secret != nil && oidcClient.Spec.Secret.StoreClientSecret != nil {
		return *oidcClient.Spec.Secret.StoreClientSecret
	}
	return true
}

// checkSecretWritable returns errSecretConflict when the credentials Secret exists but this client
// cannot write it. The cache holds only managed Secrets, so a miss is confirmed against the API
// server before treating the name as free.
func (r *Reconciler) checkSecretWritable(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, name string) error {
	key := client.ObjectKey{Namespace: oidcClient.Namespace, Name: name}
	secret := &corev1.Secret{}
	err := r.Get(ctx, key, secret)
	if apierrors.IsNotFound(err) {
		if err = r.APIReader.Get(ctx, key, secret); apierrors.IsNotFound(err) {
			return nil
		}
		if err == nil && !common.IsManagedByOperator(secret) {
			return fmt.Errorf("%w: Secret %q exists and is not managed by the operator", errSecretConflict, name)
		}
	}
	if err != nil {
		return fmt.Errorf("failed to get secret: %w", err)
	}
	if owner := metav1.GetControllerOf(secret); owner != nil && owner.UID != oidcClient.UID {
		return fmt.Errorf("%w: Secret %q is controlled by %s %q", errSecretConflict, name, owner.Kind, owner.Name)
	}
	return nil
}

// discardRejectedMint deletes a minted secret whose Secret write certainly stored nothing: left
// behind, each retry adds one until Pocket-ID's cap forces out the credential in use. An ambiguous
// failure keeps it, as the write may have landed.
func discardRejectedMint(ctx context.Context, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apiClient *pocketid.Client, minted *pid.OIDCClientSecretDto, writeErr error) {
	var owned *controllerutil.AlreadyOwnedError
	rejected := apierrors.IsAlreadyExists(writeErr) || apierrors.IsConflict(writeErr) || apierrors.IsForbidden(writeErr) ||
		apierrors.IsInvalid(writeErr) || stderrors.As(writeErr, &owned)
	if minted == nil || !rejected {
		return
	}
	if err := deleteClientSecret(ctx, apiClient, oidcClient.Status.ClientID, minted.ID); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to discard a client secret that could not be stored",
			"name", oidcClient.Name, "clientID", oidcClient.Status.ClientID)
	}
}

func (r *Reconciler) GetSecretName(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) string {
	if oidcClient.Spec.Secret != nil && oidcClient.Spec.Secret.Name != "" {
		return oidcClient.Spec.Secret.Name
	}
	return oidcClient.Name + "-oidc-credentials"
}

func (r *Reconciler) GetSecretLabels(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) map[string]string {
	secretLabels := common.ManagedByLabels(nil)

	if oidcClient.Spec.Secret != nil {
		if oidcClient.Spec.Secret.AdditionalLabels != nil {
			for k, v := range oidcClient.Spec.Secret.AdditionalLabels {
				_, exists := secretLabels[k]
				if !exists {
					secretLabels[k] = v
				}
			}
		}
	}
	return secretLabels
}

// GetSecretAnnotations returns the user-defined annotations to apply to the managed
// secret. Operator-managed annotations are applied separately and take precedence.
func (r *Reconciler) GetSecretAnnotations(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) map[string]string {
	if oidcClient.Spec.Secret == nil || oidcClient.Spec.Secret.AdditionalAnnotations == nil {
		return nil
	}

	annotations := make(map[string]string, len(oidcClient.Spec.Secret.AdditionalAnnotations))
	maps.Copy(annotations, oidcClient.Spec.Secret.AdditionalAnnotations)
	return annotations
}

// operatorManagedSecretAnnotations are annotations the operator writes on the
// managed secret. They cannot be overridden by AdditionalAnnotations.
var operatorManagedSecretAnnotations = map[string]struct{}{
	lastRotatedAtAnnotation:           {},
	lastScheduledRotationAtAnnotation: {},
}

// reconcileSecretAnnotations sets the secret's annotations to the desired
// user-defined set while retaining any operator-managed annotations already
// present. This drops annotations removed from the spec without disturbing
// operator-owned ones.
func reconcileSecretAnnotations(secret *corev1.Secret, desired map[string]string) {
	preserved := make(map[string]string)
	for key := range operatorManagedSecretAnnotations {
		if v, ok := secret.Annotations[key]; ok {
			preserved[key] = v
		}
	}

	if len(desired) == 0 && len(preserved) == 0 {
		secret.Annotations = nil
		return
	}

	annotations := make(map[string]string, len(desired)+len(preserved))
	for k, v := range desired {
		if _, managed := operatorManagedSecretAnnotations[k]; managed {
			continue
		}
		annotations[k] = v
	}
	maps.Copy(annotations, preserved)
	secret.Annotations = annotations
}

// addInstanceURLData writes the issuer and the OIDC endpoints built from the instance's app
// URL. Nothing is written when there is no app URL.
func addInstanceURLData(appURL string, keys pocketidinternalv1alpha1.OIDCClientSecretKeys, secretData map[string][]byte) {
	if appURL == "" {
		return
	}
	secretData[keys.IssuerURL] = []byte(appURL)
	secretData[keys.DiscoveryURL] = []byte(appURL + "/.well-known/openid-configuration")
	secretData[keys.AuthorizationURL] = []byte(appURL + "/authorize")
	secretData[keys.TokenURL] = []byte(appURL + "/api/oidc/token")
	secretData[keys.UserinfoURL] = []byte(appURL + "/api/oidc/userinfo")
	secretData[keys.JwksURL] = []byte(appURL + "/.well-known/jwks.json")
	secretData[keys.EndSessionURL] = []byte(appURL + "/api/oidc/end-session")
}

func (r *Reconciler) GetSecretKeys(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) pocketidinternalv1alpha1.OIDCClientSecretKeys {
	defaults := pocketidinternalv1alpha1.OIDCClientSecretKeys{
		ClientID:           "client_id",
		ClientSecret:       "client_secret",
		IssuerURL:          "issuer_url",
		CallbackURLs:       "callback_urls",
		LogoutCallbackURLs: "logout_callback_urls",
		DiscoveryURL:       "discovery_url",
		AuthorizationURL:   "authorization_url",
		TokenURL:           "token_url",
		UserinfoURL:        "userinfo_url",
		JwksURL:            "jwks_url",
		EndSessionURL:      "end_session_url",
		Resource:           "resource",
		Scopes:             "scopes",
	}

	if oidcClient.Spec.Secret == nil || oidcClient.Spec.Secret.Keys == nil {
		return defaults
	}

	keys := *oidcClient.Spec.Secret.Keys

	if keys.ClientID == "" {
		keys.ClientID = defaults.ClientID
	}
	if keys.ClientSecret == "" {
		keys.ClientSecret = defaults.ClientSecret
	}
	if keys.IssuerURL == "" {
		keys.IssuerURL = defaults.IssuerURL
	}
	if keys.CallbackURLs == "" {
		keys.CallbackURLs = defaults.CallbackURLs
	}
	if keys.LogoutCallbackURLs == "" {
		keys.LogoutCallbackURLs = defaults.LogoutCallbackURLs
	}
	if keys.DiscoveryURL == "" {
		keys.DiscoveryURL = defaults.DiscoveryURL
	}
	if keys.AuthorizationURL == "" {
		keys.AuthorizationURL = defaults.AuthorizationURL
	}
	if keys.TokenURL == "" {
		keys.TokenURL = defaults.TokenURL
	}
	if keys.UserinfoURL == "" {
		keys.UserinfoURL = defaults.UserinfoURL
	}
	if keys.JwksURL == "" {
		keys.JwksURL = defaults.JwksURL
	}
	if keys.EndSessionURL == "" {
		keys.EndSessionURL = defaults.EndSessionURL
	}
	if keys.Resource == "" {
		keys.Resource = defaults.Resource
	}
	if keys.Scopes == "" {
		keys.Scopes = defaults.Scopes
	}

	return keys
}

func (r *Reconciler) requestsForUserGroup(ctx context.Context, obj client.Object) []reconcile.Request {
	group, ok := obj.(*pocketidinternalv1alpha1.PocketIDUserGroup)
	if !ok {
		return nil
	}

	seen := make(map[client.ObjectKey]struct{})
	var requests []reconcile.Request

	// Forward: OIDCClients whose spec.allowedUserGroups references this group
	clients := &pocketidinternalv1alpha1.PocketIDOIDCClientList{}
	if err := r.List(ctx, clients, client.MatchingFields{
		common.OIDCClientAllowedGroupIndexKey: client.ObjectKeyFromObject(group).String(),
	}); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list OIDC clients for user group", "userGroup", client.ObjectKeyFromObject(group))
		return nil
	}
	for i := range clients.Items {
		key := client.ObjectKeyFromObject(&clients.Items[i])
		seen[key] = struct{}{}
		requests = append(requests, reconcile.Request{NamespacedName: key})
	}

	// Reverse: OIDCClients referenced in this UserGroup's spec.allowedOIDCClients
	for _, ref := range group.Spec.AllowedOIDCClients {
		if ref.Name == "" {
			continue
		}
		namespace := ref.Namespace
		if namespace == "" {
			namespace = group.Namespace
		}
		key := client.ObjectKey{Namespace: namespace, Name: ref.Name}
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			requests = append(requests, reconcile.Request{NamespacedName: key})
		}
	}

	return requests
}

// oidcClientPredicate gates which events enqueue a reconcile. GenerationChangedPredicate
// alone drops annotation-only edits (annotations don't bump metadata.generation), which
// would delay a manual regenerate-client-secret request until the next periodic resync.
// Or-ing in AnnotationChangedPredicate lets the annotation force an immediate rotation
// while still filtering out status-only updates.
func oidcClientPredicate() predicate.Predicate {
	return predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{})
}

// userGroupPredicate also passes a change to status.groupID, which clients resolve group
// references from, so a newly created group is granted access without waiting for a resync.
// Other status updates stay filtered: a client reconcile rewrites the group's allowed clients
// in Pocket-ID, so reacting to them would ping-pong between the two controllers (#103).
func userGroupPredicate() predicate.Predicate {
	return predicate.Or(predicate.GenerationChangedPredicate{}, predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldGroup, okOld := e.ObjectOld.(*pocketidinternalv1alpha1.PocketIDUserGroup)
			newGroup, okNew := e.ObjectNew.(*pocketidinternalv1alpha1.PocketIDUserGroup)
			return okOld && okNew && oldGroup.Status.GroupID != newGroup.Status.GroupID
		},
	})
}

// credentialsSecretPredicate passes a deleted credentials Secret, or one whose data changed, so it is repaired
// without waiting for a resync. Creates are dropped: the operator makes them, and the cache's
// initial list duplicates the clients' own events.
func credentialsSecretPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSecret, okOld := e.ObjectOld.(*corev1.Secret)
			newSecret, okNew := e.ObjectNew.(*corev1.Secret)
			return okOld && okNew && !maps.EqualFunc(oldSecret.Data, newSecret.Data, bytes.Equal)
		},
	}
}

// instancePredicate passes a change to the instance's app URL, which the credentials Secret carries.
func instancePredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		DeleteFunc: func(event.DeleteEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldInstance, okOld := e.ObjectOld.(*pocketidinternalv1alpha1.PocketIDInstance)
			newInstance, okNew := e.ObjectNew.(*pocketidinternalv1alpha1.PocketIDInstance)
			return okOld && okNew && oldInstance.EffectiveAppURL() != newInstance.EffectiveAppURL()
		},
	}
}

// requestsForInstance enqueues the OIDC clients that select the instance. A nil selector
// selects every instance, as in common.SelectInstance.
func (r *Reconciler) requestsForInstance(ctx context.Context, obj client.Object) []reconcile.Request {
	clients := &pocketidinternalv1alpha1.PocketIDOIDCClientList{}
	if err := r.List(ctx, clients); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list OIDC clients for instance", "instance", client.ObjectKeyFromObject(obj))
		return nil
	}

	var requests []reconcile.Request
	for i := range clients.Items {
		sel := clients.Items[i].Spec.InstanceSelector
		if s, err := metav1.LabelSelectorAsSelector(sel); sel == nil || (err == nil && s.Matches(labels.Set(obj.GetLabels()))) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&clients.Items[i])})
		}
	}
	return requests
}

// requestsForAPI enqueues OIDC clients whose spec.apiAccess references the given API,
// so they re-resolve permission IDs when the API's spec changes.
func (r *Reconciler) requestsForAPI(ctx context.Context, obj client.Object) []reconcile.Request {
	api, ok := obj.(*pocketidinternalv1alpha1.PocketIDAPI)
	if !ok {
		return nil
	}

	clients := &pocketidinternalv1alpha1.PocketIDOIDCClientList{}
	if err := r.List(ctx, clients, client.MatchingFields{
		common.OIDCClientAPIAccessIndexKey: client.ObjectKeyFromObject(api).String(),
	}); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list OIDC clients for API", "api", client.ObjectKeyFromObject(api))
		return nil
	}

	requests := make([]reconcile.Request, 0, len(clients.Items))
	for i := range clients.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&clients.Items[i])})
	}
	return requests
}

// requestsForClaimMappingPolicy enqueues the OIDC clients that reference the given policy.
func (r *Reconciler) requestsForClaimMappingPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	clients := &pocketidinternalv1alpha1.PocketIDOIDCClientList{}
	if err := r.List(ctx, clients, client.MatchingFields{
		common.OIDCClientClaimMappingPolicyIndexKey: client.ObjectKeyFromObject(obj).String(),
	}); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list OIDC clients for claim mapping policy", "policy", client.ObjectKeyFromObject(obj))
		return nil
	}

	requests := make([]reconcile.Request, 0, len(clients.Items))
	for i := range clients.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&clients.Items[i])})
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	ctx := context.Background()
	if err := mgr.GetFieldIndexer().IndexField(ctx, &pocketidinternalv1alpha1.PocketIDOIDCClient{}, common.OIDCClientAllowedGroupIndexKey, func(raw client.Object) []string {
		oidcClient, ok := raw.(*pocketidinternalv1alpha1.PocketIDOIDCClient)
		if !ok {
			return nil
		}

		if len(oidcClient.Spec.AllowedUserGroups) == 0 {
			return nil
		}

		keys := make([]string, 0, len(oidcClient.Spec.AllowedUserGroups))
		for _, ref := range oidcClient.Spec.AllowedUserGroups {
			if ref.Name == "" {
				continue
			}
			namespace := ref.Namespace
			if namespace == "" {
				namespace = oidcClient.Namespace
			}
			keys = append(keys, fmt.Sprintf("%s/%s", namespace, ref.Name))
		}
		return keys
	}); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(ctx, &pocketidinternalv1alpha1.PocketIDOIDCClient{}, common.OIDCClientAPIAccessIndexKey, func(raw client.Object) []string {
		oidcClient, ok := raw.(*pocketidinternalv1alpha1.PocketIDOIDCClient)
		if !ok {
			return nil
		}

		if len(oidcClient.Spec.APIAccess) == 0 {
			return nil
		}

		keys := make([]string, 0, len(oidcClient.Spec.APIAccess))
		for _, grant := range oidcClient.Spec.APIAccess {
			if grant.APIRef.Name == "" {
				continue
			}
			namespace := grant.APIRef.Namespace
			if namespace == "" {
				namespace = oidcClient.Namespace
			}
			keys = append(keys, fmt.Sprintf("%s/%s", namespace, grant.APIRef.Name))
		}
		return keys
	}); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(ctx, &pocketidinternalv1alpha1.PocketIDOIDCClient{}, common.OIDCClientClaimMappingPolicyIndexKey, func(raw client.Object) []string {
		if ref, ok := helpers.ClaimMappingPolicyRef(raw.(*pocketidinternalv1alpha1.PocketIDOIDCClient)); ok {
			return []string{ref.String()}
		}
		return nil
	}); err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDOIDCClient{}, builder.WithPredicates(oidcClientPredicate())).
		Owns(&corev1.Secret{}, builder.WithPredicates(credentialsSecretPredicate())).
		Watches(
			&pocketidinternalv1alpha1.PocketIDUserGroup{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForUserGroup),
			builder.WithPredicates(userGroupPredicate()),
		).
		// No GenerationChangedPredicate here: clients resolve permission keys to IDs from
		// the API's status.permissions, which changes without a spec/generation bump (e.g.
		// after the API is externally recreated with new permission IDs). Watching all
		// changes gives clients an instant re-resolve instead of waiting for a resync.
		Watches(
			&pocketidinternalv1alpha1.PocketIDAPI{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForAPI),
		).
		// Unfiltered for the same reason: clients resolve their policy from its status.policyID.
		Watches(
			&pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForClaimMappingPolicy),
		).
		Watches(
			&pocketidinternalv1alpha1.PocketIDInstance{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForInstance),
			builder.WithPredicates(instancePredicate()),
		).
		Named("pocketidoidcclient").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(r)
}
