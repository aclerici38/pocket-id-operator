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

package instance

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/mod/semver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1apply "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1apply "k8s.io/client-go/applyconfigurations/core/v1"
	metav1apply "k8s.io/client-go/applyconfigurations/meta/v1"
	policyv1apply "k8s.io/client-go/applyconfigurations/policy/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1apply "sigs.k8s.io/gateway-api/applyconfiguration/apis/v1"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"github.com/oapi-codegen/nullable"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	// latestTestedPocketIDVersion is the most recent pocket-id upstream version tested.
	// renovate: datasource=docker depName=ghcr.io/pocket-id/pocket-id
	latestTestedPocketIDVersion = "v3.6.0"

	// DefaultPocketIDImage is the image used when spec.image is empty.
	DefaultPocketIDImage = "ghcr.io/pocket-id/pocket-id:v3.6.0@sha256:ac9641f9d6edf9f98f02aa946706206fea63ffe18e8d7c05fe142c8f03b9de21"

	// Environment variable mapping
	envEncryptionKey      = "ENCRYPTION_KEY"
	envDBConnectionString = "DB_CONNECTION_STRING"
	envAppURL             = "APP_URL"
	envStaticAPIKey       = "STATIC_API_KEY"
	envTrustProxy         = "TRUST_PROXY"

	appName = "pocket-id"
	// appPort is the port Pocket-ID serves on, plaintext or TLS.
	appPort = 1411
	// clusterPort is Pocket-ID's default CLUSTER_PORT, where its Francis host listens, with or without HA.
	clusterPort = 1414
	// defaultMetricsPort is Pocket-ID's Prometheus port when spec.metrics.port is unset.
	defaultMetricsPort = 9464

	defaultMountPath = "/app/data"

	// tlsVolumeName/tlsMountPath locate the mounted spec.tls certificate Secret.
	tlsVolumeName = "tls"
	tlsMountPath  = "/etc/pocket-id/tls"

	// tmpfsVolumeName is mounted at /tmp, needed for the v3 upgrade tool, and at
	// the cache folder unless spec.persistence.cache is enabled.
	tmpfsVolumeName = "tmpfs"
	tmpSubPath      = "tmp"
	tmpMountPath    = "/tmp"
	cacheSubPath    = "cache"
	// defaultCachePath is where Pocket-ID's default CACHE_PATH resolves to.
	defaultCachePath = "/app/cache"
)

// APIClientFactory builds the Pocket-ID API client used to talk to an instance.
// It mirrors common.GetAPIClient and exists so tests can inject a client that
// targets a local server instead of the in-cluster Service DNS name, which is
// unresolvable under envtest.
type APIClientFactory func(ctx context.Context, k8sClient client.Client, apiReader client.Reader, instance *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error)

// Reconciler reconciles a PocketIDInstance object
type Reconciler struct {
	client.Client
	APIReader client.Reader
	Scheme    *runtime.Scheme

	// GatewayAPI is set when the HTTPRoute CRD was installed at startup. HTTPRoutes are
	// only cached, watched and managed when it is.
	GatewayAPI bool

	Disabled common.DisabledFeatures
	// WorkloadNamespaces are the only namespaces to deploy instances in. Empty allows all of them.
	WorkloadNamespaces []string

	// NewAPIClient builds the Pocket-ID API client for an instance. When nil it
	// defaults to common.GetAPIClient; tests override it to avoid real network I/O.
	NewAPIClient APIClientFactory

	// Exit terminates the operator process when an instance reports an unsupported
	// pocket-id version. When nil it defaults to os.Exit; tests override it to observe
	// the halt without killing the test binary.
	Exit func(code int)
}

// halt ends the operator process. Callers must treat it as terminal: nothing after it
// runs in production, even though an injected Exit in tests may return.
func (r *Reconciler) halt(code int) {
	if r.Exit != nil {
		r.Exit(code)
		return
	}
	os.Exit(code)
}

// apiTimeout bounds the API requests of a reconcile. Instances reconcile one at a time, and a
// request to a pod that just stopped can hang until the 30s dial timeout, holding up every instance.
const apiTimeout = 5 * time.Second

// apiClientFor returns the Pocket-ID API client for the instance, using the
// injected factory when set and falling back to the production default.
func (r *Reconciler) apiClientFor(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
	if r.NewAPIClient != nil {
		return r.NewAPIClient(ctx, r.Client, r.APIReader, instance)
	}
	return common.GetAPIClient(ctx, r.Client, r.APIReader, instance)
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances/status,verbs=patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=deployments;statefulsets,verbs=get;list;watch;create;patch;delete,roleName=pocket-id-operator-workloads-role
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch;create;patch;delete,roleName=pocket-id-operator-workloads-role
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get,roleName=pocket-id-operator-secret-refs-role
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=list;watch;create;update;patch;delete,roleName=pocket-id-operator-secrets-create-role
// +kubebuilder:rbac:groups=core,resources=persistentvolumeclaims,verbs=get;list;watch;create;patch;delete,roleName=pocket-id-operator-persistentvolumeclaims-role
// +kubebuilder:rbac:groups=core,resources=pods,verbs=list,roleName=pocket-id-operator-workloads-role
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes,verbs=get;list;watch;create;patch;delete,roleName=pocket-id-operator-httproutes-role
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;patch;delete,roleName=pocket-id-operator-poddisruptionbudgets-role
//
// Deployments, StatefulSets and Services are never deleted, but OpenShift's OwnerReferencesPermissionEnforcement
// requires delete to change their owner references.

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	instance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.Get(ctx, req.NamespacedName, instance); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDInstance", req.Namespace, req.Name)
			metrics.DeleteInstanceInfo(req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDInstance", "name", instance.Name)

	// Dropping the condition needs no Pocket ID access, so don't wait behind the early returns below.
	if instance.Spec.BuiltInAPI == nil && meta.FindStatusCondition(instance.Status.Conditions, builtInAPICondition) != nil {
		base := instance.DeepCopy()
		meta.RemoveStatusCondition(&instance.Status.Conditions, builtInAPICondition)
		if err := common.PatchStatus(ctx, r.Client, instance, base); err != nil {
			return ctrl.Result{}, err
		}
	}

	// External instances skip the deploy pipeline; the operator only manages OIDC
	// clients/users/groups via the existing instance's API.
	if instance.Spec.External != nil {
		return r.reconcileExternal(ctx, instance)
	}
	if r.workloadsDisabled(instance.Namespace) {
		return ctrl.Result{}, r.reportWorkloadsDisabled(ctx, instance)
	}

	// Run every step so one failure doesn't block the others, and report the first on Ready.
	var failReason string
	var errs []error
	check := func(reason string, err error) {
		if err != nil {
			failReason = cmp.Or(failReason, reason)
			errs = append(errs, err)
		}
	}
	// The workload hashes the static API key, so it waits for the Secret.
	var draining bool
	apiKey, err := r.ensureStaticAPIKeySecret(ctx, instance)
	check("StaticAPIKeySecretFailed", err)
	// With PVCs disabled this only checks the spec. Don't replace a running pod with one whose PVC will never exist.
	if err == nil && r.Disabled.PersistentVolumeClaims {
		err = r.reconcileVolume(ctx, instance)
	}
	if err == nil {
		draining, err = r.reconcileWorkload(ctx, instance, apiKey)
		check("WorkloadFailed", err)
	}
	check("ServiceFailed", r.reconcileService(ctx, instance))
	check("PodDisruptionBudgetFailed", r.reconcilePodDisruptionBudget(ctx, instance))
	check("HTTPRouteFailed", r.reconcileHTTPRoute(ctx, instance))
	check("VolumeFailed", r.reconcileVolume(ctx, instance))

	// Skip the API steps on failure: the version check could halt on a pod the failed apply left running.
	reconcileErr := stderrors.Join(errs...)
	rolledOut, statusErr := r.updateStatus(ctx, instance, draining, failReason, reconcileErr)
	if err := stderrors.Join(reconcileErr, statusErr); err != nil {
		return ctrl.Result{}, err
	}

	// Pod deletions don't trigger a reconcile, so poll until the old pods are gone.
	// No pod serves the API meanwhile, so there's nothing to ask it.
	if draining {
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	// A workload status update or a change to spec.replicas triggers the next reconcile.
	if !rolledOut {
		return ctrl.Result{}, nil
	}

	apiCtx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()

	// Fetch and store the deployed PocketID version; also updates InstanceInfo gauge.
	//
	// An out-of-range version halts the process, so this must come after the workload apply,
	// the only thing that writes the new spec.image, and before any write to the API.
	apiClient, err := r.apiClientFor(apiCtx, instance)
	if err == nil {
		err = r.reconcileVersion(apiCtx, instance, apiClient)
	}
	if err != nil {
		log.Error(err, "Could not fetch PocketID version from API")
		// Still record info gauge with whatever version is currently known (may be empty).
		metrics.RecordInstanceInfo(instance.Namespace, instance.Name, instance.Status.Version, instance.Spec.DeploymentType, instance.Spec.AppURL)
		// Dependents wait on the version and nothing watched changes when the API recovers.
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	return r.reconcileSettings(ctx, apiCtx, instance, apiClient)
}

// reconcileExternal handles instances that adopt an existing Pocket-ID: no workload
// is created. The operator validates connectivity and reports Ready based on the
// API's reachability so downstream OIDC/User/Group reconcilers can use this client.
func (r *Reconciler) reconcileExternal(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	base := instance.DeepCopy()

	ready := metav1.ConditionFalse
	reason := "Unreachable"
	var message string
	apiCtx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()

	apiClient, err := r.apiClientFor(ctx, instance)
	if err != nil {
		reason = "APIClientError"
		message = err.Error()
		log.Error(err, "external instance API client unavailable")
	} else if version, vErr := pid.Decode[pid.CurrentVersionDto](apiClient.GetCurrentDeployedVersionOfPocketID(apiCtx)); vErr != nil {
		message = fmt.Sprintf("ping external Pocket-ID: %v", vErr)
		log.Error(vErr, "could not reach external Pocket-ID")
	} else {
		ready = metav1.ConditionTrue
		reason = "Ready"
		message = "Adopted external Pocket-ID"
		instance.Status.Version = version.CurrentVersion
		// Halt below, after the status patch persists the detected version.
	}

	meta.SetStatusCondition(&instance.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             ready,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: instance.Generation,
	})
	instance.Status.StaticAPIKeySecretName = ""

	if err := common.PatchStatus(ctx, r.Client, instance, base); err != nil {
		return ctrl.Result{}, err
	}

	metrics.RecordReadiness("PocketIDInstance", instance.Namespace, instance.Name, ready == metav1.ConditionTrue)
	metrics.RecordInstanceInfo(instance.Namespace, instance.Name, instance.Status.Version, "External", instance.Spec.External.URL)

	// Nothing the operator watches changes when an external instance recovers, so poll for it.
	if ready != metav1.ConditionTrue {
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	// Only a version observed just now halts: a stored one may be stale.
	r.haltIfUnsupportedVersion(log, instance, instance.Status.Version)
	return r.reconcileSettings(ctx, apiCtx, instance, apiClient)
}

func (r *Reconciler) workloadsDisabled(namespace string) bool {
	return r.Disabled.Workloads || len(r.WorkloadNamespaces) > 0 && !slices.Contains(r.WorkloadNamespaces, namespace)
}

// reportWorkloadsDisabled marks a non-external instance not Ready. Clearing the version keeps dependents off its API.
func (r *Reconciler) reportWorkloadsDisabled(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	base := instance.DeepCopy()
	instance.Status.Version = ""
	meta.SetStatusCondition(&instance.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             "WorkloadsDisabled",
		Message:            "Workloads are disabled in this namespace by the operator, so only external instances can be used",
		ObservedGeneration: instance.Generation,
	})
	metrics.RecordReadiness("PocketIDInstance", instance.Namespace, instance.Name, false)
	metrics.RecordInstanceInfo(instance.Namespace, instance.Name, "", instance.Spec.DeploymentType, instance.Spec.AppURL)
	return common.PatchStatus(ctx, r.Client, instance, base)
}

// reconcileWorkload applies the Deployment or StatefulSet, and reports whether it's stopping every pod first.
func (r *Reconciler) reconcileWorkload(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, apiKey string) (bool, error) {
	// Hash the static API key so a changed key rolls the pods
	secretHash := sha256.Sum256([]byte(apiKey))
	pt := r.buildPodTemplate(instance, hex.EncodeToString(secretHash[:]))

	podTemplate, err := specToApplyConfig[corev1apply.PodTemplateSpecApplyConfiguration](pt)
	if err != nil {
		return false, fmt.Errorf("convert pod template: %w", err)
	}

	replicas := ptr.Deref(instance.Spec.Replicas, 1)
	var draining bool
	if replicas > 0 {
		draining, err = r.shouldDrain(ctx, instance, pt)
		if err != nil {
			return false, fmt.Errorf("check workload pods: %w", err)
		}
		if draining {
			replicas = 0
		}
	}
	if instance.Spec.DeploymentType == "StatefulSet" {
		return draining, r.reconcileStatefulSet(ctx, instance, podTemplate, replicas)
	}
	return draining, r.reconcileDeployment(ctx, instance, podTemplate, replicas)
}

// shouldDrain reports whether old pods must stop before starting the requested pods.
// Francis turns a host away while a healthy one runs with a different HA_ENABLED.
func (r *Reconciler) shouldDrain(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, pt corev1.PodTemplateSpec) (bool, error) {
	deployment, sts := &appsv1.Deployment{}, &appsv1.StatefulSet{}
	obj, current, template := client.Object(deployment), &deployment.Spec.Replicas, &deployment.Spec.Template
	if instance.Spec.DeploymentType == "StatefulSet" {
		obj, current, template = sts, &sts.Spec.Replicas, &sts.Spec.Template
	}
	err := r.Get(ctx, client.ObjectKeyFromObject(instance), obj)
	if client.IgnoreNotFound(err) != nil {
		return false, err
	}
	// A workload can be deleted before its pods exit. At zero its template may
	// already have changed. In either case check the pods before starting any.
	if err == nil && ptr.Deref(*current, 1) != 0 && templateHAEnabled(*template) == templateHAEnabled(pt) {
		return false, nil
	}
	// Finished pods run nothing, and a ReplicaSet leaves evicted ones behind until pod GC.
	running := client.MatchingFieldsSelector{Selector: fields.AndSelectors(
		fields.OneTermNotEqualSelector("status.phase", string(corev1.PodFailed)),
		fields.OneTermNotEqualSelector("status.phase", string(corev1.PodSucceeded)),
	)}
	pods := &corev1.PodList{}
	err = r.APIReader.List(ctx, pods, client.InNamespace(instance.Namespace), client.MatchingLabels(selectorLabels(instance)), running, client.Limit(1))
	return len(pods.Items) > 0, err
}

// templateHAEnabled reads the HA_ENABLED the pocket-id container starts with, where the last entry wins as in Kubernetes.
func templateHAEnabled(pt corev1.PodTemplateSpec) (ha bool) {
	for _, c := range pt.Spec.Containers {
		for _, e := range c.Env {
			if c.Name == appName && e.Name == "HA_ENABLED" {
				ha, _ = strconv.ParseBool(e.Value)
			}
		}
	}
	return ha
}

// selectorLabels returns the labels that select the instance's pods.
func selectorLabels(instance *pocketidinternalv1alpha1.PocketIDInstance) map[string]string {
	return map[string]string{"app.kubernetes.io/name": appName, "app.kubernetes.io/instance": instance.Name}
}

// instanceLabels returns labels plus the managed-by and selector labels stamped on every object the instance owns.
func instanceLabels(instance *pocketidinternalv1alpha1.PocketIDInstance, labels map[string]string) map[string]string {
	merged := common.ManagedByLabels(labels)
	maps.Copy(merged, selectorLabels(instance))
	return merged
}

// specToApplyConfig converts a typed API object into its server-side-apply
// configuration by round-tripping through JSON. The two share field json tags, so
// this lets us build a merged spec as a regular typed struct and then hand it to
// the apply client.
func specToApplyConfig[T any](spec any) (*T, error) {
	data, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// resolveImage returns the pocket-id image to run: spec.image when set, otherwise the
// default for this operator release.
func resolveImage(instance *pocketidinternalv1alpha1.PocketIDInstance) string {
	return cmp.Or(instance.Spec.Image, DefaultPocketIDImage)
}

func (r *Reconciler) buildPodTemplate(instance *pocketidinternalv1alpha1.PocketIDInstance, staticAPIKeyHash string) corev1.PodTemplateSpec {
	var pt corev1.PodTemplateSpec
	if instance.Spec.PodTemplate != nil {
		pt = *instance.Spec.PodTemplate.DeepCopy()
	}

	// Use spec.labels/spec.annotations for single source of truth
	pt.Labels = instanceLabels(instance, instance.Spec.Labels)
	pt.Labels["app.kubernetes.io/managed-by"] = "pocket-id-operator"

	pt.Annotations = make(map[string]string)
	maps.Copy(pt.Annotations, instance.Spec.Annotations)
	if staticAPIKeyHash != "" {
		pt.Annotations["pocketid.internal/static-api-key-hash"] = staticAPIKeyHash
	}

	// No patches for the pocket-id container
	probeScheme := corev1.URISchemeHTTP
	if instance.Spec.TLS != nil {
		probeScheme = corev1.URISchemeHTTPS
	}

	httpProbe := func(endpoint string, probe corev1.Probe) *corev1.Probe {
		probe.HTTPGet = &corev1.HTTPGetAction{Path: endpoint, Port: intstr.FromInt32(appPort), Scheme: probeScheme}
		return &probe
	}
	// /livez stays up during migrations and shutdown, so neither triggers a restart.
	startupProbe := cmp.Or(instance.Spec.StartupProbe, httpProbe("/livez", corev1.Probe{
		PeriodSeconds: 2, TimeoutSeconds: 2, SuccessThreshold: 1, FailureThreshold: 30,
	}))
	livenessProbe := cmp.Or(instance.Spec.LivenessProbe, httpProbe("/livez", corev1.Probe{
		PeriodSeconds: 10, TimeoutSeconds: 5, SuccessThreshold: 1, FailureThreshold: 6,
	}))
	readinessProbe := cmp.Or(instance.Spec.ReadinessProbe, httpProbe("/healthz", corev1.Probe{
		PeriodSeconds: 5, TimeoutSeconds: 3, SuccessThreshold: 1, FailureThreshold: 3,
	}))

	mountPath := instance.Spec.Persistence.Path
	if mountPath == "" {
		mountPath = defaultMountPath
	}
	dataMount := corev1.VolumeMount{Name: "data", MountPath: mountPath}
	if instance.Spec.Persistence.SubPath != "" {
		dataMount.SubPath = instance.Spec.Persistence.SubPath
	}
	volumeMounts := append([]corev1.VolumeMount{dataMount}, instance.Spec.Persistence.ExtraVolumeMounts...)
	if instance.Spec.TLS != nil {
		volumeMounts = append(volumeMounts, corev1.VolumeMount{Name: tlsVolumeName, MountPath: tlsMountPath, ReadOnly: true})
	}
	cache := ptr.Deref(instance.Spec.Persistence.Cache, pocketidinternalv1alpha1.CacheConfig{})
	cacheMount := corev1.VolumeMount{Name: tmpfsVolumeName, MountPath: path.Clean(cmp.Or(cache.Path, defaultCachePath)), SubPath: cacheSubPath}
	if cache.Enabled {
		cacheMount.Name, cacheMount.SubPath = "cache", cache.SubPath
	}
	// Respect existing mounts (data or extra) rather than creating duplicate mountPaths.
	// The cache mount goes first so a cache volume at /tmp takes precedence over the tmp mount.
	addTmpfs := false
	for _, m := range []corev1.VolumeMount{cacheMount, {Name: tmpfsVolumeName, MountPath: tmpMountPath, SubPath: tmpSubPath}} {
		if !slices.ContainsFunc(volumeMounts, func(v corev1.VolumeMount) bool { return path.Clean(v.MountPath) == m.MountPath }) {
			volumeMounts = append(volumeMounts, m)
			addTmpfs = addTmpfs || m.Name == tmpfsVolumeName
		}
	}

	ports := []corev1.ContainerPort{
		{Name: "http", ContainerPort: appPort, Protocol: corev1.ProtocolTCP},
		{Name: "francis", ContainerPort: clusterPort, Protocol: corev1.ProtocolUDP},
	}
	if instance.Spec.Metrics != nil && instance.Spec.Metrics.Enabled {
		ports = append(ports, corev1.ContainerPort{Name: "metrics", ContainerPort: cmp.Or(instance.Spec.Metrics.Port, defaultMetricsPort), Protocol: corev1.ProtocolTCP})
	}

	container := corev1.Container{
		Name:            appName,
		Image:           resolveImage(instance),
		Ports:           ports,
		SecurityContext: buildContainerSecurityContext(instance),
		Resources:       buildResources(instance),
		Env:             buildEnvVars(instance),
		ReadinessProbe:  readinessProbe,
		LivenessProbe:   livenessProbe,
		StartupProbe:    startupProbe,
		VolumeMounts:    volumeMounts,
	}
	pt.Spec.Containers = append([]corev1.Container{container}, pt.Spec.Containers...)

	if !instance.Spec.Persistence.Enabled {
		setVolume(&pt.Spec.Volumes, corev1.Volume{
			Name: "data",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		})
	}
	// StatefulSets get PVCs without an existingClaim from volumeClaimTemplates instead.
	for _, v := range persistentVolumes(instance) {
		if v.cfg.Enabled && (instance.Spec.DeploymentType != "StatefulSet" || v.cfg.ExistingClaim != "") {
			setVolume(&pt.Spec.Volumes, corev1.Volume{
				Name: v.name,
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
						ClaimName: cmp.Or(v.cfg.ExistingClaim, instance.Name+"-"+v.name),
					},
				},
			})
		}
	}

	if instance.Spec.TLS != nil {
		setVolume(&pt.Spec.Volumes, corev1.Volume{
			Name: tlsVolumeName,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: instance.Spec.TLS.SecretRef.Name},
			},
		})
	}

	if addTmpfs {
		setVolume(&pt.Spec.Volumes, corev1.Volume{
			Name: tmpfsVolumeName,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		})
	}

	// Pod-level settings
	pt.Spec.SecurityContext = buildPodSecurityContext(instance)
	// Pocket ID never talks to the Kubernetes API; podTemplate can opt back in for sidecars that do.
	if pt.Spec.AutomountServiceAccountToken == nil {
		pt.Spec.AutomountServiceAccountToken = new(false)
	}
	// Service links inject <SERVICE>_PORT variables, so a Service named "cluster" would overwrite CLUSTER_PORT.
	if pt.Spec.EnableServiceLinks == nil {
		pt.Spec.EnableServiceLinks = new(false)
	}

	return pt
}

// namedPVC is a PVC-backed volume of the pocket-id container.
type namedPVC struct {
	name string
	cfg  pocketidinternalv1alpha1.PVCConfig
}

// persistentVolumes lists the PVC-backed volumes; each one's operator-managed PVC is named <instance>-<name>.
func persistentVolumes(instance *pocketidinternalv1alpha1.PocketIDInstance) []namedPVC {
	return []namedPVC{{"data", instance.Spec.Persistence.PVCConfig}, {"cache", ptr.Deref(instance.Spec.Persistence.Cache, pocketidinternalv1alpha1.CacheConfig{}).PVCConfig}}
}

func pvcSpec(cfg pocketidinternalv1alpha1.PVCConfig) *corev1apply.PersistentVolumeClaimSpecApplyConfiguration {
	accessModes := cfg.AccessModes
	if len(accessModes) == 0 {
		accessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}
	}
	spec := corev1apply.PersistentVolumeClaimSpec().
		WithAccessModes(accessModes...).
		WithResources(corev1apply.VolumeResourceRequirements().WithRequests(corev1.ResourceList{
			corev1.ResourceStorage: cfg.Size,
		}))
	if cfg.StorageClass != "" {
		spec.WithStorageClassName(cfg.StorageClass)
	}
	return spec
}

func setVolume(volumes *[]corev1.Volume, vol corev1.Volume) {
	for i := range *volumes {
		if (*volumes)[i].Name == vol.Name {
			(*volumes)[i] = vol
			return
		}
	}
	*volumes = append(*volumes, vol)
}

func buildResources(instance *pocketidinternalv1alpha1.PocketIDInstance) corev1.ResourceRequirements {
	defaults := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("50m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
	}

	userSpec := instance.Spec.Resources

	mergedRequests := make(corev1.ResourceList)
	maps.Copy(mergedRequests, defaults.Requests)
	maps.Copy(mergedRequests, userSpec.Requests)

	mergedLimits := make(corev1.ResourceList)
	maps.Copy(mergedLimits, defaults.Limits)
	maps.Copy(mergedLimits, userSpec.Limits)

	return corev1.ResourceRequirements{
		Requests: mergedRequests,
		Limits:   mergedLimits,
	}
}

func buildPodSecurityContext(instance *pocketidinternalv1alpha1.PocketIDInstance) *corev1.PodSecurityContext {
	runAsNonRoot := true
	runAsUser := int64(65534)
	runAsGroup := int64(65534)
	fsGroup := int64(65534)

	defaults := &corev1.PodSecurityContext{
		RunAsNonRoot: &runAsNonRoot,
		RunAsUser:    &runAsUser,
		RunAsGroup:   &runAsGroup,
		FSGroup:      &fsGroup,
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}

	if instance.Spec.PodSecurityContext == nil {
		return defaults
	}

	merged := instance.Spec.PodSecurityContext.DeepCopy()
	if merged.RunAsNonRoot == nil {
		merged.RunAsNonRoot = defaults.RunAsNonRoot
	}
	if merged.RunAsUser == nil {
		merged.RunAsUser = defaults.RunAsUser
	}
	if merged.RunAsGroup == nil {
		merged.RunAsGroup = defaults.RunAsGroup
	}
	if merged.FSGroup == nil {
		merged.FSGroup = defaults.FSGroup
	}
	if merged.SeccompProfile == nil {
		merged.SeccompProfile = defaults.SeccompProfile
	}

	return merged
}

func buildContainerSecurityContext(instance *pocketidinternalv1alpha1.PocketIDInstance) *corev1.SecurityContext {
	allowPrivilegeEscalation := false
	runAsNonRoot := true
	readOnlyRootFS := true

	defaults := &corev1.SecurityContext{
		AllowPrivilegeEscalation: &allowPrivilegeEscalation,
		RunAsNonRoot:             &runAsNonRoot,
		ReadOnlyRootFilesystem:   &readOnlyRootFS,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	}

	if instance.Spec.ContainerSecurityContext == nil {
		return defaults
	}

	merged := instance.Spec.ContainerSecurityContext.DeepCopy()
	if merged.AllowPrivilegeEscalation == nil {
		merged.AllowPrivilegeEscalation = defaults.AllowPrivilegeEscalation
	}
	if merged.RunAsNonRoot == nil {
		merged.RunAsNonRoot = defaults.RunAsNonRoot
	}
	if merged.ReadOnlyRootFilesystem == nil {
		merged.ReadOnlyRootFilesystem = defaults.ReadOnlyRootFilesystem
	}
	if merged.Capabilities == nil {
		merged.Capabilities = defaults.Capabilities
	}

	return merged
}

func (r *Reconciler) reconcileDeployment(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, podTemplate *corev1apply.PodTemplateSpecApplyConfiguration, replicas int32) error {
	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}

	// Without HA_ENABLED a host can't share the cluster with its replacement, while HA pods roll one at a time.
	// Owning rollingUpdate lets the apply drop it again for Recreate, which rejects it.
	strategy := appsv1apply.DeploymentStrategy().WithType(appsv1.RecreateDeploymentStrategyType)
	if haEnabled(instance) && instance.Spec.UpdateStrategy != string(appsv1.RecreateDeploymentStrategyType) {
		strategy.WithType(appsv1.RollingUpdateDeploymentStrategyType).
			WithRollingUpdate(appsv1apply.RollingUpdateDeployment().WithMaxSurge(intstr.FromInt32(1)).WithMaxUnavailable(intstr.FromInt32(0)))
	}

	deployment := appsv1apply.Deployment(instance.Name, instance.Namespace).
		WithLabels(instanceLabels(instance, instance.Spec.Labels)).
		WithAnnotations(instance.Spec.Annotations).
		WithOwnerReferences(ownerRef).
		WithSpec(appsv1apply.DeploymentSpec().
			WithReplicas(replicas).
			WithSelector(metav1apply.LabelSelector().WithMatchLabels(selectorLabels(instance))).
			WithStrategy(strategy).
			WithTemplate(podTemplate),
		)

	return common.Apply(ctx, r.Client, deployment)
}

func (r *Reconciler) reconcileStatefulSet(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, podTemplate *corev1apply.PodTemplateSpecApplyConfiguration, replicas int32) error {
	stsSpec := appsv1apply.StatefulSetSpec().
		WithReplicas(replicas).
		WithServiceName(instance.Name).
		WithSelector(metav1apply.LabelSelector().WithMatchLabels(selectorLabels(instance))).
		WithTemplate(podTemplate)

	// volumeClaimTemplates are immutable, so existing ones keep the labels they were created with.
	existing := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(instance), existing); client.IgnoreNotFound(err) != nil {
		return err
	}
	claimLabels := map[string]map[string]string{}
	for _, t := range existing.Spec.VolumeClaimTemplates {
		claimLabels[t.Name] = t.Labels
	}

	// VolumeClaimTemplate when using sts + no existingClaim
	for _, v := range persistentVolumes(instance) {
		if v.cfg.Enabled && v.cfg.ExistingClaim == "" {
			labels, ok := claimLabels[v.name]
			if !ok {
				labels = common.ManagedByLabels(instance.Spec.Labels)
			}
			stsSpec.WithVolumeClaimTemplates(corev1apply.PersistentVolumeClaim(v.name, instance.Namespace).
				WithLabels(labels).
				WithSpec(pvcSpec(v.cfg)))
		}
	}

	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}

	sts := appsv1apply.StatefulSet(instance.Name, instance.Namespace).
		WithLabels(instanceLabels(instance, instance.Spec.Labels)).
		WithAnnotations(instance.Spec.Annotations).
		WithOwnerReferences(ownerRef).
		WithSpec(stsSpec)

	return common.Apply(ctx, r.Client, sts)
}

func (r *Reconciler) reconcileService(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}

	specApply, err := specToApplyConfig[corev1apply.ServiceSpecApplyConfiguration](buildServiceSpec(instance))
	if err != nil {
		return fmt.Errorf("convert service spec: %w", err)
	}

	service := corev1apply.Service(instance.Name, instance.Namespace).
		WithLabels(instanceLabels(instance, instance.Spec.Labels)).
		WithAnnotations(instance.Spec.Annotations).
		WithOwnerReferences(ownerRef).
		WithSpec(specApply)

	return common.Apply(ctx, r.Client, service)
}

// disabledError fails a spec that wants something from a disabled feature.
func disabledError(wanted bool, what, feature string) error {
	if !wanted {
		return nil
	}
	return fmt.Errorf("%s requires %s, which is disabled in the operator", what, feature)
}

// reconcilePodDisruptionBudget keeps a node drain from stopping more than one of several replicas at once.
func (r *Reconciler) reconcilePodDisruptionBudget(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	wanted := instance.Spec.PodDisruptionBudget != nil && instance.Spec.PodDisruptionBudget.Enabled && ptr.Deref(instance.Spec.Replicas, 1) > 1
	if r.Disabled.PodDisruptionBudgets {
		return disabledError(wanted, "spec.podDisruptionBudget", "podDisruptionBudgets")
	}
	if !wanted {
		pdb := &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Name: instance.Name, Namespace: instance.Namespace}}
		return r.deleteIfManaged(ctx, pdb, "Deleting PodDisruptionBudget (disabled or single replica)", "pdb", instance.Name)
	}

	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}
	pdb := policyv1apply.PodDisruptionBudget(instance.Name, instance.Namespace).
		WithLabels(instanceLabels(instance, instance.Spec.Labels)).
		WithOwnerReferences(ownerRef).
		WithSpec(policyv1apply.PodDisruptionBudgetSpec().
			WithMaxUnavailable(intstr.FromInt32(1)).
			// A pod that isn't Ready can't block a drain.
			WithUnhealthyPodEvictionPolicy(policyv1.AlwaysAllow).
			WithSelector(metav1apply.LabelSelector().WithMatchLabels(selectorLabels(instance))))
	return common.Apply(ctx, r.Client, pdb)
}

// buildServiceSpec merges the optional user-provided spec.serviceTemplate with the
// operator-managed Service fields. The operator's selector and the number, protocol
// and appProtocol of the http/metrics ports always take precedence; a nodePort set on
// those ports, any other field, and extra named ports all pass through untouched.
func buildServiceSpec(instance *pocketidinternalv1alpha1.PocketIDInstance) corev1.ServiceSpec {
	spec := corev1.ServiceSpec{}
	if instance.Spec.ServiceTemplate != nil {
		spec = *instance.Spec.ServiceTemplate.DeepCopy()
	}

	spec.Selector = selectorLabels(instance)

	httpPort := corev1.ServicePort{
		Name:       "http",
		Port:       appPort,
		TargetPort: intstr.FromInt32(appPort),
		Protocol:   corev1.ProtocolTCP,
	}
	// The port keeps its "http" name so references to it stay stable; appProtocol is
	// the signal consumers (and Gateway implementations) read for backend TLS.
	if instance.Spec.TLS != nil {
		appProtocol := "https"
		httpPort.AppProtocol = &appProtocol
	}
	setServicePort(&spec.Ports, httpPort)

	if instance.Spec.Metrics != nil && instance.Spec.Metrics.Enabled {
		metricsPort := cmp.Or(instance.Spec.Metrics.Port, defaultMetricsPort)
		setServicePort(&spec.Ports, corev1.ServicePort{
			Name:       "metrics",
			Port:       metricsPort,
			TargetPort: intstr.FromInt32(metricsPort),
			Protocol:   corev1.ProtocolTCP,
		})
	}

	return spec
}

func setServicePort(ports *[]corev1.ServicePort, port corev1.ServicePort) {
	for i := range *ports {
		if (*ports)[i].Name == port.Name {
			if port.NodePort == 0 {
				port.NodePort = (*ports)[i].NodePort
			}
			(*ports)[i] = port
			return
		}
	}
	*ports = append(*ports, port)
}

func (r *Reconciler) reconcileHTTPRoute(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	enabled := instance.Spec.Route != nil && instance.Spec.Route.Enabled
	if r.Disabled.HTTPRoutes {
		return disabledError(enabled, "spec.route", "httpRoutes")
	}
	if !r.GatewayAPI {
		if !enabled {
			return nil
		}
		// HTTPRoutes can only be cached and watched from startup, so restart once the CRD is installed.
		served, err := ServesHTTPRoute(r.RESTMapper())
		if err != nil {
			return err
		}
		if served {
			logf.FromContext(ctx).Info("Gateway API HTTPRoute CRD installed; restarting the operator to manage HTTPRoutes")
			r.halt(0)
		}
		return fmt.Errorf("httproute is enabled but Gateway API CRDs are not installed")
	}

	var routeName string
	if enabled {
		routeName = cmp.Or(instance.Spec.Route.Name, instance.Name)
		if err := r.applyHTTPRoute(ctx, instance, routeName); err != nil {
			return err
		}
	}

	// Delete the instance's other routes, such as the old one after a rename, only once the
	// current one is applied, so a failed apply leaves the old route serving.
	routes := &gatewayv1.HTTPRouteList{}
	if err := r.List(ctx, routes, client.InNamespace(instance.Namespace)); err != nil {
		return err
	}
	for i := range routes.Items {
		if route := &routes.Items[i]; metav1.IsControlledBy(route, instance) && route.Name != routeName {
			if err := r.Delete(ctx, route); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Reconciler) applyHTTPRoute(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, routeName string) error {
	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}

	labels := instanceLabels(instance, instance.Spec.Route.Labels)

	specApply, err := specToApplyConfig[gatewayv1apply.HTTPRouteSpecApplyConfiguration](buildHTTPRouteSpec(instance))
	if err != nil {
		return fmt.Errorf("convert httproute spec: %w", err)
	}

	httpRoute := gatewayv1apply.HTTPRoute(routeName, instance.Namespace).
		WithLabels(labels).
		WithOwnerReferences(ownerRef).
		WithSpec(specApply)

	if len(instance.Spec.Route.Annotations) > 0 {
		httpRoute.WithAnnotations(instance.Spec.Route.Annotations)
	}

	return common.Apply(ctx, r.Client, httpRoute)
}

// ServesHTTPRoute reports whether the cluster serves the Gateway API HTTPRoute kind. Only a
// no-match error means it is absent; any other error is returned so a transient failure isn't
// read as the CRD being missing.
func ServesHTTPRoute(mapper meta.RESTMapper) (bool, error) {
	_, err := mapper.RESTMapping(schema.GroupKind{Group: gatewayv1.GroupName, Kind: "HTTPRoute"}, gatewayv1.GroupVersion.Version)
	if meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil, err
}

// buildHTTPRouteSpec merges the optional user-provided spec.route.template with the
// operator-managed HTTPRoute fields. The operator's parentRefs and hostnames always take
// precedence, and the default backend rule (to the Service on port 1411) is always
// injected first; any template-supplied rules are appended after it.
func buildHTTPRouteSpec(instance *pocketidinternalv1alpha1.PocketIDInstance) gatewayv1.HTTPRouteSpec {
	spec := gatewayv1.HTTPRouteSpec{}
	if instance.Spec.Route.Template != nil {
		spec = *instance.Spec.Route.Template.DeepCopy()
	}

	spec.ParentRefs = instance.Spec.Route.ParentRefs

	// Set hostnames from route config, or derive from appUrl. Any template-provided
	// hostnames are kept only when neither is set.
	if len(instance.Spec.Route.Hostnames) > 0 {
		spec.Hostnames = instance.Spec.Route.Hostnames
	} else if instance.Spec.AppURL != "" {
		if u, err := url.Parse(instance.Spec.AppURL); err == nil && u.Host != "" {
			spec.Hostnames = []gatewayv1.Hostname{gatewayv1.Hostname(u.Hostname())}
			// Old passkeys only work while browsers can reach Pocket-ID on the previous domain.
			if prev, err := url.Parse(instance.Spec.PreviousAppURL); err == nil && prev.Host != "" {
				spec.Hostnames = append(spec.Hostnames, gatewayv1.Hostname(prev.Hostname()))
			}
		}
	}

	port := gatewayv1.PortNumber(appPort)
	defaultRule := gatewayv1.HTTPRouteRule{
		BackendRefs: []gatewayv1.HTTPBackendRef{{
			BackendRef: gatewayv1.BackendRef{
				BackendObjectReference: gatewayv1.BackendObjectReference{
					Name: gatewayv1.ObjectName(instance.Name),
					Port: &port,
				},
			},
		}},
	}
	spec.Rules = append([]gatewayv1.HTTPRouteRule{defaultRule}, spec.Rules...)

	return spec
}

// deleteIfManaged fetches obj and deletes it only if it is managed by the
// operator. This prevents cleanup logic from removing a same-named resource
// that a user created and the operator does not own.
func (r *Reconciler) deleteIfManaged(ctx context.Context, obj client.Object, reason string, keysAndValues ...any) error {
	key := client.ObjectKeyFromObject(obj)
	if err := r.Get(ctx, key, obj); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !common.IsManagedByOperator(obj) {
		logf.FromContext(ctx).Info("Skipping deletion of resource not managed by operator",
			"kind", obj.GetObjectKind().GroupVersionKind().Kind, "name", key.Name, "namespace", key.Namespace)
		return nil
	}
	logf.FromContext(ctx).V(1).Info(reason, keysAndValues...)
	return client.IgnoreNotFound(r.Delete(ctx, obj))
}

func (r *Reconciler) reconcileVolume(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	for _, v := range persistentVolumes(instance) {
		if err := r.reconcilePVC(ctx, instance, v); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) reconcilePVC(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, v namedPVC) error {
	log := logf.FromContext(ctx)
	defaultPVCName := instance.Name + "-" + v.name
	pvc := &corev1.PersistentVolumeClaim{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      defaultPVCName,
			Namespace: instance.Namespace,
		},
	}

	// The volume doesn't use its default PVC when disabled, using StatefulSet or using an existing claim
	wanted := v.cfg.Enabled && instance.Spec.DeploymentType != "StatefulSet" && v.cfg.ExistingClaim == ""
	if r.Disabled.PersistentVolumeClaims {
		return disabledError(wanted, "a "+v.name+" volume without an existingClaim", "persistentVolumeClaims")
	}
	if !wanted {
		// If no volume mounts the default PVC as its existingClaim, delete it
		if !slices.ContainsFunc(persistentVolumes(instance), func(o namedPVC) bool {
			return o.cfg.Enabled && o.cfg.ExistingClaim == defaultPVCName
		}) {
			return r.deleteIfManaged(ctx, pvc, "Deleting default PVC (persistence disabled, StatefulSet or existingClaim)", "pvc", defaultPVCName)
		}
		// Otherwise it belongs to the user: ensure it's no longer managed by us so neither cleanup
		// nor garbage collection deletes it
		existing := &corev1.PersistentVolumeClaim{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(pvc), existing); err == nil {
			original := existing.DeepCopy()
			existing.OwnerReferences = nil

			// Remove managed-by label
			delete(existing.Labels, common.ManagedByLabelKey)

			if !reflect.DeepEqual(original, existing) {
				log.V(1).Info("Removing management labels and ownerReference from default PVC (used as existingClaim)", "pvc", defaultPVCName)
				return common.MergePatch(ctx, r.Client, existing, original)
			}
		}
		return nil
	}

	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}

	return common.Apply(ctx, r.Client, corev1apply.PersistentVolumeClaim(defaultPVCName, instance.Namespace).
		WithLabels(common.ManagedByLabels(instance.Spec.Labels)).
		WithOwnerReferences(ownerRef).
		WithSpec(pvcSpec(v.cfg)))
}

func (r *Reconciler) reconcileVersion(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, apiClient *pocketid.Client) error {
	log := logf.FromContext(ctx)

	current, err := pid.Decode[pid.CurrentVersionDto](apiClient.GetCurrentDeployedVersionOfPocketID(ctx))
	if err != nil {
		return fmt.Errorf("get current version: %w", err)
	}
	version := current.CurrentVersion

	normalizedVersion := common.NormalizeVersion(version)
	if semver.IsValid(normalizedVersion) && semver.Compare(normalizedVersion, latestTestedPocketIDVersion) > 0 {
		log.Info("Pocket-id version is newer than the latest tested version. This should be fine, but please report any errors at https://github.com/aclerici38/pocket-id-operator",
			"detectedVersion", version,
			"latestTestedVersion", latestTestedPocketIDVersion,
		)
	}

	if instance.Status.Version != version {
		base := instance.DeepCopy()
		instance.Status.Version = version
		if err := common.PatchStatus(ctx, r.Client, instance, base); err != nil {
			return err
		}
	}

	metrics.RecordInstanceInfo(instance.Namespace, instance.Name, version, instance.Spec.DeploymentType, instance.Spec.AppURL)

	r.haltIfUnsupportedVersion(log, instance, version)

	return nil
}

const builtInAPICondition = "BuiltInAPIReady"

func (r *Reconciler) reconcileSettings(ctx, apiCtx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, apiClient *pocketid.Client) (ctrl.Result, error) {
	base := instance.DeepCopy()
	var applyErr error
	if instance.Spec.BuiltInAPI != nil {
		applyErr = reconcileBuiltInAPI(apiCtx, instance, apiClient)
		condition := metav1.Condition{Type: builtInAPICondition, ObservedGeneration: instance.Generation, Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "Built-in API permissions applied"}
		if applyErr != nil {
			condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, "ApplyFailed", applyErr.Error()
		}
		meta.SetStatusCondition(&instance.Status.Conditions, condition)
	}
	assetErr := reconcileAssets(apiCtx, instance, apiClient)
	if err := stderrors.Join(applyErr, assetErr, common.PatchStatus(ctx, r.Client, instance, base)); err != nil {
		return ctrl.Result{}, err
	}
	return common.ApplyResync(ctrl.Result{}), nil
}

// reconcileBuiltInAPI sets which permissions of the built-in Pocket ID API every CIMD client may
// request, when spec.builtInAPI is set.
func reconcileBuiltInAPI(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, apiClient *pocketid.Client) error {
	keys := instance.Spec.BuiltInAPI.CIMDPermissions
	ids := make([]string, 0, len(keys))
	if len(keys) > 0 {
		api, err := pid.Decode[pid.APIResponseDto](apiClient.GetAPIByID(ctx, pocketid.BuiltInAPIID))
		if err != nil {
			return fmt.Errorf("get built-in API: %w", err)
		}
		for _, key := range keys {
			i := slices.IndexFunc(api.Permissions, func(p pid.APIPermissionResponseDto) bool { return p.Key == key })
			if i < 0 {
				return fmt.Errorf("permission %q not found on the built-in API", key)
			}
			ids = append(ids, api.Permissions[i].ID)
		}
	}

	enabled := len(ids) > 0
	if err := pid.Check(apiClient.UpdateMetadataDocumentClientAccess(ctx, pocketid.BuiltInAPIID, pid.APICIMDAccessUpdateDto{
		Enabled:       &enabled,
		PermissionIDs: nullable.NewNullableWithValue(ids),
	})); err != nil {
		return fmt.Errorf("set built-in API CIMD access: %w", err)
	}
	return nil
}

// haltIfUnsupportedVersion terminates the operator process when an instance reports
// a pocket-id version the operator cannot manage, on either end of the supported
// range. Exiting causes the pod to crash loop.
func (r *Reconciler) haltIfUnsupportedVersion(log logr.Logger, instance *pocketidinternalv1alpha1.PocketIDInstance, version string) {
	switch {
	case common.IsBelowMinimumVersion(version):
		log.Error(nil, "Pocket-id version is older than the minimum supported by this operator; halting. Upgrade pocket-id, or downgrade the operator to a version that supports this pocket-id release: https://github.com/aclerici38/pocket-id-operator",
			"namespace", instance.Namespace,
			"name", instance.Name,
			"detectedVersion", version,
			"minimumSupportedVersion", common.MinimumSupportedPocketIDVersion,
		)
	case common.IsUnsupportedVersion(version):
		log.Error(nil, "Pocket-id version is unsupported by this operator; halting. Upgrade the operator to a version that supports this pocket-id release: https://github.com/aclerici38/pocket-id-operator",
			"namespace", instance.Namespace,
			"name", instance.Name,
			"detectedVersion", version,
			"firstUnsupportedVersion", common.FirstUnsupportedPocketIDVersion,
		)
	default:
		return
	}
	r.halt(1)
}

// updateStatus sets Ready from the workload, or to False with failReason when reconcileErr is set
// or when the workload is draining or scaled to zero. It reports whether to proceed to the API.
func (r *Reconciler) updateStatus(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, draining bool, failReason string, reconcileErr error) (rolledOut bool, err error) {
	base := instance.DeepCopy()
	ready := metav1.ConditionFalse
	reason := "Progressing"
	message := "Workload is starting up"
	scaledToZero := ptr.Deref(instance.Spec.Replicas, 1) == 0
	rolledOut = !scaledToZero

	if reconcileErr != nil {
		reason, message = failReason, reconcileErr.Error()
	} else if scaledToZero {
		reason, message = "ScaledToZero", "Pocket-ID is configured to run zero replicas"
	} else if draining {
		reason, message = "Draining", "Waiting for old pods to stop before changing HA_ENABLED"
	} else if instance.Spec.DeploymentType == "StatefulSet" {
		sts := &appsv1.StatefulSet{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(instance), sts); err == nil {
			rolledOut = sts.Status.ObservedGeneration >= sts.Generation && sts.Status.UpdatedReplicas == sts.Status.Replicas
			if sts.Status.ReadyReplicas > 0 {
				ready = metav1.ConditionTrue
				reason = "Ready"
				message = "StatefulSet has ready replicas"
			}
		}
	} else {
		deployment := &appsv1.Deployment{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(instance), deployment); err == nil {
			rolledOut = deployment.Status.ObservedGeneration >= deployment.Generation && deployment.Status.UpdatedReplicas == deployment.Status.Replicas
			if deployment.Status.AvailableReplicas > 0 {
				ready = metav1.ConditionTrue
				reason = "Ready"
				message = "Deployment has available replicas"
			}
		}
	}

	// A stopped instance has no current version. During rollout an old pod may answer the check.
	if !rolledOut {
		instance.Status.Version = ""
	}

	meta.SetStatusCondition(&instance.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             ready,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: instance.Generation,
	})

	staticAPIKeySecret := common.StaticAPIKeySecretName(instance.Name)
	if instance.Status.StaticAPIKeySecretName != staticAPIKeySecret {
		instance.Status.StaticAPIKeySecretName = staticAPIKeySecret
	}

	if err := common.PatchStatus(ctx, r.Client, instance, base); err != nil {
		return false, err
	}

	metrics.RecordReadiness("PocketIDInstance", instance.Namespace, instance.Name, ready == metav1.ConditionTrue)
	if scaledToZero {
		// A stopped instance skips the API check that normally refreshes the version label.
		metrics.RecordInstanceInfo(instance.Namespace, instance.Name, "", instance.Spec.DeploymentType, instance.Spec.AppURL)
	}
	return rolledOut, nil
}

// generateSecureToken generates a cryptographically secure random token
func generateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}

// ensureStaticAPIKeySecret creates the static API key secret if it doesn't exist, and restores
// its token and the managed-by label that keeps it in the cache. The Secret is always the
// operator's, so one the instance doesn't control is an error. Returns the token.
func (r *Reconciler) ensureStaticAPIKeySecret(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) (string, error) {
	secretName := common.StaticAPIKeySecretName(instance.Name)

	secret, err := common.GetStaticAPIKeySecret(ctx, r.Client, r.APIReader, instance)
	if err == nil {
		if !metav1.IsControlledBy(secret, instance) {
			return "", fmt.Errorf("static API key Secret %q exists and is not controlled by this instance; delete it so the operator can create its own", secretName)
		}
		hasToken := len(secret.Data["token"]) > 0
		if hasToken && common.IsManagedByOperator(secret) {
			return string(secret.Data["token"]), nil
		}
		base := secret.DeepCopy()
		if !hasToken {
			token, err := generateSecureToken(32)
			if err != nil {
				return "", fmt.Errorf("failed to generate secure token: %w", err)
			}
			if secret.Data == nil {
				secret.Data = map[string][]byte{}
			}
			secret.Data["token"] = []byte(token)
		}
		secret.Labels = common.ManagedByLabels(secret.Labels)
		if err := common.MergePatch(ctx, r.Client, secret, base); err != nil {
			return "", fmt.Errorf("failed to update static API key secret: %w", err)
		}
		return string(secret.Data["token"]), nil
	}

	if !errors.IsNotFound(err) {
		return "", fmt.Errorf("failed to get static API key secret: %w", err)
	}

	token, err := generateSecureToken(32)
	if err != nil {
		return "", fmt.Errorf("failed to generate secure token: %w", err)
	}

	secret = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: instance.Namespace,
			Labels:    common.ManagedByLabels(nil),
		},
		Data: map[string][]byte{
			"token": []byte(token),
		},
	}

	if err := controllerutil.SetControllerReference(instance, secret, r.Scheme); err != nil {
		return "", fmt.Errorf("failed to set controller reference: %w", err)
	}

	if err := r.Create(ctx, secret); err != nil {
		return "", fmt.Errorf("failed to create static API key secret: %w", err)
	}

	return token, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDInstance{}, builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	if !r.Disabled.Workloads {
		b = b.Owns(&appsv1.Deployment{}).
			Owns(&appsv1.StatefulSet{}).
			Owns(&corev1.Service{}).
			Owns(&corev1.Secret{})
		if !r.Disabled.PersistentVolumeClaims {
			b = b.Owns(&corev1.PersistentVolumeClaim{})
		}
		if !r.Disabled.PodDisruptionBudgets {
			b = b.Owns(&policyv1.PodDisruptionBudget{})
		}
		if r.GatewayAPI && !r.Disabled.HTTPRoutes {
			b = b.Owns(&gatewayv1.HTTPRoute{})
		}
	}
	return b.Named("pocketidinstance").Complete(r)
}
