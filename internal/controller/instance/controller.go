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
	"strings"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/mod/semver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1apply "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1apply "k8s.io/client-go/applyconfigurations/core/v1"
	metav1apply "k8s.io/client-go/applyconfigurations/meta/v1"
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
	latestTestedPocketIDVersion = "v2.19.3"

	// minimumSupportedPocketIDVersion is the oldest pocket-id version this operator can manage. Detecting anything older on an instance crashloops the operator to prevent unwanted changes via an incompatible api.
	minimumSupportedPocketIDVersion = "v2.14.0"

	// firstUnsupportedPocketIDVersion is the lowest pocket-id version that introduces
	// breaking changes this operator cannot manage. Detecting this version or newer
	// on an instance crashloops the operator to prevent unwanted changes via an incompatible api
	firstUnsupportedPocketIDVersion = "v3.0.0"

	// DefaultPocketIDImage is the image used when spec.image is empty.
	DefaultPocketIDImage = "ghcr.io/pocket-id/pocket-id:v2.19.3@sha256:189e03bb73bb86d7108fe81cbe2237c408cff2176b14cd7a39cc12a2ee8b2762"

	// Environment variable mapping
	envEncryptionKey      = "ENCRYPTION_KEY"
	envDBConnectionString = "DB_CONNECTION_STRING"
	envAppURL             = "APP_URL"
	envStaticAPIKey       = "STATIC_API_KEY"
	envTrustProxy         = "TRUST_PROXY"

	appName = "pocket-id"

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

	// NewAPIClient builds the Pocket-ID API client for an instance. When nil it
	// defaults to common.GetAPIClient; tests override it to avoid real network I/O.
	NewAPIClient APIClientFactory

	// Exit terminates the operator process when an instance reports an unsupported
	// pocket-id version. When nil it defaults to os.Exit; tests override it to observe
	// the halt without killing the test binary.
	Exit func(code int)
}

// halt ends the operator process. Callers must treat it as terminal in production
// even though an injected Exit in tests returns normally, so it is only ever called
// as the last statement of a reconcile path.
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

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances/finalizers,verbs=update
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidusers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=pods,verbs=list
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes,verbs=get;list;watch;create;update;patch;delete

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	instance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.Get(ctx, req.NamespacedName, instance); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDInstance", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDInstance", "name", instance.Name)

	// External instances skip the deploy pipeline; the operator only manages OIDC
	// clients/users/groups via the existing instance's API.
	if instance.Spec.External != nil {
		return r.reconcileExternal(ctx, instance)
	}

	// Ensure static API key secret exists
	if err := r.ensureStaticAPIKeySecret(ctx, instance); err != nil {
		return ctrl.Result{}, fmt.Errorf("ensure static API key secret: %w", err)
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
	draining, err := r.reconcileWorkload(ctx, instance)
	check("WorkloadFailed", err)
	check("ServiceFailed", r.reconcileService(ctx, instance))
	check("HTTPRouteFailed", r.reconcileHTTPRoute(ctx, instance))
	check("VolumeFailed", r.reconcileVolume(ctx, instance))

	// Skip the API steps on failure: the version check could halt on a pod the failed apply left running.
	reconcileErr := stderrors.Join(errs...)
	if err := stderrors.Join(reconcileErr, r.updateStatus(ctx, instance, failReason, reconcileErr)); err != nil {
		return ctrl.Result{}, err
	}

	// Pod deletions don't trigger a reconcile, so poll until the old pods are gone.
	// No pod serves the API meanwhile, so there's nothing to ask it.
	if draining {
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	apiCtx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()

	if err := r.reconcileBuiltInAPI(apiCtx, instance); err != nil {
		log.Error(err, "Could not set the built-in API's CIMD access")
	}

	// Fetch and store the deployed PocketID version; also updates InstanceInfo gauge.
	//
	// This must stay last: an out-of-range version halts the process, and the workload
	// apply above is the only thing that writes the new spec.image.
	if err := r.reconcileVersion(apiCtx, instance); err != nil {
		log.Error(err, "Could not fetch PocketID version from API")
		// Still record info gauge with whatever version is currently known (may be empty).
		deploymentType := instance.Spec.DeploymentType
		if deploymentType == "" {
			deploymentType = "Deployment"
		}
		metrics.RecordInstanceInfo(instance.Namespace, instance.Name, instance.Status.Version, instance.Status.Version, deploymentType, instance.Spec.AppURL)
	}

	return common.ApplyResync(ctrl.Result{}), nil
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

	apiClient, err := r.apiClientFor(ctx, instance)
	if err != nil {
		reason = "APIClientError"
		message = err.Error()
		log.Error(err, "external instance API client unavailable")
	} else if version, vErr := pid.Decode[pid.CurrentVersionDto](apiClient.GetCurrentDeployedVersionOfPocketID(ctx)); vErr != nil {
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
	metrics.RecordInstanceInfo(instance.Namespace, instance.Name, instance.Status.Version, instance.Status.Version, "External", instance.Spec.External.URL)

	if ready == metav1.ConditionTrue {
		if err := r.reconcileBuiltInAPI(ctx, instance); err != nil {
			log.Error(err, "Could not set the built-in API's CIMD access")
		}
	}

	r.haltIfUnsupportedVersion(log, instance, instance.Status.Version)

	return common.ApplyResync(ctrl.Result{}), nil
}

// Helpers

// reconcileWorkload applies the Deployment or StatefulSet, and reports whether it's stopping every pod first.
func (r *Reconciler) reconcileWorkload(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) (bool, error) {
	// Compute hash of static API key secret to trigger rollout when it changes
	secretHash, err := r.computeStaticAPIKeyHash(ctx, instance)
	if err != nil {
		return false, fmt.Errorf("compute static API key hash: %w", err)
	}

	pt := r.buildPodTemplate(instance, secretHash)

	podTemplate, err := podTemplateToApplyConfiguration(pt)
	if err != nil {
		return false, fmt.Errorf("convert pod template: %w", err)
	}

	replicas, err := r.workloadReplicas(ctx, instance, pt)
	if err != nil {
		return false, fmt.Errorf("count workload pods: %w", err)
	}
	if instance.Spec.DeploymentType == "StatefulSet" {
		return replicas == 0, r.reconcileStatefulSet(ctx, instance, podTemplate, replicas)
	}
	return replicas == 0, r.reconcileDeployment(ctx, instance, podTemplate, replicas)
}

// workloadReplicas returns spec.replicas, or 0 to stop every pod while HA_ENABLED changes:
// Francis turns a host away while a healthy one runs with a different HA_ENABLED.
func (r *Reconciler) workloadReplicas(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, pt corev1.PodTemplateSpec) (int32, error) {
	want := ptr.Deref(instance.Spec.Replicas, 1)
	deployment, sts := &appsv1.Deployment{}, &appsv1.StatefulSet{}
	obj, current, template := client.Object(deployment), &deployment.Spec.Replicas, &deployment.Spec.Template
	if instance.Spec.DeploymentType == "StatefulSet" {
		obj, current, template = sts, &sts.Spec.Replicas, &sts.Spec.Template
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(instance), obj); err != nil {
		return want, client.IgnoreNotFound(err)
	}
	// Spec replicas of 0 means a switch is still waiting for the old pods to stop.
	if ptr.Deref(*current, 1) != 0 && templateHAEnabled(*template) == templateHAEnabled(pt) {
		return want, nil
	}
	// Finished pods run nothing, and a ReplicaSet leaves evicted ones behind until pod GC.
	running := client.MatchingFieldsSelector{Selector: fields.AndSelectors(
		fields.OneTermNotEqualSelector("status.phase", string(corev1.PodFailed)),
		fields.OneTermNotEqualSelector("status.phase", string(corev1.PodSucceeded)),
	)}
	pods := &corev1.PodList{}
	if err := r.APIReader.List(ctx, pods, client.InNamespace(instance.Namespace), client.MatchingLabels(selectorLabels(instance)), running, client.Limit(1)); err != nil || len(pods.Items) > 0 {
		return 0, err
	}
	return want, nil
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

func podTemplateToApplyConfiguration(pt corev1.PodTemplateSpec) (*corev1apply.PodTemplateSpecApplyConfiguration, error) {
	return specToApplyConfig[corev1apply.PodTemplateSpecApplyConfiguration](pt)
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
	if instance.Spec.Image != "" {
		return instance.Spec.Image
	}
	return DefaultPocketIDImage
}

func (r *Reconciler) buildPodTemplate(instance *pocketidinternalv1alpha1.PocketIDInstance, staticAPIKeyHash string) corev1.PodTemplateSpec {
	var pt corev1.PodTemplateSpec
	if instance.Spec.PodTemplate != nil {
		pt = *instance.Spec.PodTemplate.DeepCopy()
	}

	// Use spec.labels/spec.annotations for single source of truth
	pt.Labels = common.ManagedByLabels(instance.Spec.Labels)
	pt.Labels["app.kubernetes.io/name"] = appName
	pt.Labels["app.kubernetes.io/instance"] = instance.Name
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

	readinessProbe := instance.Spec.ReadinessProbe
	if readinessProbe == nil {
		readinessProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path:   "/healthz",
					Port:   intstr.FromInt(1411),
					Scheme: probeScheme,
				},
			},
			InitialDelaySeconds: 10,
			PeriodSeconds:       10,
			TimeoutSeconds:      5,
			SuccessThreshold:    1,
			FailureThreshold:    3,
		}
	}

	livenessProbe := instance.Spec.LivenessProbe
	if livenessProbe == nil {
		livenessProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path:   "/healthz",
					Port:   intstr.FromInt(1411),
					Scheme: probeScheme,
				},
			},
			InitialDelaySeconds: 30,
			PeriodSeconds:       30,
			TimeoutSeconds:      10,
			SuccessThreshold:    1,
			FailureThreshold:    5,
		}
	}

	// Liveness and readiness probes wait until this passes. Pocket-ID only starts
	// serving once the database is ready, so a slow first-start database upgrade
	// needs this headroom: 60 failures x 5s = 5 minutes.
	startupProbe := instance.Spec.StartupProbe
	if startupProbe == nil {
		startupProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path:   "/healthz",
					Port:   intstr.FromInt(1411),
					Scheme: probeScheme,
				},
			},
			PeriodSeconds:    5,
			TimeoutSeconds:   5,
			SuccessThreshold: 1,
			FailureThreshold: 60,
		}
	}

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

	container := corev1.Container{
		Name:            appName,
		Image:           resolveImage(instance),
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
	fsGroup := int64(65534)

	defaults := &corev1.PodSecurityContext{
		RunAsNonRoot: &runAsNonRoot,
		RunAsUser:    &runAsUser,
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
			WithRollingUpdate(appsv1apply.RollingUpdateDeployment().WithMaxSurge(intstr.FromInt(1)).WithMaxUnavailable(intstr.FromInt(0)))
	}

	deployment := appsv1apply.Deployment(instance.Name, instance.Namespace).
		WithLabels(common.ManagedByLabels(instance.Spec.Labels)).
		WithAnnotations(instance.Spec.Annotations).
		WithOwnerReferences(ownerRef).
		WithSpec(appsv1apply.DeploymentSpec().
			WithReplicas(replicas).
			WithSelector(metav1apply.LabelSelector().WithMatchLabels(selectorLabels(instance))).
			WithStrategy(strategy).
			WithTemplate(podTemplate),
		)

	return r.Apply(ctx, deployment, client.FieldOwner("pocket-id-operator"))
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
		WithLabels(common.ManagedByLabels(instance.Spec.Labels)).
		WithAnnotations(instance.Spec.Annotations).
		WithOwnerReferences(ownerRef).
		WithSpec(stsSpec)

	return r.Apply(ctx, sts, client.FieldOwner("pocket-id-operator"))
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
		WithLabels(common.ManagedByLabels(instance.Spec.Labels)).
		WithAnnotations(instance.Spec.Annotations).
		WithOwnerReferences(ownerRef).
		WithSpec(specApply)

	return r.Apply(ctx, service, client.FieldOwner("pocket-id-operator"))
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
		Port:       1411,
		TargetPort: intstr.FromInt(1411),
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
		metricsPort := int32(9464)
		if instance.Spec.Metrics.Port != 0 {
			metricsPort = instance.Spec.Metrics.Port
		}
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
	routeName := instance.Name
	if instance.Spec.Route != nil && instance.Spec.Route.Name != "" {
		routeName = instance.Spec.Route.Name
	}

	if instance.Spec.Route == nil || !instance.Spec.Route.Enabled {
		existing := &gatewayv1.HTTPRoute{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: instance.Namespace, Name: routeName}, existing); err != nil {
			if isHTTPRouteCRDUnavailableError(err) {
				return nil
			}
			return client.IgnoreNotFound(err)
		}
		// Only delete the route if the operator created it
		if !common.IsManagedByOperator(existing) {
			logf.FromContext(ctx).Info("Skipping deletion of HTTPRoute not managed by operator",
				"name", routeName, "namespace", instance.Namespace)
			return nil
		}
		err := r.Delete(ctx, existing)
		if isHTTPRouteCRDUnavailableError(err) {
			return nil
		}
		return client.IgnoreNotFound(err)
	}

	// Check CRD availability at reconcile-time so the controller can start even when
	// Gateway API is absent and pick it up later if installed.
	if err := r.ensureHTTPRouteCRDAvailable(ctx, instance.Namespace); err != nil {
		return err
	}

	ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
	if err != nil {
		return err
	}

	labels := common.ManagedByLabels(instance.Spec.Route.Labels)
	labels["app.kubernetes.io/name"] = appName
	labels["app.kubernetes.io/instance"] = instance.Name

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

	if err := r.Apply(ctx, httpRoute, client.FieldOwner("pocket-id-operator")); err != nil {
		if isHTTPRouteCRDUnavailableError(err) {
			return fmt.Errorf("httproute is enabled but Gateway API CRDs are not installed")
		}
		return err
	}

	return nil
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
		}
	}

	port := gatewayv1.PortNumber(1411)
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

func (r *Reconciler) ensureHTTPRouteCRDAvailable(ctx context.Context, namespace string) error {
	list := &gatewayv1.HTTPRouteList{}
	err := r.APIReader.List(ctx, list, client.InNamespace(namespace), client.Limit(1))
	if err == nil {
		return nil
	}
	if isHTTPRouteCRDUnavailableError(err) {
		return fmt.Errorf("httproute is enabled but Gateway API CRDs are not installed")
	}
	return err
}

func isHTTPRouteCRDUnavailableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.IsNotFound(err) {
		return true
	}
	if meta.IsNoMatchError(err) {
		return true
	}
	if strings.Contains(err.Error(), `no matches for kind "HTTPRoute"`) {
		return true
	}
	return strings.Contains(err.Error(), "the server could not find the requested resource")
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
	if !v.cfg.Enabled || instance.Spec.DeploymentType == "StatefulSet" || v.cfg.ExistingClaim != "" {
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
				return r.Update(ctx, existing)
			}
		}
		return nil
	}

	pvc.Labels = common.ManagedByLabels(instance.Spec.Labels)

	existing := &corev1.PersistentVolumeClaim{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(pvc), existing); err != nil {
		if !errors.IsNotFound(err) {
			return err
		}

		// PVC doesn't exist
		ownerRef, err := common.ControllerOwnerReference(instance, r.Scheme)
		if err != nil {
			return err
		}

		pvcApply := corev1apply.PersistentVolumeClaim(pvc.Name, pvc.Namespace).
			WithLabels(pvc.Labels).
			WithOwnerReferences(ownerRef).
			WithSpec(pvcSpec(v.cfg))

		return r.Apply(ctx, pvcApply, client.FieldOwner("pocket-id-operator"))
	}

	// PVC already exists: only update labels if needed
	if !reflect.DeepEqual(existing.Labels, pvc.Labels) {
		existing.Labels = pvc.Labels
		return r.Update(ctx, existing)
	}

	return nil
}

func (r *Reconciler) reconcileVersion(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	apiClient, err := r.apiClientFor(ctx, instance)
	if err != nil {
		return err
	}

	log := logf.FromContext(ctx)

	current, err := pid.Decode[pid.CurrentVersionDto](apiClient.GetCurrentDeployedVersionOfPocketID(ctx))
	if err != nil {
		return fmt.Errorf("get current version: %w", err)
	}
	version := current.CurrentVersion

	normalizedVersion := normalizeVersion(version)
	if semver.IsValid(normalizedVersion) && semver.Compare(normalizedVersion, latestTestedPocketIDVersion) > 0 {
		log.Info("Pocket-id version is newer than the latest tested version. This should be fine, but please report any errors at https://github.com/aclerici38/pocket-id-operator",
			"detectedVersion", version,
			"latestTestedVersion", latestTestedPocketIDVersion,
		)
	}

	deploymentType := instance.Spec.DeploymentType
	if deploymentType == "" {
		deploymentType = "Deployment"
	}

	oldVersion := instance.Status.Version
	if instance.Status.Version != version {
		base := instance.DeepCopy()
		instance.Status.Version = version
		if err := common.PatchStatus(ctx, r.Client, instance, base); err != nil {
			return err
		}
	}

	metrics.RecordInstanceInfo(instance.Namespace, instance.Name, oldVersion, version, deploymentType, instance.Spec.AppURL)

	r.haltIfUnsupportedVersion(log, instance, version)

	return nil
}

// reconcileBuiltInAPI sets which permissions of the built-in Pocket ID API every CIMD client may
// request, when spec.builtInAPI is set.
func (r *Reconciler) reconcileBuiltInAPI(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	if instance.Spec.BuiltInAPI == nil {
		return nil
	}
	apiClient, err := r.apiClientFor(ctx, instance)
	if err != nil {
		return err
	}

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

// normalizeVersion ensures a "v" prefix, as golang.org/x/mod/semver requires one.
func normalizeVersion(version string) string {
	if version != "" && version[0] != 'v' {
		return "v" + version
	}
	return version
}

// Both bounds compare at major.minor granularity so pre-releases of a cutoff minor
// (v2.14.0-beta.1, and the rolling `next` builds that carry a pre-release suffix) land
// on the same side as the release itself: plain semver ordering sorts them below
// v2.14.0 even though they already carry that release's API changes.

// isUnsupportedVersion reports whether the given pocket-id version is at or above
// firstUnsupportedPocketIDVersion. Invalid/empty versions are treated as supported.
func isUnsupportedVersion(version string) bool {
	v := normalizeVersion(version)
	if !semver.IsValid(v) {
		return false
	}
	return semver.Compare(semver.MajorMinor(v), semver.MajorMinor(firstUnsupportedPocketIDVersion)) >= 0
}

// isBelowMinimumVersion reports whether the given pocket-id version is older than
// minimumSupportedPocketIDVersion. Invalid/empty versions are treated as supported.
func isBelowMinimumVersion(version string) bool {
	v := normalizeVersion(version)
	if !semver.IsValid(v) {
		return false
	}
	return semver.Compare(semver.MajorMinor(v), semver.MajorMinor(minimumSupportedPocketIDVersion)) < 0
}

// haltIfUnsupportedVersion terminates the operator process when an instance reports
// a pocket-id version the operator cannot manage, on either end of the supported
// range. Exiting causes the pod to crash loop.
func (r *Reconciler) haltIfUnsupportedVersion(log logr.Logger, instance *pocketidinternalv1alpha1.PocketIDInstance, version string) {
	switch {
	case isBelowMinimumVersion(version):
		log.Error(nil, "Pocket-id version is older than the minimum supported by this operator; halting. Upgrade pocket-id, or downgrade the operator to a version that supports this pocket-id release: https://github.com/aclerici38/pocket-id-operator",
			"namespace", instance.Namespace,
			"name", instance.Name,
			"detectedVersion", version,
			"minimumSupportedVersion", minimumSupportedPocketIDVersion,
		)
	case isUnsupportedVersion(version):
		log.Error(nil, "Pocket-id version is unsupported by this operator; halting. Upgrade the operator to a version that supports this pocket-id release: https://github.com/aclerici38/pocket-id-operator",
			"namespace", instance.Namespace,
			"name", instance.Name,
			"detectedVersion", version,
			"firstUnsupportedVersion", firstUnsupportedPocketIDVersion,
		)
	default:
		return
	}
	r.halt(1)
}

// updateStatus sets Ready from the workload, or to False with failReason when reconcileErr is set.
func (r *Reconciler) updateStatus(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance, failReason string, reconcileErr error) error {
	base := instance.DeepCopy()
	ready := metav1.ConditionFalse
	reason := "Progressing"
	message := "Workload is starting up"

	if reconcileErr != nil {
		reason, message = failReason, reconcileErr.Error()
	} else if instance.Spec.DeploymentType == "StatefulSet" {
		sts := &appsv1.StatefulSet{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(instance), sts); err == nil {
			if sts.Status.ReadyReplicas > 0 {
				ready = metav1.ConditionTrue
				reason = "Ready"
				message = "StatefulSet has ready replicas"
			}
		}
	} else {
		deployment := &appsv1.Deployment{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(instance), deployment); err == nil {
			if deployment.Status.AvailableReplicas > 0 {
				ready = metav1.ConditionTrue
				reason = "Ready"
				message = "Deployment has available replicas"
			}
		}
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
		return err
	}

	metrics.RecordReadiness("PocketIDInstance", instance.Namespace, instance.Name, ready == metav1.ConditionTrue)
	return nil
}

// generateSecureToken generates a cryptographically secure random token
func generateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}

// ensureStaticAPIKeySecret creates the static API key secret if it doesn't exist.
func (r *Reconciler) ensureStaticAPIKeySecret(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	secretName := common.StaticAPIKeySecretName(instance.Name)
	secret := &corev1.Secret{}

	// Check if secret already exists using APIReader to bypass cache
	err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: instance.Namespace, Name: secretName}, secret)
	if err == nil {
		if token, ok := secret.Data["token"]; ok && len(token) > 0 {
			return nil
		}
		token, err := generateSecureToken(32)
		if err != nil {
			return fmt.Errorf("failed to generate secure token: %w", err)
		}
		if secret.Data == nil {
			secret.Data = map[string][]byte{}
		}
		secret.Data["token"] = []byte(token)
		if err := controllerutil.SetControllerReference(instance, secret, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference: %w", err)
		}
		if err := r.Update(ctx, secret); err != nil {
			return fmt.Errorf("failed to update static API key secret: %w", err)
		}
		return nil
	}

	if !errors.IsNotFound(err) {
		return fmt.Errorf("failed to get static API key secret: %w", err)
	}

	token, err := generateSecureToken(32)
	if err != nil {
		return fmt.Errorf("failed to generate secure token: %w", err)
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
		return fmt.Errorf("failed to set controller reference: %w", err)
	}

	if err := r.Create(ctx, secret); err != nil {
		if errors.IsAlreadyExists(err) {
			// Another reconciliation created it, that's fine
			return nil
		}
		return fmt.Errorf("failed to create static API key secret: %w", err)
	}

	return nil
}

// computeStaticAPIKeyHash computes a SHA256 hash of the static API key secret's token.
// This hash is used as a pod annotation to trigger rollouts when the secret changes.
func (r *Reconciler) computeStaticAPIKeyHash(ctx context.Context, instance *pocketidinternalv1alpha1.PocketIDInstance) (string, error) {
	secretName := common.StaticAPIKeySecretName(instance.Name)
	secret := &corev1.Secret{}

	err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: instance.Namespace, Name: secretName}, secret)
	if err != nil {
		if errors.IsNotFound(err) {
			return "", nil
		}
		return "", fmt.Errorf("get static API key secret: %w", err)
	}

	token, ok := secret.Data["token"]
	if !ok || len(token) == 0 {
		return "", nil
	}

	hash := sha256.Sum256(token)
	return hex.EncodeToString(hash[:]), nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDInstance{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&appsv1.Deployment{}).
		Owns(&appsv1.StatefulSet{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&corev1.Secret{}).
		Named("pocketidinstance").
		Complete(r)
}
