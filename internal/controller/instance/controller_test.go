package instance

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

const testImage = "ghcr.io/pocket-id/pocket-id:v3.0.0@sha256:1245337d448f53626d7dad60babd8971360ffc1feef7950a49664b6ba69d7002"

func TestBuildPodTemplate_NoPodTemplate(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Image = testImage

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if len(pt.Spec.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(pt.Spec.Containers))
	}
	if pt.Spec.Containers[0].Name != appName {
		t.Errorf("container name: got %q, want %q", pt.Spec.Containers[0].Name, appName)
	}
	if pt.Spec.Containers[0].Image != testImage {
		t.Errorf("image: got %q, want %q", pt.Spec.Containers[0].Image, testImage)
	}
	if pt.Spec.AutomountServiceAccountToken == nil || *pt.Spec.AutomountServiceAccountToken {
		t.Errorf("automountServiceAccountToken should default to false, got %v", pt.Spec.AutomountServiceAccountToken)
	}
	if pt.Spec.EnableServiceLinks == nil || *pt.Spec.EnableServiceLinks {
		t.Errorf("enableServiceLinks should default to false, got %v", pt.Spec.EnableServiceLinks)
	}
	wantPorts := []corev1.ContainerPort{
		{Name: "http", ContainerPort: 1411, Protocol: corev1.ProtocolTCP},
		{Name: "francis", ContainerPort: 1414, Protocol: corev1.ProtocolUDP},
	}
	if got := pt.Spec.Containers[0].Ports; !slices.Equal(got, wantPorts) {
		t.Errorf("ports: got %+v, want %+v", got, wantPorts)
	}

	inst.Spec.Metrics = &pocketidinternalv1alpha1.MetricsConfig{Enabled: true, Port: 9000}
	pt = (&Reconciler{}).buildPodTemplate(inst, "")
	wantPorts = append(wantPorts, corev1.ContainerPort{Name: "metrics", ContainerPort: 9000, Protocol: corev1.ProtocolTCP})
	if got := pt.Spec.Containers[0].Ports; !slices.Equal(got, wantPorts) {
		t.Errorf("ports with metrics: got %+v, want %+v", got, wantPorts)
	}
}

func TestBuildPodTemplate_PocketIDContainerAlwaysFirst(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "sidecar", Image: "sidecar:latest"},
			},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if pt.Spec.Containers[0].Name != appName {
		t.Errorf("expected pocket-id to be first container, got %q", pt.Spec.Containers[0].Name)
	}
	if len(pt.Spec.Containers) != 2 {
		t.Fatalf("expected 2 containers, got %d", len(pt.Spec.Containers))
	}
	if pt.Spec.Containers[1].Name != "sidecar" {
		t.Errorf("expected sidecar second, got %q", pt.Spec.Containers[1].Name)
	}
}

func TestBuildPodTemplate_InitContainersPassThrough(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{
					Name:  "init-db",
					Image: "ghcr.io/home-operations/postgres-init:18",
				},
			},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if len(pt.Spec.InitContainers) != 1 {
		t.Fatalf("expected 1 init container, got %d", len(pt.Spec.InitContainers))
	}
	if pt.Spec.InitContainers[0].Name != "init-db" {
		t.Errorf("init container name: got %q, want %q", pt.Spec.InitContainers[0].Name, "init-db")
	}
}

func TestBuildPodTemplate_PodSpecFieldsPassThrough(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Tolerations: []corev1.Toleration{
				{Key: "node-role", Operator: corev1.TolerationOpEqual, Value: "storage", Effect: corev1.TaintEffectNoSchedule},
			},
			NodeSelector:                 map[string]string{"kubernetes.io/arch": "amd64"},
			PriorityClassName:            "high-priority",
			HostUsers:                    new(false),
			AutomountServiceAccountToken: new(true),
			EnableServiceLinks:           new(true),
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if len(pt.Spec.Tolerations) != 1 || pt.Spec.Tolerations[0].Key != "node-role" {
		t.Errorf("tolerations not passed through: %+v", pt.Spec.Tolerations)
	}
	if pt.Spec.NodeSelector["kubernetes.io/arch"] != "amd64" {
		t.Errorf("nodeSelector not passed through: %+v", pt.Spec.NodeSelector)
	}
	if pt.Spec.PriorityClassName != "high-priority" {
		t.Errorf("priorityClassName: got %q, want %q", pt.Spec.PriorityClassName, "high-priority")
	}
	if pt.Spec.HostUsers == nil || *pt.Spec.HostUsers {
		t.Errorf("hostUsers not passed through: %v", pt.Spec.HostUsers)
	}
	if pt.Spec.AutomountServiceAccountToken == nil || !*pt.Spec.AutomountServiceAccountToken {
		t.Errorf("automountServiceAccountToken not passed through: %v", pt.Spec.AutomountServiceAccountToken)
	}
	if pt.Spec.EnableServiceLinks == nil || !*pt.Spec.EnableServiceLinks {
		t.Errorf("enableServiceLinks not passed through: %v", pt.Spec.EnableServiceLinks)
	}
}

func TestBuildPodTemplate_LabelsIgnoredFromPodTemplate(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Labels = map[string]string{"env": "prod"}
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{
			Labels:      map[string]string{"env": "should-be-ignored", "other": "also-ignored"},
			Annotations: map[string]string{"pod-annotation": "also-ignored"},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if pt.Labels["env"] != "prod" {
		t.Errorf("label 'env': got %q, want %q", pt.Labels["env"], "prod")
	}
	if _, ok := pt.Labels["other"]; ok {
		t.Error("podTemplate label 'other' should not be present")
	}
	if _, ok := pt.Annotations["pod-annotation"]; ok {
		t.Error("podTemplate annotation should not be present")
	}
}

func TestBuildPodTemplate_OperatorLabelsAlwaysSet(t *testing.T) {
	inst := minimalInstance()

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if pt.Labels["app.kubernetes.io/name"] != appName {
		t.Errorf("missing app.kubernetes.io/name label")
	}
	if pt.Labels["app.kubernetes.io/instance"] != inst.Name {
		t.Errorf("missing app.kubernetes.io/instance label")
	}
}

func TestBuildPodTemplate_StaticAPIKeyHashAnnotation(t *testing.T) {
	inst := minimalInstance()

	pt := (&Reconciler{}).buildPodTemplate(inst, "abc123hash")

	if pt.Annotations["pocketid.internal/static-api-key-hash"] != "abc123hash" {
		t.Errorf("hash annotation: got %q, want %q", pt.Annotations["pocketid.internal/static-api-key-hash"], "abc123hash")
	}
}

func TestBuildPodTemplate_UserVolumesPreserved(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{
				{
					Name: "custom-config",
					VolumeSource: corev1.VolumeSource{
						ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "my-config"},
						},
					},
				},
			},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	volumeNames := make(map[string]bool)
	for _, v := range pt.Spec.Volumes {
		volumeNames[v.Name] = true
	}
	if !volumeNames["data"] {
		t.Error("operator's 'data' volume missing")
	}
	if !volumeNames["custom-config"] {
		t.Error("user's 'custom-config' volume missing")
	}
}

func TestBuildPodTemplate_OperatorFieldsNotOverriddenByPodTemplate(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Image = testImage
	inst.Spec.Resources = corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceMemory: resource.MustParse("256Mi"),
		},
	}
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			// A "pocket-id" container here should be ignored — operator builds it fresh
			Containers: []corev1.Container{
				{Name: appName, Image: "attacker/malicious:latest"},
			},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if pt.Spec.Containers[0].Image != testImage {
		t.Errorf("operator image should win, got %q", pt.Spec.Containers[0].Image)
	}
	// The podTemplate "pocket-id" container becomes a sidecar since we prepend
	if len(pt.Spec.Containers) != 2 {
		t.Errorf("expected 2 containers (operator's + podTemplate's pocket-id treated as sidecar), got %d", len(pt.Spec.Containers))
	}
}

func TestBuildPodTemplate_PersistencePathDefault(t *testing.T) {
	inst := minimalInstance()

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if len(mounts) != 3 {
		t.Fatalf("expected data + tmp + cache volume mounts, got %d", len(mounts))
	}
	if mounts[0].MountPath != "/app/data" {
		t.Errorf("default mount path: got %q, want %q", mounts[0].MountPath, "/app/data")
	}
}

func TestBuildPodTemplate_PersistencePathCustom(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.Path = "/data"

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if mounts[0].MountPath != "/data" {
		t.Errorf("custom mount path: got %q, want %q", mounts[0].MountPath, "/data")
	}
}

func TestBuildPodTemplate_PersistenceSubPath(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.SubPath = "pocket-id"

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if mounts[0].SubPath != "pocket-id" {
		t.Errorf("subPath: got %q, want %q", mounts[0].SubPath, "pocket-id")
	}
}

func TestBuildPodTemplate_PersistenceSubPathEmpty(t *testing.T) {
	inst := minimalInstance()

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if mounts[0].SubPath != "" {
		t.Errorf("subPath should be empty by default, got %q", mounts[0].SubPath)
	}
}

func TestBuildPodTemplate_ExtraVolumeMounts(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.ExtraVolumeMounts = []corev1.VolumeMount{
		{Name: "geoip-db", MountPath: "/geoip", ReadOnly: true},
	}
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{
				{
					Name: "geoip-db",
					VolumeSource: corev1.VolumeSource{
						ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "geoip-database"},
						},
					},
				},
			},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if len(mounts) != 4 {
		t.Fatalf("expected 4 volume mounts, got %d", len(mounts))
	}
	if mounts[0].Name != "data" || mounts[0].MountPath != "/app/data" {
		t.Errorf("first mount should be data at /app/data, got %s at %s", mounts[0].Name, mounts[0].MountPath)
	}
	if mounts[1].Name != "geoip-db" || mounts[1].MountPath != "/geoip" || !mounts[1].ReadOnly {
		t.Errorf("second mount: got name=%s path=%s readOnly=%v", mounts[1].Name, mounts[1].MountPath, mounts[1].ReadOnly)
	}
}

func TestBuildPodTemplate_ProbeDefaults(t *testing.T) {
	pt := (&Reconciler{}).buildPodTemplate(minimalInstance(), "")

	container := pt.Spec.Containers[0]
	for name, tc := range map[string]struct {
		probe *corev1.Probe
		path  string
	}{
		"startup":   {container.StartupProbe, "/livez"},
		"liveness":  {container.LivenessProbe, "/livez"},
		"readiness": {container.ReadinessProbe, "/healthz"},
	} {
		if tc.probe == nil || tc.probe.HTTPGet == nil {
			t.Fatalf("expected default HTTP %s probe, got %+v", name, tc.probe)
		}
		if tc.probe.HTTPGet.Path != tc.path || tc.probe.HTTPGet.Port.IntValue() != 1411 {
			t.Errorf("%s probe target: got %s on %s, want %s on 1411", name, tc.probe.HTTPGet.Path, tc.probe.HTTPGet.Port.String(), tc.path)
		}
		if tc.probe.InitialDelaySeconds != 0 {
			t.Errorf("%s probe initial delay: got %ds, want 0", name, tc.probe.InitialDelaySeconds)
		}
	}
}

func TestBuildPodTemplate_StartupProbeOverride(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.StartupProbe = &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(1411)},
		},
		FailureThreshold: 120,
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	probe := pt.Spec.Containers[0].StartupProbe
	if probe.TCPSocket == nil || probe.HTTPGet != nil || probe.FailureThreshold != 120 {
		t.Errorf("user-provided startup probe should be used as-is, got %+v", probe)
	}
}

func TestBuildPodTemplate_TmpEmptyDir(t *testing.T) {
	for _, deploymentType := range []string{"Deployment", "StatefulSet"} {
		t.Run(deploymentType, func(t *testing.T) {
			inst := minimalInstance()
			inst.Spec.DeploymentType = deploymentType
			inst.Spec.Persistence.Enabled = true

			pt := (&Reconciler{}).buildPodTemplate(inst, "")

			vol := findVolume(pt.Spec.Volumes, "tmpfs")
			if vol == nil || vol.EmptyDir == nil {
				t.Fatalf("expected tmpfs emptyDir volume, got %+v", vol)
			}
			got := map[string]string{}
			for _, m := range pt.Spec.Containers[0].VolumeMounts {
				if m.Name == "tmpfs" && !m.ReadOnly {
					got[m.MountPath] = m.SubPath
				}
			}
			if want := map[string]string{"/tmp": "tmp", "/app/cache": "cache"}; !maps.Equal(got, want) {
				t.Errorf("tmpfs mounts (path -> subPath): got %v, want %v", got, want)
			}
		})
	}
}

func TestBuildPodTemplate_TmpSkippedWhenUserMountsTmp(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.ExtraVolumeMounts = []corev1.VolumeMount{
		{Name: "my-tmp", MountPath: "/tmp/"},
	}
	inst.Spec.PodTemplate = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{
				{Name: "my-tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	for _, m := range pt.Spec.Containers[0].VolumeMounts {
		if m.Name == "tmpfs" && m.MountPath == "/tmp" {
			t.Errorf("unexpected operator tmp mount: %+v", m)
		}
	}
}

func TestBuildPodTemplate_TmpSkippedWhenDataAtTmp(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.Path = "/tmp"

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if len(mounts) != 2 || mounts[0].Name != "data" || mounts[0].MountPath != "/tmp" || mounts[1].MountPath != "/app/cache" {
		t.Errorf("expected only the data mount at /tmp and the cache mount, got %+v", mounts)
	}
}

func TestBuildPodTemplate_TmpfsSkippedWhenUserMountsTmpAndCache(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.ExtraVolumeMounts = []corev1.VolumeMount{
		{Name: "my-tmp", MountPath: "/tmp"},
		{Name: "my-cache", MountPath: "/app/cache"},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if findVolume(pt.Spec.Volumes, "tmpfs") != nil {
		t.Error("operator tmpfs volume should not be added when user mounts /tmp and /app/cache")
	}
}

func TestBuildPodTemplate_CachePath(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			inst := minimalInstance()
			inst.Spec.Persistence.Cache = &pocketidinternalv1alpha1.CacheConfig{Path: "/var/cache/pocket-id"}
			inst.Spec.Persistence.Cache.Enabled = enabled

			pt := (&Reconciler{}).buildPodTemplate(inst, "")

			c := pt.Spec.Containers[0]
			if findMount(c.VolumeMounts, "/var/cache/pocket-id") == nil {
				t.Errorf("expected cache mount at /var/cache/pocket-id, got %+v", c.VolumeMounts)
			}
			requireEnv(t, c.Env, "CACHE_PATH", "/var/cache/pocket-id")
		})
	}
}

func TestBuildPodTemplate_CachePersistence(t *testing.T) {
	tests := []struct {
		name           string
		deploymentType string
		existingClaim  string
		wantClaim      string // empty: no pod volume, the StatefulSet volumeClaimTemplate provides it
	}{
		{name: "Deployment", deploymentType: "Deployment", wantClaim: "test-instance-cache"},
		{name: "StatefulSet", deploymentType: "StatefulSet"},
		{name: "ExistingClaim", deploymentType: "StatefulSet", existingClaim: "my-cache", wantClaim: "my-cache"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := minimalInstance()
			inst.Spec.DeploymentType = tt.deploymentType
			inst.Spec.Persistence.Cache = &pocketidinternalv1alpha1.CacheConfig{Enabled: true, ExistingClaim: tt.existingClaim, SubPath: "pid"}

			pt := (&Reconciler{}).buildPodTemplate(inst, "")

			if m := findMount(pt.Spec.Containers[0].VolumeMounts, "/app/cache"); m == nil || m.Name != "cache" || m.SubPath != "pid" {
				t.Errorf("cache mount: got %+v", m)
			}
			vol := findVolume(pt.Spec.Volumes, "cache")
			switch {
			case tt.wantClaim == "" && vol != nil:
				t.Errorf("expected no cache pod volume, got %+v", vol)
			case tt.wantClaim != "" && (vol == nil || vol.PersistentVolumeClaim == nil || vol.PersistentVolumeClaim.ClaimName != tt.wantClaim):
				t.Errorf("expected cache volume from claim %q, got %+v", tt.wantClaim, vol)
			}
		})
	}
}

func TestBuildPodTemplate_CacheVolumeAtTmpWinsOverTmpfs(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.Cache = &pocketidinternalv1alpha1.CacheConfig{Enabled: true, Path: "/tmp"}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if m := findMount(pt.Spec.Containers[0].VolumeMounts, "/tmp"); m == nil || m.Name != "cache" {
		t.Errorf("expected the cache volume mounted at /tmp, got %+v", m)
	}
	if findVolume(pt.Spec.Volumes, "tmpfs") != nil {
		t.Error("operator tmpfs volume should not be added when the cache volume is at /tmp")
	}
}

func findMount(mounts []corev1.VolumeMount, mountPath string) *corev1.VolumeMount {
	for i := range mounts {
		if mounts[i].MountPath == mountPath {
			return &mounts[i]
		}
	}
	return nil
}

func findVolume(volumes []corev1.Volume, name string) *corev1.Volume {
	for i := range volumes {
		if volumes[i].Name == name {
			return &volumes[i]
		}
	}
	return nil
}

func TestBuildPodTemplate_TLSSecretMounted(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.TLS = &pocketidinternalv1alpha1.TLSConfig{
		SecretRef: corev1.LocalObjectReference{Name: "pocket-id-tls"},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	vol := findVolume(pt.Spec.Volumes, "tls")
	if vol == nil || vol.Secret == nil || vol.Secret.SecretName != "pocket-id-tls" {
		t.Fatalf("expected tls volume from secret pocket-id-tls, got %+v", vol)
	}
	mounts := pt.Spec.Containers[0].VolumeMounts
	if len(mounts) != 4 {
		t.Fatalf("expected data + tls + tmp + cache mounts, got %d", len(mounts))
	}
	if mounts[1].Name != "tls" || mounts[1].MountPath != "/etc/pocket-id/tls" || !mounts[1].ReadOnly {
		t.Errorf("tls mount: got %+v", mounts[1])
	}
}

func TestBuildPodTemplate_TLSSwitchesProbeScheme(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.TLS = &pocketidinternalv1alpha1.TLSConfig{
		SecretRef: corev1.LocalObjectReference{Name: "pocket-id-tls"},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	container := pt.Spec.Containers[0]
	if got := container.ReadinessProbe.HTTPGet.Scheme; got != corev1.URISchemeHTTPS {
		t.Errorf("readiness probe scheme: got %q, want HTTPS", got)
	}
	if got := container.LivenessProbe.HTTPGet.Scheme; got != corev1.URISchemeHTTPS {
		t.Errorf("liveness probe scheme: got %q, want HTTPS", got)
	}
	if got := container.StartupProbe.HTTPGet.Scheme; got != corev1.URISchemeHTTPS {
		t.Errorf("startup probe scheme: got %q, want HTTPS", got)
	}
}

func TestBuildPodTemplate_ProbeSchemeDefaultsToHTTP(t *testing.T) {
	pt := (&Reconciler{}).buildPodTemplate(minimalInstance(), "")

	container := pt.Spec.Containers[0]
	if got := container.ReadinessProbe.HTTPGet.Scheme; got != corev1.URISchemeHTTP {
		t.Errorf("readiness probe scheme: got %q, want HTTP", got)
	}
	if got := container.LivenessProbe.HTTPGet.Scheme; got != corev1.URISchemeHTTP {
		t.Errorf("liveness probe scheme: got %q, want HTTP", got)
	}
	if got := container.StartupProbe.HTTPGet.Scheme; got != corev1.URISchemeHTTP {
		t.Errorf("startup probe scheme: got %q, want HTTP", got)
	}
	if findVolume(pt.Spec.Volumes, "tls") != nil {
		t.Error("tls volume should be absent when spec.tls is unset")
	}
}

func TestBuildPodTemplate_TLSKeepsUserProbes(t *testing.T) {
	// An explicit probe is taken verbatim; the operator only picks the scheme for
	// the probes it synthesizes.
	inst := minimalInstance()
	inst.Spec.TLS = &pocketidinternalv1alpha1.TLSConfig{
		SecretRef: corev1.LocalObjectReference{Name: "pocket-id-tls"},
	}
	inst.Spec.ReadinessProbe = &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(1411)},
		},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	if pt.Spec.Containers[0].ReadinessProbe.TCPSocket == nil {
		t.Error("user-provided readiness probe should be used as-is")
	}
}

func TestBuildPodTemplate_AllPersistenceFieldsCombined(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.Path = "/custom/data"
	inst.Spec.Persistence.SubPath = "subdir"
	inst.Spec.Persistence.ExtraVolumeMounts = []corev1.VolumeMount{
		{Name: "extra", MountPath: "/extra"},
	}

	pt := (&Reconciler{}).buildPodTemplate(inst, "")

	mounts := pt.Spec.Containers[0].VolumeMounts
	if len(mounts) != 4 {
		t.Fatalf("expected 4 volume mounts, got %d", len(mounts))
	}
	if mounts[0].MountPath != "/custom/data" {
		t.Errorf("data mount path: got %q, want %q", mounts[0].MountPath, "/custom/data")
	}
	if mounts[0].SubPath != "subdir" {
		t.Errorf("data mount subPath: got %q, want %q", mounts[0].SubPath, "subdir")
	}
	if mounts[1].Name != "extra" {
		t.Errorf("extra mount name: got %q, want %q", mounts[1].Name, "extra")
	}
}
