package rbac

import (
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// With workloads limited to default, only instances deployed elsewhere stop working.
func TestWorkloadNamespaces(t *testing.T) {
	t.Parallel()
	ctx, must := t.Context(), must(t)
	namespaces := []string{"default"}
	admin, reader := startOperator(t, common.DisabledFeatures{}, nil, namespaces, func(role string) []string {
		if slices.Contains(workloadRoles, role) {
			return namespaces
		}
		return []string{""}
	})
	if err := common.CheckNamespaces(ctx, reader, nil, []string{"default", "other"}); err == nil || !strings.Contains(err.Error(), "namespace other:") {
		t.Errorf("CheckNamespaces = %v, want an error naming other", err)
	}

	deployed := func(namespace string) *v1alpha1.PocketIDInstance {
		return &v1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "deployed", Namespace: namespace},
			Spec: v1alpha1.PocketIDInstanceSpec{
				AppURL:              "https://id.example.com",
				EncryptionKey:       &v1alpha1.SensitiveValue{Value: "0123456789abcdef"},
				Replicas:            new(int32(2)),
				PodDisruptionBudget: &v1alpha1.PodDisruptionBudgetConfig{Enabled: true},
				Persistence:         v1alpha1.PersistenceConfig{PVCConfig: v1alpha1.PVCConfig{Enabled: true, Size: resource.MustParse("1Gi")}},
				Route:               &v1alpha1.HTTPRouteConfig{Enabled: true, ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}}},
			},
		}
	}
	createAndWait(t, admin, deployed("default"), "Progressing")
	createAndWait(t, admin, deployed("other"), "WorkloadsDisabled")
	for _, list := range []client.ObjectList{
		&appsv1.DeploymentList{}, &corev1.ServiceList{}, &corev1.PersistentVolumeClaimList{}, &policyv1.PodDisruptionBudgetList{}, &gatewayv1.HTTPRouteList{},
	} {
		must(admin.List(ctx, list, client.MatchingLabels(common.ManagedByLabels(nil))))
		items, err := apimeta.ExtractList(list)
		must(err)
		if len(items) != 1 || items[0].(client.Object).GetNamespace() != "default" {
			t.Errorf("%T has %d items, want only the one in default", list, len(items))
		}
	}

	// Everything else still works in every namespace, including creating Secrets.
	createExternalInstance(t, admin, "other")
	createAndWait(t, admin, newUser("team"), "Reconciled")
	must(admin.Get(ctx, client.ObjectKey{Namespace: "team", Name: "alice-user-data"}, &corev1.Secret{}))
}
