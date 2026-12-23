package common

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

// ManagerCacheOptions caches only the managed-by-labelled objects of the kinds the operator
// owns. httpRoutes adds HTTPRoutes, which can only be cached when their CRD is installed.
// namespaces limits every kind, and workloadNamespaces the ones an instance is deployed with.
// Read-your-writes isn't exact with several namespaces: https://github.com/kubernetes-sigs/controller-runtime/issues/3320
func ManagerCacheOptions(httpRoutes bool, namespaces, workloadNamespaces []string) cache.Options {
	managedBy := cache.ByObject{Label: labels.SelectorFromSet(labels.Set{ManagedByLabelKey: ManagedByLabelValue})}
	workload := managedBy
	workload.Namespaces = namespaceConfigs(workloadNamespaces)
	byObject := map[client.Object]cache.ByObject{
		&appsv1.Deployment{}:            workload,
		&appsv1.StatefulSet{}:           workload,
		&corev1.Service{}:               workload,
		&corev1.PersistentVolumeClaim{}: workload,
		&corev1.Secret{}:                managedBy,
		&policyv1.PodDisruptionBudget{}: workload,
	}
	if httpRoutes {
		byObject[&gatewayv1.HTTPRoute{}] = workload
	}
	return cache.Options{
		ByObject:          byObject,
		DefaultNamespaces: namespaceConfigs(namespaces),
		DefaultTransform:  cache.TransformStripManagedFields(),
	}
}

// namespaceConfigs returns nil without namespaces, so that the cache uses its defaults.
func namespaceConfigs(namespaces []string) map[string]cache.Config {
	if len(namespaces) == 0 {
		return nil
	}
	configs := make(map[string]cache.Config, len(namespaces))
	for _, namespace := range namespaces {
		configs[namespace] = cache.Config{}
	}
	return configs
}

// CheckNamespaces returns an error naming the first namespace the operator can't access.
func CheckNamespaces(ctx context.Context, reader client.Reader, namespaces, workloadNamespaces []string) error {
	for list, listNamespaces := range map[client.ObjectList][]string{
		&pocketidv1alpha1.PocketIDInstanceList{}: namespaces,
		&appsv1.DeploymentList{}:                 workloadNamespaces,
	} {
		for _, namespace := range listNamespaces {
			if err := reader.List(ctx, list, client.InNamespace(namespace), client.Limit(1)); err != nil {
				return fmt.Errorf("namespace %s: %w", namespace, err)
			}
		}
	}
	return nil
}

// ManagerClientOptions makes cached reads wait for this process's own writes. The cache only sees
// managed-by-labelled objects, so every write and delete must target one, or add or remove the
// label itself. Otherwise the informer never sees the write: reads of that object and Lists of its
// kind wait for the reconcile timeout, and after a delete they wait until the operator restarts.
func ManagerClientOptions() client.Options {
	return client.Options{Cache: &client.CacheOptions{EnableReadYourWritesConsistency: new(true)}}
}
