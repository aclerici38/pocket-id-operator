package common

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// ManagerCacheOptions caches only the managed-by-labelled objects of the kinds the operator
// owns. httpRoutes adds HTTPRoutes, which can only be cached when their CRD is installed.
func ManagerCacheOptions(httpRoutes bool) cache.Options {
	managedBy := cache.ByObject{Label: labels.SelectorFromSet(labels.Set{ManagedByLabelKey: ManagedByLabelValue})}
	byObject := map[client.Object]cache.ByObject{
		&appsv1.Deployment{}:            managedBy,
		&appsv1.StatefulSet{}:           managedBy,
		&corev1.Service{}:               managedBy,
		&corev1.PersistentVolumeClaim{}: managedBy,
		&corev1.Secret{}:                managedBy,
		&policyv1.PodDisruptionBudget{}: managedBy,
	}
	if httpRoutes {
		byObject[&gatewayv1.HTTPRoute{}] = managedBy
	}
	return cache.Options{
		ByObject:         byObject,
		DefaultTransform: cache.TransformStripManagedFields(),
	}
}

// ManagerClientOptions makes cached reads wait for this process's own writes. The cache only sees
// managed-by-labelled objects, so every write and delete must target one, or add or remove the
// label itself. Otherwise the informer never sees the write: reads of that object and Lists of its
// kind wait for the reconcile timeout, and after a delete they wait until the operator restarts.
func ManagerClientOptions() client.Options {
	return client.Options{Cache: &client.CacheOptions{EnableReadYourWritesConsistency: new(true)}}
}
