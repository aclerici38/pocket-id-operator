package common

import (
	"context"
	"errors"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

// SelectInstance decides which Pocket-ID every other reconciler talks to, and it lists
// instances cluster-wide rather than within the resource's namespace. That makes a second
// instance anywhere a global condition: without a selector to narrow it, every selectorless
// resource in the cluster fails to reconcile. These tests pin that behaviour, including the
// cross-namespace case, because it is the constraint the e2e suite is shaped around.

func instanceIn(namespace, name string, labels map[string]string) *pocketidinternalv1alpha1.PocketIDInstance {
	return &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
	}
}

func selector(labels map[string]string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: labels}
}

func TestSelectInstance(t *testing.T) {
	shared := map[string]string{"instance": "shared"}
	other := map[string]string{"instance": "other"}

	for _, tc := range []struct {
		name      string
		instances []*pocketidinternalv1alpha1.PocketIDInstance
		selector  *metav1.LabelSelector
		wantName  string
		wantErr   error
	}{
		{
			name:      "no instances at all",
			instances: nil,
			wantErr:   ErrNoInstance,
		},
		{
			name:      "a single instance is selected without a selector",
			instances: []*pocketidinternalv1alpha1.PocketIDInstance{instanceIn("ns-a", "only", shared)},
			wantName:  "only",
		},
		{
			name: "two instances and no selector is ambiguous",
			instances: []*pocketidinternalv1alpha1.PocketIDInstance{
				instanceIn("ns-a", "first", shared),
				instanceIn("ns-a", "second", other),
			},
			wantErr: ErrMultipleInstance,
		},
		{
			// The list is not namespace-scoped, so an instance in an unrelated namespace
			// still makes a selectorless resource ambiguous. This is why the e2e suite
			// cannot isolate a second instance behind its own namespace.
			name: "instances in different namespaces are still ambiguous",
			instances: []*pocketidinternalv1alpha1.PocketIDInstance{
				instanceIn("ns-a", "first", shared),
				instanceIn("ns-b", "second", other),
			},
			wantErr: ErrMultipleInstance,
		},
		{
			name: "a selector narrows two instances to one",
			instances: []*pocketidinternalv1alpha1.PocketIDInstance{
				instanceIn("ns-a", "first", shared),
				instanceIn("ns-b", "second", other),
			},
			selector: selector(other),
			wantName: "second",
		},
		{
			name: "a selector matching several is still ambiguous",
			instances: []*pocketidinternalv1alpha1.PocketIDInstance{
				instanceIn("ns-a", "first", shared),
				instanceIn("ns-b", "second", shared),
			},
			selector: selector(shared),
			wantErr:  ErrMultipleInstance,
		},
		{
			name:      "a selector matching nothing reports no instance",
			instances: []*pocketidinternalv1alpha1.PocketIDInstance{instanceIn("ns-a", "first", shared)},
			selector:  selector(map[string]string{"instance": "absent"}),
			wantErr:   ErrNoInstance,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(deleteScheme(t))
			for _, instance := range tc.instances {
				builder = builder.WithObjects(instance)
			}

			got, err := SelectInstance(context.Background(), builder.Build(), tc.selector)

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error: got %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Name != tc.wantName {
				t.Errorf("selected %q, want %q", got.Name, tc.wantName)
			}
		})
	}
}

// An unparseable selector must be reported as such rather than silently matching
// everything, which would turn a typo into a wrong-instance write.
func TestSelectInstance_InvalidSelector(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(deleteScheme(t)).
		WithObjects(instanceIn("ns-a", "only", nil)).Build()

	bad := &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "instance", Operator: "NotAnOperator", Values: []string{"x"}},
		},
	}

	if _, err := SelectInstance(context.Background(), c, bad); err == nil {
		t.Fatal("expected an error for an invalid selector")
	} else if errors.Is(err, ErrNoInstance) || errors.Is(err, ErrMultipleInstance) {
		t.Errorf("invalid selector should not be reported as a count problem: %v", err)
	}
}

// An instance becoming usable requeues only the dependents that select it.
func TestInstanceWatch(t *testing.T) {
	inst := func(ready metav1.ConditionStatus, version string) *pocketidinternalv1alpha1.PocketIDInstance {
		i := instanceIn("ns-a", "pocket-id", map[string]string{"env": "prod"})
		i.Status.Version = version
		i.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: ready}}
		return i
	}
	for _, tc := range []struct {
		name     string
		old, new *pocketidinternalv1alpha1.PocketIDInstance
		want     bool
	}{
		{"ready with a supported version", inst(metav1.ConditionFalse, MinimumSupportedPocketIDVersion), inst(metav1.ConditionTrue, MinimumSupportedPocketIDVersion), true},
		{"version lands after ready", inst(metav1.ConditionTrue, ""), inst(metav1.ConditionTrue, MinimumSupportedPocketIDVersion), true},
		{"ready without a version", inst(metav1.ConditionFalse, ""), inst(metav1.ConditionTrue, ""), false},
		{"still usable", inst(metav1.ConditionTrue, MinimumSupportedPocketIDVersion), inst(metav1.ConditionTrue, MinimumSupportedPocketIDVersion), false},
		{"going down", inst(metav1.ConditionTrue, MinimumSupportedPocketIDVersion), inst(metav1.ConditionFalse, MinimumSupportedPocketIDVersion), false},
	} {
		if got := InstanceBecameUsable().Update(event.UpdateEvent{ObjectOld: tc.old, ObjectNew: tc.new}); got != tc.want {
			t.Errorf("%s: Update() = %v, want %v", tc.name, got, tc.want)
		}
	}

	user := func(name string, sel *metav1.LabelSelector) client.Object {
		return &pocketidinternalv1alpha1.PocketIDUser{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns-a"},
			Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{InstanceSelector: sel},
		}
	}
	c := fake.NewClientBuilder().WithScheme(deleteScheme(t)).WithObjects(
		user("default", nil),
		user("matching", selector(map[string]string{"env": "prod"})),
		user("other", selector(map[string]string{"env": "dev"})),
	).Build()

	var got []string
	for _, req := range instanceDependents(context.Background(), c, &pocketidinternalv1alpha1.PocketIDUserList{}, inst(metav1.ConditionTrue, "")) {
		got = append(got, req.Name)
	}
	if want := []string{"default", "matching"}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}
