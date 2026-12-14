package instance

import (
	"context"
	"testing"

	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

func TestScaleToZero(t *testing.T) {
	for _, kind := range []string{"Deployment", "StatefulSet"} {
		t.Run(kind, func(t *testing.T) {
			g := NewWithT(t)
			ctx := t.Context()
			inst := managedInstance("pocket-id")
			inst.Spec.DeploymentType = kind
			key := client.ObjectKeyFromObject(inst)
			r := newManagedReconciler(t, inst, "3.0.0")
			reconcile := func(want int32) ctrl.Result {
				result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(r.Get(ctx, key, inst)).To(Succeed())
				deploy, sts := &appsv1.Deployment{}, &appsv1.StatefulSet{}
				obj, replicas := client.Object(deploy), &deploy.Spec.Replicas
				if kind == "StatefulSet" {
					obj, replicas = sts, &sts.Spec.Replicas
				}
				g.Expect(r.Get(ctx, key, obj)).To(Succeed())
				g.Expect(*replicas).To(HaveValue(Equal(want)))
				return result
			}

			reconcile(1)
			g.Expect(inst.Status.Version).To(Equal("3.0.0"))
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: inst.Namespace, Labels: selectorLabels(inst)}}
			g.Expect(r.Create(ctx, pod)).To(Succeed())
			factory := r.NewAPIClient
			r.NewAPIClient = func(context.Context, client.Client, client.Reader, *pocketidv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
				t.Fatal("attempted to contact Pocket-ID while stopped or draining")
				return nil, nil
			}
			inst.Spec.Replicas = new(int32(0))
			g.Expect(r.Update(ctx, inst)).To(Succeed())
			g.Expect(reconcile(0)).To(BeZero())
			g.Expect(inst.Status.Version).To(BeEmpty())
			ready := meta.FindStatusCondition(inst.Status.Conditions, "Ready")
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(ready.Reason).To(Equal("ScaledToZero"))
			// The workload update itself triggers another reconcile. Seeing zero
			// on the child must not start drain polling while the old pod exits.
			g.Expect(reconcile(0)).To(BeZero())

			// A fast restart must wait even if the HA setting never changed.
			inst.Spec.Replicas = new(int32(1))
			g.Expect(r.Update(ctx, inst)).To(Succeed())
			g.Expect(reconcile(0).RequeueAfter).To(Equal(common.Requeue))
			g.Expect(inst.Status.Version).To(BeEmpty())
			g.Expect(r.Delete(ctx, pod)).To(Succeed())
			r.NewAPIClient = factory
			reconcile(1)
			g.Expect(inst.Status.Version).To(Equal("3.0.0"))
		})
	}
}
