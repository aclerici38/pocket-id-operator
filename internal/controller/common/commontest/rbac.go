package commontest

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// OperatorConfig returns a config for a user that holds only the generated ClusterRoles in roleFile,
// leaving out the named ones, so tests fail on any request the operator's RBAC doesn't cover.
func OperatorConfig(ctx context.Context, env *envtest.Environment, admin client.Client, roleFile string, without ...string) (*rest.Config, error) {
	const user = "operator"
	f, err := os.Open(roleFile)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	for decoder := yaml.NewYAMLOrJSONDecoder(f, 4096); ; {
		role := &rbacv1.ClusterRole{}
		if err := decoder.Decode(role); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		if role.Name == "" || slices.Contains(without, role.Name) {
			continue
		}
		if err := admin.Create(ctx, role); err != nil {
			return nil, err
		}
		if err := admin.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: role.Name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		}); err != nil {
			return nil, err
		}
	}
	u, err := env.AddUser(envtest.User{Name: user}, nil)
	if err != nil {
		return nil, err
	}
	return u.Config(), nil
}
