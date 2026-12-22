package user

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

const declaredUserID = "18f3c2f6-2c4b-4f26-9d1c-4b7f6e0a1b2c"

func notFound(w http.ResponseWriter) {
	pocketidtest.WriteJSON(w, http.StatusNotFound, pocketidtest.Problem(pid.CodeUserNotFound, "User not found"))
}

func pocketIDUser(id, username, email string) map[string]any {
	return map[string]any{"id": id, "username": username, "email": email}
}

// fakeUsers serves users the way Pocket-ID does, recording every call it gets.
type fakeUsers struct {
	users []map[string]any
	// getStatus, when set, answers every lookup by ID.
	getStatus int
	// createStatus, when set, answers every create.
	createStatus int
	// emailsVerified is the instance's emailsVerified setting.
	emailsVerified string

	calls      []string
	created    map[string]any
	tokenTTL   any
	patches    []map[string]any
	claimsBody []string
}

func (f *fakeUsers) find(id string) map[string]any {
	for _, u := range f.users {
		if u["id"] == id {
			return u
		}
	}
	return nil
}

func (f *fakeUsers) client(t *testing.T) *pocketid.Client {
	t.Helper()
	return pocketidtest.NewClient(t, f.handler())
}

func (f *fakeUsers) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		search := r.URL.Query().Get("search")
		f.calls = append(f.calls, "list "+search)
		matches := []map[string]any{}
		for _, u := range f.users {
			username, _ := u["username"].(string)
			email, _ := u["email"].(string)
			if strings.Contains(username, search) || strings.Contains(email, search) {
				matches = append(matches, u)
			}
		}
		pocketidtest.WriteJSON(w, http.StatusOK, map[string]any{"data": matches, "pagination": map[string]int{"currentPage": 1, "totalPages": 1}})
	})
	mux.HandleFunc("GET /api/admin/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, "get "+r.PathValue("id"))
		if f.getStatus != 0 {
			pocketidtest.WriteJSON(w, f.getStatus, pocketidtest.Problem("", "failed"))
			return
		}
		if u := f.find(r.PathValue("id")); u != nil {
			pocketidtest.WriteJSON(w, http.StatusOK, u)
			return
		}
		notFound(w)
	})
	mux.HandleFunc("POST /api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, "create")
		_ = json.NewDecoder(r.Body).Decode(&f.created)
		if f.createStatus != 0 {
			pocketidtest.WriteJSON(w, f.createStatus, pocketidtest.Problem(pid.CodeAlreadyInUse, "Username is already in use"))
			return
		}
		u := maps.Clone(f.created)
		if u["id"] == nil {
			u["id"] = "generated-id"
		}
		f.users = append(f.users, u)
		pocketidtest.WriteJSON(w, http.StatusCreated, u)
	})
	mux.HandleFunc("GET /api/admin/application-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, "config")
		pocketidtest.WriteJSON(w, http.StatusOK, []map[string]any{{"key": "emailsVerified", "type": "bool", "value": f.emailsVerified}})
	})
	mux.HandleFunc("PATCH /api/admin/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, "patch "+r.PathValue("id"))
		u := f.find(r.PathValue("id"))
		if u == nil {
			notFound(w)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.patches = append(f.patches, body)
		maps.Copy(u, body)
		pocketidtest.WriteJSON(w, http.StatusOK, u)
	})
	mux.HandleFunc("PUT /api/admin/custom-claims/user/{userId}", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, "claims "+r.PathValue("userId"))
		body, _ := io.ReadAll(r.Body)
		f.claimsBody = append(f.claimsBody, strings.TrimSpace(string(body)))
		pocketidtest.WriteJSON(w, http.StatusOK, json.RawMessage(body))
	})
	mux.HandleFunc("POST /api/admin/users/{id}/one-time-access-token", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, "token "+r.PathValue("id"))
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.tokenTTL = body["ttl"]
		pocketidtest.WriteJSON(w, http.StatusCreated, map[string]string{"token": "one-time-token"})
	})
	return mux
}

func userTestScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	return scheme
}

func TestFindExistingUserAcrossPages(t *testing.T) {
	var pages []string
	api := pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("pagination[page]")
		pages = append(pages, page)
		if r.URL.Query().Get("search") != "bob" {
			t.Errorf("unexpected search: %s", r.URL.RawQuery)
		}
		switch page {
		case "1":
			pocketidtest.WriteJSON(w, http.StatusOK, map[string]any{"data": []any{pocketIDUser("other", "bobby", "")}, "pagination": map[string]int{"currentPage": 1, "totalPages": 3}})
		case "2":
			pocketidtest.WriteJSON(w, http.StatusOK, map[string]any{"data": []any{pocketIDUser("bob-id", "bob", "")}, "pagination": map[string]int{"currentPage": 2, "totalPages": 3}})
		default:
			http.Error(w, "unexpected page", http.StatusBadRequest)
		}
	}))
	found, err := (&Reconciler{}).FindExistingUser(t.Context(), api, "", "bob", "")
	if err != nil || found == nil || found.ID != "bob-id" || !slices.Equal(pages, []string{"1", "2"}) {
		t.Fatalf("found = %v, pages = %v, err = %v", found, pages, err)
	}
}

func TestFindExistingUser(t *testing.T) {
	bob := pocketIDUser("bob-id", "bob", "bob@gmail.com")
	tests := []struct {
		name                string
		users               []map[string]any
		getStatus           int
		id, username, email string
		wantID              string
		wantCalls           []string
		wantErr             bool
	}{
		{name: "no match searches username then email", username: "bob", email: "bob@gmail.com",
			wantCalls: []string{"list bob", "list bob@gmail.com"}},
		{name: "matches by username", users: []map[string]any{bob}, username: "bob", email: "other@example.com",
			wantID: "bob-id", wantCalls: []string{"list bob"}},
		{name: "matches by email", users: []map[string]any{pocketIDUser("bob-id", "robert", "bob@gmail.com")}, username: "bob", email: "bob@gmail.com",
			wantID: "bob-id", wantCalls: []string{"list bob", "list bob@gmail.com"}},
		{name: "picks the exact username among partial matches",
			users:    []map[string]any{pocketIDUser("other", "bobby", "x@example.com"), bob},
			username: "bob", wantID: "bob-id", wantCalls: []string{"list bob"}},
		{name: "skips an empty email", username: "bob", wantCalls: []string{"list bob"}},
		{name: "looks up a declared ID without listing", users: []map[string]any{bob}, id: "bob-id", username: "bob",
			wantID: "bob-id", wantCalls: []string{"get bob-id"}},
		// Falling back to the username would adopt a user with a different ID than the one declared.
		{name: "an unknown declared ID does not fall back to the username", users: []map[string]any{bob}, id: declaredUserID, username: "bob",
			wantCalls: []string{"get " + declaredUserID}},
		{name: "a failed ID lookup is an error", getStatus: http.StatusInternalServerError, id: declaredUserID,
			wantCalls: []string{"get " + declaredUserID}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeUsers{users: tt.users, getStatus: tt.getStatus}
			found, err := (&Reconciler{}).FindExistingUser(context.Background(), f.client(t), tt.id, tt.username, tt.email)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			gotID := ""
			if found != nil {
				gotID = found.ID
			}
			if gotID != tt.wantID {
				t.Errorf("found ID = %q, want %q", gotID, tt.wantID)
			}
			if !slices.Equal(f.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", f.calls, tt.wantCalls)
			}
		})
	}
}

func TestCreateOrAdoptUser(t *testing.T) {
	tests := []struct {
		name         string
		declaredID   string
		users        []map[string]any
		createStatus int
		managed      bool
		// emailVerified is the spec's, emailsVerified the instance's.
		emailVerified  *bool
		emailsVerified string
		wantVerified   bool
		wantID         string
		wantCalls      []string
	}{
		// Creating would be rejected as a duplicate primary key.
		{name: "adopts the user carrying the declared ID", declaredID: declaredUserID,
			users:  []map[string]any{pocketIDUser(declaredUserID, "renamed-alice", "")},
			wantID: declaredUserID, wantCalls: []string{"get " + declaredUserID}},
		{name: "creates with the declared ID when absent", declaredID: declaredUserID,
			wantID: declaredUserID, wantCalls: []string{"get " + declaredUserID, "config", "create"}},
		// The Pocket-ID UI also defaults a new user's emailVerified to the instance's setting.
		{name: "creates without an ID lookup when none is declared", emailsVerified: "true",
			wantVerified: true, wantID: "generated-id", wantCalls: []string{"config", "create"}},
		{name: "creates with the spec's emailVerified over the instance's", emailVerified: new(false), emailsVerified: "true",
			wantID: "generated-id", wantCalls: []string{"create"}},
		{name: "adopts by username when the create conflicts", createStatus: http.StatusConflict,
			users:  []map[string]any{pocketIDUser("existing-id", "alice", "alice@example.com")},
			wantID: "existing-id", wantCalls: []string{"config", "create", "list alice"}},
		{name: "refuses a user another resource manages", declaredID: declaredUserID, managed: true,
			users:     []map[string]any{pocketIDUser(declaredUserID, "renamed-alice", "")},
			wantCalls: []string{"get " + declaredUserID}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: "default"},
				Spec: pocketidinternalv1alpha1.PocketIDUserSpec{
					UserID:        tt.declaredID,
					Email:         pocketidinternalv1alpha1.StringValue{Value: "alice@example.com"},
					EmailVerified: tt.emailVerified,
				},
			}
			objs := []client.Object{user}
			if tt.managed {
				objs = append(objs, &pocketidinternalv1alpha1.PocketIDInstance{ObjectMeta: metav1.ObjectMeta{Name: "instance", Namespace: "default"}},
					&pocketidinternalv1alpha1.PocketIDUser{ObjectMeta: metav1.ObjectMeta{Name: "bob", Namespace: "other"},
						Status: pocketidinternalv1alpha1.PocketIDUserStatus{UserID: declaredUserID}})
			}
			fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(objs...).WithStatusSubresource(user).Build()
			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
			f := &fakeUsers{users: tt.users, createStatus: tt.createStatus, emailsVerified: tt.emailsVerified}
			requeue, err := r.createOrAdoptUser(context.Background(), user, f.client(t))
			if tt.managed {
				if !errors.Is(err, common.ErrAlreadyManaged) {
					t.Fatalf("createOrAdoptUser error = %v, want ErrAlreadyManaged", err)
				}
			} else if err != nil || !requeue {
				t.Fatalf("createOrAdoptUser = %v, %v; want a requeue", requeue, err)
			}
			if !slices.Equal(f.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", f.calls, tt.wantCalls)
			}
			if f.created != nil && f.created["id"] != nil != (tt.declaredID != "") {
				t.Errorf("create body id = %v, want present only when declared", f.created["id"])
			}
			if f.created != nil && f.created["emailVerified"] != tt.wantVerified {
				t.Errorf("create body emailVerified = %v, want %v", f.created["emailVerified"], tt.wantVerified)
			}

			latest := &pocketidinternalv1alpha1.PocketIDUser{}
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(user), latest); err != nil {
				t.Fatalf("get user: %v", err)
			}
			if latest.Status.UserID != tt.wantID {
				t.Errorf("status.userID = %q, want %q", latest.Status.UserID, tt.wantID)
			}
		})
	}
}

// A user gets one one-time login token, which lasts the login token TTL.
func TestCreateOneTimeToken(t *testing.T) {
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: "default"},
		Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "alice-id"},
	}
	fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(user).WithStatusSubresource(user).Build()
	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
	f := &fakeUsers{}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{ObjectMeta: metav1.ObjectMeta{Name: "instance", Namespace: "default"}}

	for range 2 {
		if err := r.createOneTimeToken(context.Background(), user, f.client(t), instance); err != nil {
			t.Fatalf("createOneTimeToken: %v", err)
		}
	}
	if !slices.Equal(f.calls, []string{"token alice-id"}) {
		t.Errorf("calls = %v, want one token request", f.calls)
	}
	if user.Status.OneTimeLoginToken == "" {
		t.Error("one-time login token not set")
	}
	// The TTL is in seconds.
	if f.tokenTTL != float64(DefaultLoginTokenExpiryMin*60) {
		t.Errorf("token ttl = %v, want %d", f.tokenTTL, DefaultLoginTokenExpiryMin*60)
	}
}
