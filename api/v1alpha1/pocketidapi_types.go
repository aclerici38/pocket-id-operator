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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// APIPermission defines a single scoped permission offered by an API.
type APIPermission struct {
	// Key is the permission identifier requested as a token scope, e.g. "read:orders".
	// It must be a valid RFC 6749 scope token: printable ASCII with no space, double quote, or backslash. Reserved OIDC scope/claim names are rejected.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[\x21\x23-\x5B\x5D-\x7E]+$`
	Key string `json:"key"`

	// Name is a human-friendly label for the permission.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=50
	Name string `json:"name"`

	// Description optionally explains what the permission grants.
	// +kubebuilder:validation:MaxLength=200
	// +optional
	Description string `json:"description,omitempty"`

	// Icon is the name of the icon shown next to the permission on the consent screen.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Icon string `json:"icon,omitempty"`

	// CIMDAccess lets clients registered through a Client ID Metadata Document request this permission.
	// +optional
	CIMDAccess bool `json:"cimdAccess,omitempty"`
}

// APITokenExchange selects a Pocket-ID client, either by the PocketIDOIDCClient that manages it or, for clients managed outside this cluster, by its name or ID in Pocket-ID.
// +kubebuilder:validation:XValidation:rule="[has(self.clientRef), has(self.clientName), has(self.clientID)].exists_one(x, x)",message="exactly one of clientRef, clientName, or clientID must be set"
type APITokenExchange struct {
	// ClientRef references a PocketIDOIDCClient custom resource.
	// +optional
	ClientRef *NamespacedOIDCClientReference `json:"clientRef,omitempty"`

	// ClientName is the name of an existing client in Pocket-ID, for clients not managed by a PocketIDOIDCClient in this cluster. It must match exactly one client. Client ID Metadata Document clients are ignored.
	// +kubebuilder:validation:MinLength=1
	// +optional
	ClientName string `json:"clientName,omitempty"`

	// ClientID is the ID of an existing client in Pocket-ID, for clients not managed by a PocketIDOIDCClient in this cluster.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +optional
	ClientID string `json:"clientID,omitempty"`
}

// PocketIDAPISpec defines the desired state of PocketIDAPI
// +kubebuilder:validation:XValidation:rule="self.resource == oldSelf.resource",message="resource is immutable"
type PocketIDAPISpec struct {
	// InstanceSelector selects the PocketIDInstance to reconcile against.
	// If omitted, the controller expects exactly one instance in the cluster.
	// +optional
	InstanceSelector *metav1.LabelSelector `json:"instanceSelector,omitempty"`

	// Name of the API to create in Pocket ID. If omitted, defaults to metadata.name of the API resource.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=50
	// +optional
	Name string `json:"name,omitempty"`

	// Resource is the audience identifier for tokens issued against this API (typically a URI). It is the permanent identifier used to adopt an existing API and is immutable once set.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=350
	Resource string `json:"resource"`

	// Permissions are the scoped permissions offered by this API.
	// +listType=map
	// +listMapKey=key
	// +kubebuilder:validation:MaxItems=100
	// +optional
	Permissions []APIPermission `json:"permissions,omitempty"`

	// CIMDAccess grants every client registered through an OAuth Client ID Metadata Document access to this API.
	// See the documentation for a more in-depth breakdown of the configuration https://pocket-id-operator.pages.dev/guides/pocketidapi/#granting-metadata-document-clients
	// +optional
	CIMDAccess *bool `json:"cimdAccess,omitempty"`

	// Algorithm that signs access tokens for this API, for example RS256, PS256, ES256, ES384, ML-DSA-65, or ML-DSA-87. When unset, the instance's default key signs them.
	// +optional
	AccessTokenSigningAlg string `json:"accessTokenSigningAlg,omitempty"`

	// TokenExchange selects the client this API uses for OAuth token exchange (RFC 8693, Pocket ID 3.6+).
	// The client can exchange access tokens issued for this API for tokens to any API it has delegated access to. It must be confidential.
	// +optional
	TokenExchange *APITokenExchange `json:"tokenExchange,omitempty"`
}

// ObservedAPIPermission is a permission resolved from Pocket-ID, including its ID.
type ObservedAPIPermission struct {
	// ID is the Pocket-ID identifier for the permission.
	ID string `json:"id"`

	// Key is the permission identifier requested as a token scope.
	Key string `json:"key"`

	// Name is the human-friendly label from Pocket-ID.
	// +optional
	Name string `json:"name,omitempty"`

	// CIMDAccess reports whether CIMD clients may request this permission.
	// +optional
	CIMDAccess bool `json:"cimdAccess"`
}

// PocketIDAPIStatus defines the observed state of PocketIDAPI.
type PocketIDAPIStatus struct {
	// APIID is the ID assigned by Pocket-ID.
	// +optional
	APIID string `json:"apiID,omitempty"`

	// Name is the resolved name from Pocket-ID.
	// +optional
	Name string `json:"name,omitempty"`

	// Resource is the resolved audience identifier from Pocket-ID.
	// +optional
	Resource string `json:"resource,omitempty"`

	// CreatedAt is the creation timestamp from Pocket-ID.
	// +optional
	CreatedAt string `json:"createdAt,omitempty"`

	// CIMDAccess reports whether CIMD clients may reach this API.
	// +optional
	CIMDAccess bool `json:"cimdAccess"`

	// Permissions are the permissions resolved from Pocket-ID, including their IDs.
	// This is the lookup table PocketIDOIDCClients use to resolve permission keys.
	// +listType=map
	// +listMapKey=key
	// +optional
	Permissions []ObservedAPIPermission `json:"permissions,omitempty"`

	// Conditions represent the current state of the PocketIDAPI resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=pidapi
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// PocketIDAPI is the Schema for the pocketidapis API
type PocketIDAPI struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of PocketIDAPI
	// +optional
	Spec PocketIDAPISpec `json:"spec,omitempty"`

	// status defines the observed state of PocketIDAPI
	// +optional
	Status PocketIDAPIStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// PocketIDAPIList contains a list of PocketIDAPI
type PocketIDAPIList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []PocketIDAPI `json:"items"`
}
