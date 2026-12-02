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

// ClaimMapping releases one claim, sourced from a user field, a custom claim or a static value.
// +kubebuilder:validation:XValidation:rule="(has(self.accessToken) && self.accessToken) || (has(self.idToken) && self.idToken) || (has(self.userInfo) && self.userInfo)",message="at least one of accessToken, idToken or userInfo must be true"
// +kubebuilder:validation:XValidation:rule="self.claimName != '*' || self.sourceType == 'custom_claim'",message="claimName \"*\" requires sourceType custom_claim"
type ClaimMapping struct {
	// ClaimName is the claim's name in the tokens and userinfo.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	ClaimName string `json:"claimName"`

	// SourceType is where the claim's value comes from.
	// +kubebuilder:validation:Enum=user_field;custom_claim;static
	SourceType string `json:"sourceType"`

	// SourceValue is the user field (e.g. "email", "groups"), the custom claim key ("*" passes every custom claim through), or the static value.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	SourceValue string `json:"sourceValue"`

	// Scopes release the claim when the client requests any of them. Each is a built-in scope (openid, profile, email, groups, offline_access) or the key of a custom scope.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:MaxLength=128
	Scopes []string `json:"scopes"`

	// AccessToken includes the claim in access tokens.
	// +optional
	AccessToken bool `json:"accessToken,omitempty"`

	// IDToken includes the claim in ID tokens.
	// +optional
	IDToken bool `json:"idToken,omitempty"`

	// UserInfo includes the claim in the userinfo response.
	// +optional
	UserInfo bool `json:"userInfo,omitempty"`
}

// PocketIDClaimMappingPolicySpec defines the desired state of PocketIDClaimMappingPolicy
type PocketIDClaimMappingPolicySpec struct {
	// InstanceSelector selects the PocketIDInstance to reconcile against.
	// If omitted, the controller expects exactly one instance in the cluster.
	// +optional
	InstanceSelector *metav1.LabelSelector `json:"instanceSelector,omitempty"`

	// Name of the policy in Pocket ID. If omitted, defaults to metadata.name of the PocketIDClaimMappingPolicy resource.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +optional
	Name string `json:"name,omitempty"`

	// IsDefault makes this the policy of every client without one of its own. At most one policy per instance may set it; when none does, the built-in policy is the default.
	// +optional
	IsDefault bool `json:"isDefault,omitempty"`

	// InheritBuiltIn also releases the built-in policy's claims, Pocket ID's standard OIDC claims. A mapping in claimMappings replaces the built-in one with the same claimName. The built-in mappings are re-read on every reconcile, so they follow Pocket ID upgrades.
	// +optional
	InheritBuiltIn bool `json:"inheritBuiltIn,omitempty"`

	// ClaimMappings are the claims the policy releases. The operator owns the full list: mappings added outside the operator are removed.
	// +listType=map
	// +listMapKey=claimName
	// +optional
	ClaimMappings []ClaimMapping `json:"claimMappings,omitempty"`
}

// PocketIDClaimMappingPolicyStatus defines the observed state of PocketIDClaimMappingPolicy.
type PocketIDClaimMappingPolicyStatus struct {
	// InstanceUID identifies the PocketIDInstance that owns the remote identity.
	// +optional
	InstanceUID string `json:"instanceUID,omitempty"`

	// PolicyID is the ID assigned by Pocket-ID.
	// +optional
	PolicyID string `json:"policyID,omitempty"`

	// Name is the resolved name from Pocket-ID.
	// +optional
	Name string `json:"name,omitempty"`

	// IsDefault reports whether the policy is the instance's default.
	// +optional
	IsDefault bool `json:"isDefault"`

	// CreatedAt is the creation timestamp from Pocket-ID.
	// +optional
	CreatedAt string `json:"createdAt,omitempty"`

	// Conditions represent the current state of the PocketIDClaimMappingPolicy resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=pidpolicy
// +kubebuilder:printcolumn:name="Policy Name",type=string,JSONPath=`.status.name`
// +kubebuilder:printcolumn:name="Default",type=boolean,JSONPath=`.status.isDefault`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// PocketIDClaimMappingPolicy is the Schema for the pocketidclaimmappingpolicies API
type PocketIDClaimMappingPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of PocketIDClaimMappingPolicy
	// +optional
	Spec PocketIDClaimMappingPolicySpec `json:"spec,omitempty"`

	// status defines the observed state of PocketIDClaimMappingPolicy
	// +optional
	Status PocketIDClaimMappingPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// PocketIDClaimMappingPolicyList contains a list of PocketIDClaimMappingPolicy
type PocketIDClaimMappingPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []PocketIDClaimMappingPolicy `json:"items"`
}
