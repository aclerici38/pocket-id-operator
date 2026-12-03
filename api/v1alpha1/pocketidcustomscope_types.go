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

// PocketIDCustomScopeSpec defines the desired state of PocketIDCustomScope
// +kubebuilder:validation:XValidation:rule="self.key == oldSelf.key",message="key is immutable"
type PocketIDCustomScopeSpec struct {
	// InstanceSelector selects the PocketIDInstance to reconcile against.
	// If omitted, the controller expects exactly one instance in the cluster.
	// +optional
	InstanceSelector *metav1.LabelSelector `json:"instanceSelector,omitempty"`

	// Key is the scope clients request, e.g. "read:orders". It is the permanent identifier used to adopt an existing scope and is immutable once set.
	// It must be a valid RFC 6749 scope token, and may not be a scope Pocket ID reserves or an API permission's key.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[\x21\x23-\x5B\x5D-\x7E]+$`
	Key string `json:"key"`

	// Name is the scope's display name. If omitted, defaults to metadata.name of the PocketIDCustomScope resource.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +optional
	Name string `json:"name,omitempty"`

	// Description explains what the scope releases, and is shown on the consent screen.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1000
	Description string `json:"description"`

	// Icon is the name of the icon shown next to the scope on the consent screen.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Icon string `json:"icon,omitempty"`
}

// PocketIDCustomScopeStatus defines the observed state of PocketIDCustomScope.
type PocketIDCustomScopeStatus struct {
	// ScopeID is the ID assigned by Pocket-ID.
	// +optional
	ScopeID string `json:"scopeID,omitempty"`

	// Name is the resolved name from Pocket-ID.
	// +optional
	Name string `json:"name,omitempty"`

	// CreatedAt is the creation timestamp from Pocket-ID.
	// +optional
	CreatedAt string `json:"createdAt,omitempty"`

	// Conditions represent the current state of the PocketIDCustomScope resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=pidscope
// +kubebuilder:printcolumn:name="Key",type=string,JSONPath=`.spec.key`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// PocketIDCustomScope is the Schema for the pocketidcustomscopes API
type PocketIDCustomScope struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of PocketIDCustomScope
	// +optional
	Spec PocketIDCustomScopeSpec `json:"spec,omitempty"`

	// status defines the observed state of PocketIDCustomScope
	// +optional
	Status PocketIDCustomScopeStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// PocketIDCustomScopeList contains a list of PocketIDCustomScope
type PocketIDCustomScopeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []PocketIDCustomScope `json:"items"`
}
