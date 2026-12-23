package common

// DisabledFeatures are the features whose objects the operator must not access, since it may lack their RBAC.
type DisabledFeatures struct {
	// Workloads leaves only external instances supported, so the next three no longer matter.
	Workloads              bool
	PersistentVolumeClaims bool
	HTTPRoutes             bool
	PodDisruptionBudgets   bool
	// SecretsCreate leaves the operator only reading the Secrets that custom resources reference.
	SecretsCreate bool
}
