package teechannel

// NativeWorkerBootstrap is validated public launch metadata, NOT attestation,
// an admission receipt or authority to open stores, accept secrets or sign.
// Every handoff still requires the independent NativeWorkerAuthority checks.
type NativeWorkerBootstrap struct {
	Protocol   string `json:"protocol"`
	NativePID  int32  `json:"native_pid"`
	NativeUID  uint32 `json:"native_uid"`
	WorkerPID  int32  `json:"worker_pid"`
	WorkerUID  uint32 `json:"worker_uid"`
	CreatorPID int32  `json:"creator_pid"`
	CreatorUID uint32 `json:"creator_uid"`
	GrantRef   string `json:"grant_ref"`
	InfoDigest string `json:"info_digest"`
}
