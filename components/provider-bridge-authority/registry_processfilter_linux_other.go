//go:build linux && !android && !amd64 && !arm64

package bridgeauthority

func processFilterArchitecture() (uint32, []uint32, bool) { return 0, nil, false }

func executionGoCloneExtraFlags() uint32 { return 0 }

func executionLegacyMetadataSyscalls() []uint32 { return nil }
