module imortal.local/provider-bridge-authority

go 1.26.0

require imortal.local/tee-channel v0.0.0

require (
 github.com/google/go-tpm v0.9.8 // indirect
 golang.org/x/sys v0.49.0 // indirect
)

replace imortal.local/tee-channel => ../tee-channel
