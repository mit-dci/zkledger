module opera-sim

go 1.23

toolchain go1.24.7

require (
	github.com/Nik-U/pbc v0.0.0-20181205041846-3e516ca0c5d6
	github.com/gtank/ristretto255 v0.2.0
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	operabench v0.0.0-00010101000000-000000000000
)

replace operabench => ../harness

replace github.com/Nik-U/pbc => ./third_party/pbc
