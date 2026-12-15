# Patched copy of github.com/Nik-U/pbc

Upstream: github.com/Nik-U/pbc v0.0.0-20181205041846-3e516ca0c5d6 (LGPL-3.0,
see COPYING and COPYING.LESSER).

Modification: `go run ./tools/keepalive third_party/pbc` inserted
`defer runtime.KeepAlive(x)` for the receiver and every pointer parameter of
each function that makes calls. Upstream frees C memory in finalizers but
never keeps its objects alive across cgo calls, so a garbage collection
during a C call could free an element that the C code was still reading
(observed as a SIGSEGV in `Params.String` under load). No other change.

Second modification (by hand): call sites of the form
`C.f(..., &big2mpz(i).i[0], ...)` passed the C pointer of a temporary Go
object that is unreachable during the call, so its finalizer could
`mpz_clear` the exponent while PBC was reading it (observed as honest group
elements sporadically failing the membership check). The temporaries are
now held in locals with `defer runtime.KeepAlive(...)` (element_arith.go,
element_io.go, generation.go).
