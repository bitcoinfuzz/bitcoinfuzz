# p521-exp

Thin public-API adapters over
[Davidson-Souza/p521-exp](https://github.com/Davidson-Souza/p521-exp), pinned to
`155bd1c10d5bc6cf402217fe081f4dc638a8f039`. The default 58-bit field backend is
compiled into the module with ASan and libFuzzer coverage. Context and scratch
storage are reused; module calls must remain single-threaded.

Requires Git, Clang with libFuzzer/ASan, GNU binutils, and make. The build fetches
its pinned checkout into `p521-exp/` and writes build output separately to
`build/`. An existing checkout at another revision is rejected, not reset.

```sh
make -C modules/p521 CC=clang CXX=clang++
```

Build bitcoinfuzz with `-DP521`; the runtime module selector is `P521`.
`CUSTOM_MUTATOR_P521_SIGNATURE` also uses this library's native signer to create
synthetic ECDSA verification inputs. No internal field/scalar APIs or upstream
composed reference implementations are copied into the adapter.

See [P-521 targets](../../RUNNING.md#p-521-targets) for the supported shared-API
subset, combined build, input formats, and corpus generation. The library is
experimental; these functional checks are not a security or side-channel audit.
