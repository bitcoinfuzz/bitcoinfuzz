# p521-exp

Build integration for
[Davidson-Souza/p521-exp](https://github.com/Davidson-Souza/p521-exp), pinned to
`155bd1c10d5bc6cf402217fe081f4dc638a8f039`. The default 58-bit field backend is
compiled with ASan and libFuzzer coverage.

Requires Git, Clang with libFuzzer/ASan, GNU binutils, and make. The build fetches
its pinned checkout into `p521-exp/` and writes build output separately to
`build/`. An existing checkout at another revision is rejected, not reset.

```sh
make -C modules/p521 CC=clang CXX=clang++
```

Build bitcoinfuzz with `-DP521`; the runtime module selector is `P521`.
