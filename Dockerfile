# syntax=docker/dockerfile:1.20
FROM ubuntu:24.04 AS base
# Optional Ubuntu mirror (e.g. http://azure.archive.ubuntu.com/ubuntu) that
# replaces archive.ubuntu.com and security.ubuntu.com. CI sets it because the
# default US servers have served index entries whose .debs 404.
ARG UBUNTU_MIRROR
RUN if [ -n "$UBUNTU_MIRROR" ]; then \
        sed -i -E "s#http://(archive|security)\.ubuntu\.com/ubuntu/?#${UBUNTU_MIRROR%/}/#" \
            /etc/apt/sources.list.d/ubuntu.sources; \
    fi
# llvm-symbolizer devs, python and sodium libs, jre, and node
RUN --mount=type=cache,target=/var/cache/apt,id=fuzz-apt-cache-base \
    --mount=type=cache,target=/var/lib/apt/lists,id=fuzz-apt-lists-base \
    apt-get update && apt-get install -y --no-install-recommends --no-install-suggests \
    libcurl4t64 \
    libllvm19 \
    libpython3-dev \
    libsodium-dev \
    nodejs \
    openjdk-21-jre-headless
FROM base AS builder
ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /build
RUN --mount=type=cache,target=/var/cache/apt,id=fuzz-apt-cache-builder \
    --mount=type=cache,target=/var/lib/apt/lists,id=fuzz-apt-lists-builder \
    apt-get update && apt-get install -y --no-install-recommends --no-install-suggests \
    autoconf \
    automake \
    clang-19 \
    cmake \
    curl \
    gcc \
    git \
    jq \
    libasan6 \
    libboost-all-dev \
    libc6-dev \
    libclang-rt-19-dev \
    libfuzzer-19-dev \
    libgcc-11-dev \
    libsqlite3-dev \
    libtool \
    llvm-19-dev \
    lowdown \
    make \
    nodejs \
    npm \
    openjdk-21-jdk-headless \
    patchelf \
    pkgconf \
    python3 \
    python3-dev \
    python3-pip \
    python3-venv \
    quickjs \
    libquickjs \
    rustup \
    unzip
# Install Go 1.25.10
RUN curl -sSfL https://go.dev/dl/go1.26.10.linux-$(dpkg --print-architecture).tar.gz | tar -C /usr/local -xz
ENV PATH="/usr/local/go/bin:$PATH"
# Keep Rust nightly scoped to the builder image instead of mutating a host toolchain.
RUN rustup set profile minimal && rustup default nightly
# btc-verified is built with Lake; each checkout pins its own Lean toolchain,
# which elan installs on first use.
RUN curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | \
    sh -s -- -y --no-modify-path --default-toolchain none
ENV PATH="/root/.elan/bin:$PATH"
# Install .NET SDK 10.0 using Microsoft's install script
# See https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-install-script
RUN curl -sSf -L -o dotnet-install.sh https://dot.net/v1/dotnet-install.sh && \
    chmod +x dotnet-install.sh && \
    ./dotnet-install.sh --channel 10.0 --install-dir /usr/local/share/dotnet && \
    rm dotnet-install.sh && \
    ln -vs /usr/local/share/dotnet/dotnet /usr/local/bin/dotnet && \
    dotnet --info
ENV PATH="/venv/bin:$PATH" \
    DOTNET_CLI_TELEMETRY_OPTOUT=1
# Install Python build tools
RUN --mount=type=cache,target=/root/.cache/pip,id=fuzz-pip \
    python3 -m venv /venv && \
    python3 -m ensurepip && \
    python3 -m pip install --upgrade pip && \
    python3 -m pip install mako setuptools 'cmake>=3.30'

# libbitcoin-system requires Boost >= 1.86; Ubuntu 24.04 ships 1.83.
# Build the required Boost components from source and install to /opt/boost-1.86.
RUN curl --fail --show-error --location \
        --retry 5 \
        --retry-all-errors \
        --retry-delay 2 \
        -o /tmp/boost.tar.gz \
        https://github.com/boostorg/boost/releases/download/boost-1.86.0/boost-1.86.0-cmake.tar.gz && \
    tar -tzf /tmp/boost.tar.gz >/dev/null && \
    tar -xzf /tmp/boost.tar.gz -C /tmp && \
    cd /tmp/boost-1.86.0 && \
    cmake -B build \
        -DCMAKE_C_COMPILER=/usr/bin/clang-19 \
        -DCMAKE_CXX_COMPILER=/usr/bin/clang++-19 \
        -DCMAKE_INSTALL_PREFIX=/opt/boost-1.86 \
        -DBUILD_SHARED_LIBS=OFF \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBOOST_INCLUDE_LIBRARIES="iostreams;program_options;thread;url;test;regex;filesystem;system;date_time;chrono;atomic;random;container;charconv;json" && \
    cmake --build build --parallel "$(nproc)" && \
    cmake --install build && \
    rm -rf /tmp/boost.tar.gz /tmp/boost-1.86.0
ENV BOOST_ROOT=/opt/boost-1.86

# Get the source
COPY . .
# Lastly envs
ENV CC=/usr/bin/clang-19 \
    CXX=/usr/bin/clang++-19 \
    LDFLAGS="-lsodium"
ARG CXXFLAGS
ARG BITCOINKERNEL_REF
ARG BITCOINKERNEL_VARIANT_REF
ARG BTC_VERIFIED_REF
# Also installs the packages of the selected Python modules into
# /python-packages, which the runner puts on PYTHONPATH.
RUN \
    --mount=type=cache,target=/root/.cache/go-build,id=fuzz-go-build \
    --mount=type=cache,target=/root/.cache/pip,id=fuzz-pip-build \
    --mount=type=cache,target=/root/.cargo/git,id=fuzz-cargo-git \
    --mount=type=cache,target=/root/.cargo/registry,id=fuzz-cargo-registry \
    --mount=type=cache,target=/root/.gradle,id=fuzz-gradle \
    --mount=type=cache,target=/root/.m2,id=fuzz-maven \
    --mount=type=cache,target=/root/.nuget/packages,id=fuzz-nuget-build \
    --mount=type=cache,target=/root/go/pkg/mod,id=fuzz-go-mod \
    --mount=type=cache,target=/root/.elan/toolchains,id=fuzz-elan-toolchains \
    --mount=type=cache,target=/root/.cache/mathlib,id=fuzz-mathlib \
    export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-$(dpkg --print-architecture) && \
    /build/scripts/auto_build.py && \
    mkdir -p /python-packages && \
    for module in pycoin pyhdwallet electrum pybitcoinkernel; do \
        case " $CXXFLAGS " in *" -D$(echo "$module" | tr a-z A-Z) "*) \
            python3 -m pip install --target /python-packages \
                -r "/build/modules/$module/requirements.txt";; \
        esac; \
    done

# The builder only compiles the modules named in CXXFLAGS, so the JS runner
# exists only when BLUEWALLET_SP was selected. COPY --from=builder of a path a
# build never produced aborts that build, so stage the payload through a
# directory that is always there and let the runner copy that instead.
FROM builder AS bluewalletsp-assets
RUN set -eu; \
    src=/build/modules/bluewalletsp/ts; \
    dst=/assets/modules/bluewalletsp/ts; \
    mkdir -p "$dst"; \
    if [ -d "$src/dist" ]; then \
        cp -r "$src/dist" "$dst/dist"; \
        mkdir -p "$dst/node_modules"; \
        cp -r "$src/node_modules/tiny-secp256k1" "$dst/node_modules/tiny-secp256k1"; \
    else \
        echo "bluewalletsp not built (no -DBLUEWALLET_SP); skipping its JS runtime"; \
    fi

FROM base AS runner
LABEL org.opencontainers.image.title="Bitcoin Fuzz"
LABEL org.opencontainers.image.description="Bitcoin fuzzing framework for security testing Bitcoin implementations"
LABEL org.opencontainers.image.source="https://github.com/bitcoinfuzz/bitcoinfuzz"
LABEL org.opencontainers.image.licenses="MIT"
WORKDIR /app
VOLUME ["/app/data"]
# FUZZ picks the target at runtime (see main.cpp); the build arg only bakes a
# default so `docker run` works without -e FUZZ. Data lives in a per-target
# subfolder of FUZZ_DATAROOT, resolved by the entrypoint, so a single image can
# run any target whose modules were linked in via CXXFLAGS.
ARG FUZZ
ENV FUZZ=${FUZZ} \
    FUZZ_DATAROOT=/app/data
COPY --from=builder --chmod=0755 /build/bitcoinfuzz .
# shared libs
COPY --from=builder \
    --parents \
    --exclude=**/gradle-wrapper.jar \
    --exclude=**/eclair_extracted/ \
    /build/modules/*/lib /
COPY --from=builder /build/*.so .
# Copy only the symbolizer to avoid bloating the base image
COPY --from=builder \
    /usr/lib/llvm-19/bin/llvm-symbolizer /usr/bin/llvm-symbolizer
ENV ASAN_SYMBOLIZER_PATH /usr/bin/llvm-symbolizer
# Comma-separated list of modules to load (empty = all modules)
ENV MODULES=""
# Python wrappers and the shared result type, kept at their build path where
# helpers/pybridge.cpp imports them from, and the packages they import
COPY --from=builder --parents \
    /build/modules/*/*_lib.py \
    /build/include/bitcoinfuzz/bfresult.py /
COPY --from=builder /python-packages /python-packages
ENV PYTHONPATH=/python-packages

# bluewalletsp runs its library on node. Only the transpiled runner and
# tiny-secp256k1 are needed: everything else is bundled, and tiny-secp256k1 is
# left external so it can find its .wasm alongside itself. The stage above
# leaves the tree empty when the module was not part of this build.
ENV BLUEWALLET_SP_RUNNER=/app/modules/bluewalletsp/ts/dist/index.js
COPY --from=bluewalletsp-assets /assets/ /app/
# Transform envs into cli params using the defaults (some sane defaults)
# from the website https://llvm.org/docs/LibFuzzer.html#options
# mkdir to init and make sure we have write permissions
#
# LIBFUZZ_DETECT_LEAKS drives both libFuzzer's -detect_leaks and ASan's
# atexit leak check, and defaults to off whenever -fork is on. The two are
# separate knobs: -detect_leaks=0 only disables libFuzzer's per-input leak
# attribution, so ASan would still run LSan at exit. Fork children exit every
# time slice, so a one-time library init allocation gets reported on every
# child exit; the parent counts each as a crash and saves an empty
# crash-da39a3ee... artifact (SHA1 of no input) that replays as a no-op.
# Without -fork the process never exits, so the check never fires. Hunt leaks
# in a dedicated LIBFUZZ_FORK=0 run; an explicit ASAN_OPTIONS still wins.
ENTRYPOINT if [ -z "${FUZZ}" ]; then \
    echo "FUZZ environment variable must be set" >&2; \
    exit 1; \
    fi \
    && FUZZ_DATADIR="${FUZZ_DATADIR:-${FUZZ_DATAROOT}/${FUZZ}}" \
    && mkdir -p $FUZZ_DATADIR/crash \
    $FUZZ_DATADIR/corpus \
    && LIBFUZZ_FORK_VALUE="${LIBFUZZ_FORK:-$(awk 'NR==1 { n=int($1/$2); if (n < 1) exit 1; print n }' /sys/fs/cgroup/cpu.max 2>/dev/null || nproc)}" \
    && if [ "${LIBFUZZ_FORK_VALUE}" = "0" ]; then LEAK_DEFAULT=1; else LEAK_DEFAULT=0; fi \
    && LIBFUZZ_DETECT_LEAKS_VALUE="${LIBFUZZ_DETECT_LEAKS:-${LEAK_DEFAULT}}" \
    && export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=${LIBFUZZ_DETECT_LEAKS_VALUE}}" \
    && exec /app/bitcoinfuzz \
    -artifact_prefix=${FUZZ_DATADIR}/crash/ \
    -merge_control_file=${FUZZ_DATADIR}/merge \
    \
    $( [ -n "${LIBFUZZ_SEED}" ] && echo "-seed=${LIBFUZZ_SEED}" ) \
    -runs=${LIBFUZZ_RUNS:--1} \
    -max_len=${LIBFUZZ_MAX_LEN:-10000} \
    -len_control=${LIBFUZZ_LEN_CONTROL:-100} \
    -timeout=${LIBFUZZ_TIMEOUT:-300} \
    -rss_limit_mb=${LIBFUZZ_RSS_LIMIT_MB:-1024} \
    -malloc_limit_mb=${LIBFUZZ_MALLOC_LIMIT_MB:-0} \
    -max_total_time=${LIBFUZZ_MAX_TOTAL_TIME:-0} \
    -merge=${LIBFUZZ_MERGE:-0} \
    $( [ -n "${LIBFUZZ_DICT}" ] && echo "-dict=${LIBFUZZ_DICT}" ) \
    $( [ -n "${LIBFUZZ_MINIMIZE_CRASH}" ] && echo "-minimize_crash=${LIBFUZZ_MINIMIZE_CRASH}" ) \
    -reload=${LIBFUZZ_RELOAD:-1} \
    -jobs=${LIBFUZZ_JOBS:-0} \
    -fork=${LIBFUZZ_FORK_VALUE} \
    $( [ -n "${LIBFUZZ_WORKERS}" ] && echo "-workers=${LIBFUZZ_WORKERS}" ) \
    -reduce_inputs=${LIBFUZZ_REDUCE_INPUTS:-1} \
    -print_pcs=${LIBFUZZ_PRINT_PCS:-0} \
    -print_final_stats=${LIBFUZZ_PRINT_FINAL_STATS:-1} \
    -detect_leaks=${LIBFUZZ_DETECT_LEAKS_VALUE} \
    -only_ascii=${LIBFUZZ_ONLY_ASCII:-0} \
    ${FUZZ_DATADIR}/corpus
