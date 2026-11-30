# Oracle and development container

`Dockerfile` is a Linux development image for the pinned Rust toolchain and the
frozen upstream REA oracle. It uses ordinary Dockerfile syntax and builds with
Docker, Podman, or Buildah. Node.js is included only so the original upstream
TypeScript tests can run as an oracle; it is not a `reaxide` runtime, crate
dependency, or child process used by the Rust application.

Use rootless Podman. The image is not a target-execution sandbox and must not be
used to run untrusted binaries. Do not pass host sockets, home directories, or
other mounts. Containerized target execution has a separate policy and is not
implemented by this development image.

Build the image and create persistent Cargo cache volumes:

```sh
podman build -f Dockerfile -t reaxide-dev:local .
podman volume create reaxide-cargo-registry
podman volume create reaxide-cargo-git
```

The local `upstream` branch is the oracle and is never fetched by these steps.
Extract it to ignored build output, then install the locked Node dependencies
inside the container. Network is enabled only for this dependency download:

```sh
mkdir -p target/upstream
git archive upstream | tar -x -C target/upstream
podman run --rm --userns=keep-id --security-opt=no-new-privileges --cap-drop=ALL \
  --network=slirp4netns \
  -v "$PWD/target/upstream:/oracle:Z" -w /oracle \
  reaxide-dev:local npm ci --ignore-scripts --no-audit --no-fund
```

After dependencies are installed, run the upstream binary-hardening parser tests
without network access:

```sh
podman run --rm --userns=keep-id --security-opt=no-new-privileges --cap-drop=ALL \
  --network=none -v "$PWD/target/upstream:/oracle:ro,Z" -w /oracle \
  reaxide-dev:local npm run test:run -- src/native/hardening/BinaryHardeningParsers.test.ts
```

For Rust checks, first populate the persistent Cargo cache with network access,
then run offline. The workspace is bind-mounted so build output remains in the
ignored `target/` directory:

```sh
podman run --rm --userns=keep-id --security-opt=no-new-privileges --cap-drop=ALL \
  --network=slirp4netns \
  -v reaxide-cargo-registry:/usr/local/cargo/registry \
  -v reaxide-cargo-git:/usr/local/cargo/git \
  -v "$PWD:/workspace:Z" -w /workspace reaxide-dev:local cargo fetch
podman run --rm --userns=keep-id --security-opt=no-new-privileges --cap-drop=ALL \
  --network=none \
  -v reaxide-cargo-registry:/usr/local/cargo/registry \
  -v reaxide-cargo-git:/usr/local/cargo/git \
  -v "$PWD:/workspace:Z" -w /workspace reaxide-dev:local cargo --offline xtask ci
```

For a focused Rust run, replace the final command with, for example,
`cargo --offline test -p rea-native`.
