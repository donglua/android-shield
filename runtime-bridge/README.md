# Runtime bridge

`com.shield.rt.VmpRuntime` is the Java side of the bridge contract
defined in `docs/shield-dex.md` section 6.1, with names shared by
all endpoints originating in `protocol/shld_spec.toml`. Generated
stubs dispatch to its ten typed native `exec*` entry points; the
static initializer loads `libshield.so` and calls
`nativeInit(ClassLoader)`, which caches the application class
loader and loads the `assets/shield.dat` payload. When the native
side cannot locate the payload in the base APK it calls back into
`readPayloadFallback()` for a class-loader resource stream.

Source layout:

```text
runtime-bridge/
└── src/main/java/com/shield/rt/VmpRuntime.java
```

Build the precompiled bridge DEX with
`scripts/build-bridge-dex.sh` (requires a JDK and the Android SDK
build-tools `d8`); the output is injected by `shield-cli protect`
as `classes{N+1}.dex` via `--bridge-dex`. The native library is
built by `scripts/build-native.sh`.
