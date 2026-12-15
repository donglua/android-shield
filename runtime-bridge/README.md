# Runtime bridge

`com.shield.rt.VmpRuntime` is the Java side of the bridge contract
defined in `docs/shield-dex.md` section 6.1, with names shared by
all endpoints originating in `protocol/shld_spec.toml`. Generated
stubs dispatch to its nine unboxed native `exec*` entry points
(three parameter tiers by three return channels; scalar arguments
travel as raw `long` bit patterns, with no boxing allocation on
the register tiers); the
static initializer loads `libshield.so` and calls
`nativeInit(ClassLoader)`, which caches the application class
loader and loads the `assets/shield.dat` payload. When the native
side cannot locate the payload in the base APK it calls back into
`readPayloadFallback()` for a class-loader resource stream.

`com.shield.rt.ShieldProvider` is the DEX-extraction entry
point: when `dexEncrypt` is enabled, `shield-cli protect`
declares it in the binary manifest with the highest
`initOrder`, and its `onCreate` decrypts the extracted
secondary DEX files in native code and merges them into the
application class loader (in-memory on API 26+, private code
cache files on API 24/25) before other providers and
`Application.onCreate` run. Without DEX extraction it is never
declared and stays inert.

Source layout:

```text
runtime-bridge/
└── src/main/java/com/shield/rt/
    ├── VmpRuntime.java
    └── ShieldProvider.java
```

Build the precompiled bridge DEX with
`scripts/build-bridge-dex.sh` (requires a JDK and the Android SDK
build-tools `d8`); the output is injected by `shield-cli protect`
as `classes{N+1}.dex` via `--bridge-dex` (as `classes2.dex`
when DEX extraction removed the secondary DEX files). The native library is
built by `scripts/build-native.sh`.
