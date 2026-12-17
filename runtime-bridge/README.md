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

`com.shield.rt.StubAppComponentFactory` (API 28+) and
`com.shield.rt.StubApplication` (API 24–27 fallback) form the
default dual-entry standalone shell when `dexEncrypt` is enabled:
`shield-cli protect` extracts all `classes*.dex` (including
`classes.dex`) into `assets/shield.dat`, ships this bridge as
the sole `classes.dex`, and rewrites `appComponentFactory` and
`application@name` in `AndroidManifest.xml` (preserving the
original names in `<meta-data>`). `NativeBridge` invokes
`libshield.so` to decrypt and mount the extracted DEX files via
`InMemoryDexClassLoader` (API 26 `(ByteBuffer, ClassLoader)` per buffer,
API 27–28 `(ByteBuffer[], ClassLoader)`, API 29+ `(ByteBuffer[], String, ClassLoader)`)
or `PathClassLoader` /
`DexClassLoader` (API 24–25). `com.shield.rt.ShieldProvider` is
retained only for deprecated `--dex-entry-mode provider` opt-in.

Source layout:

```text
runtime-bridge/
└── src/main/java/com/shield/rt/
    ├── InMemoryDexLoaderHelper.java
    ├── NativeBridge.java
    ├── StubAppComponentFactory.java
    ├── StubApplication.java
    ├── VmpRuntime.java
    └── ShieldProvider.java   # deprecated legacy provider entry
```

Build the precompiled bridge DEX with
`scripts/build-bridge-dex.sh` (requires a JDK and the Android SDK
build-tools `d8`); the output is injected by `shield-cli protect`
as `classes{N+1}.dex` via `--bridge-dex` (as `classes2.dex`
when DEX extraction removed the secondary DEX files). The native library is
built by `scripts/build-native.sh`.
