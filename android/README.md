# MOSAIC for Android (test version)

An Android app that runs the MOSAIC client on the phone and lets you browse `.mosaic` services and the web
through the public testnet. **Unaudited, no anonymity guarantee.** For testing only.

## How it works

```
Compose UI ──JNI──▶ crates/mosaic-mobile (libmosaic_mobile.so)
                     ├─ mosaic-net Client  ── mixnet (Sphinx, cover traffic) ──▶ testnet
                     ├─ SOCKS5 on 127.0.0.1:<random>
                     └─ mosaic-browser server on 127.0.0.1:<random>  ◀── in-app WebView (JS off)
```

- The client runs inside a foreground service with a notification. Stopping the service shuts down the whole
  native runtime, so all cover traffic stops at once.
- `mosaic-mobile` only uses the public APIs of the core crates; it does not change them. The built-in testnet
  authority list is the same file the CLI uses (`crates/mosaic-cli/src/network.rs`).
- The WebView only loads the local browser server's origin, with JavaScript, storage, file access, Safe Browsing
  and WebView metrics turned off. The browser server fetches pages through the mixnet and strips scripts.

## Trying it without testnet nodes

While the public testnet has too few nodes, the app says so (with the counts it found) instead of a generic error.
Pick **Demo on this phone** to run a small network (3 authorities, 23 nodes and a `.mosaic` demo site, the same
layout as `mosaic demo`) inside the app on 127.0.0.1, then **Open the .mosaic demo site**. If the page opens, the
whole path (client, mixes, service, browser) works on the phone. The same check runs on a computer with
`cargo test -p mosaic-mobile -- --ignored`.

## Data and battery

A connected client sends and receives cover traffic all the time: about **55 GB a day (≈2.3 GB an hour)**.
So by default the app

- connects only on networks without data charges (Wi-Fi), and disconnects if the phone switches to mobile data;
- disconnects as soon as you leave the app (turn on "Stay connected" to keep it running in the background);
- shows the data this app has used since connecting.

## Build

Needs the Android SDK (platform 35), the NDK, JDK 17, Rust with the Android targets, and `cargo-ndk`.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
cargo ndk -t arm64-v8a -t x86_64 --platform 26 -o android/app/src/main/jniLibs \
  build --release --locked -p mosaic-mobile
cd android && ./gradlew assembleDebug
# → android/app/build/outputs/apk/debug/app-debug.apk
```

CI builds the same debug APK on every change (`.github/workflows/android.yml`) and attaches it to the run as
`mosaic-android-debug`.

## Known limits (MVP)

- Android only. iOS needs a NetworkExtension and is a later step.
- The SOCKS5 port on 127.0.0.1 has no password, so other apps on the same phone could use it while you are
  connected (the same as the desktop client). The browser server is protected by a random URL token.
- Only the built-in public testnet or the in-app demo network. No custom authorities, endpoint files or hosting `.mosaic` services.
- If Android kills the app in the background, it does not restart by itself.
