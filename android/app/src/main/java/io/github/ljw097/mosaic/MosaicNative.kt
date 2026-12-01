package io.github.ljw097.mosaic

/** JNI bridge to crates/mosaic-mobile (libmosaic_mobile.so). */
object MosaicNative {
    init {
        System.loadLibrary("mosaic_mobile")
    }

    /**
     * Starts connecting in the background. Returns "" on success, otherwise an error message.
     * mode: "testnet" (public testnet) or "demo" (a small network inside this app, loopback only).
     */
    external fun start(profile: String, lang: String, mode: String): String

    /** Disconnects. All client tasks, cover traffic included, stop. */
    external fun stop()

    /** Status as a JSON object string (see session::status in the Rust crate). */
    external fun status(): String
}
