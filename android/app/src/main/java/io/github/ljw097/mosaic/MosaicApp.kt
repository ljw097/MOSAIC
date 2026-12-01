package io.github.ljw097.mosaic

import android.app.Application
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.ProcessLifecycleOwner

class MosaicApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Unless the user chose "stay connected", disconnect as soon as no screen of this app is visible.
        ProcessLifecycleOwner.get().lifecycle.addObserver(LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && !Prefs(this).background && MosaicService.running) {
                MosaicService.stop(this)
            }
        })
    }
}
