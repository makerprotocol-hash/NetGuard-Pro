package com.example

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Verifies that the installed test build uses the application ID configured for this project. */
@RunWith(AndroidJUnit4::class)
class ApplicationPackageInstrumentedTest {
  @Test
  fun applicationContextUsesConfiguredPackageId() {
    val appContext = InstrumentationRegistry.getInstrumentation().targetContext
    assertEquals(BuildConfig.APPLICATION_ID, appContext.packageName)
  }
}
