package dev.vanlid.pqvolt.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.vanlid.pqvolt.hw.QrDecoder
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** What the camera is scanning for: a repo link (Add repo > Scan QR) or a machine QR (Approve by scan). */
enum class ScanPurpose { REPO, MACHINE }

val LocalScanPurpose = staticCompositionLocalOf { ScanPurpose.REPO }

/**
 * Scan QR: CameraX preview + ZXing core decoding, all on the device. The
 * CAMERA permission is asked for only here, after a rationale. Frames are
 * analysed in memory and never stored; the decoded text goes to onResult
 * once (it is parsed by Go ParseLink, never logged).
 */
@Composable
fun CameraQrScanner(onResult: (String) -> Unit, onCancel: () -> Unit) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    var denied by remember { mutableStateOf(false) }
    var cameraError by remember { mutableStateOf<String?>(null) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        denied = !ok
    }
    val machine = LocalScanPurpose.current == ScanPurpose.MACHINE
    val source = if (machine) "the device's machine QR (its pqvolt app, or `pqvolt machine show --qr`)" else "`pqvolt mobile link`"
    Column {
        Text(if (machine) "Scan machine QR" else "Scan QR", style = MaterialTheme.typography.titleLarge)
        when {
            cameraError != null -> Text("The camera could not start: $cameraError", Modifier.padding(vertical = 8.dp))
            granted -> {
                Text("Point the camera at the QR code from $source.", Modifier.padding(vertical = 8.dp))
                CameraPreview(onResult) { cameraError = it }
            }
            denied -> Text(
                "Camera access was denied, so pqvolt cannot scan. Allow it in Settings > Apps > pqvolt > Permissions, " +
                    if (machine) "or compare the machine code by eye instead." else "or type the repo URL and the token instead.",
                Modifier.padding(vertical = 8.dp),
            )
            else -> {
                Text(
                    "pqvolt uses the camera only to read the QR code shown by $source. " +
                        "Frames are decoded on the phone and never stored or sent anywhere.",
                    Modifier.padding(vertical = 8.dp),
                )
                Button(onClick = { launcher.launch(Manifest.permission.CAMERA) }) { Text("Allow camera") }
            }
        }
        TextButton(onClick = onCancel) { Text("Cancel") }
    }
}

@Composable
private fun CameraPreview(onResult: (String) -> Unit, onError: (String) -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val currentOnResult by rememberUpdatedState(onResult)
    val currentOnError by rememberUpdatedState(onError)
    val previewView = remember { PreviewView(context) }
    DisposableEffect(owner) {
        val main = ContextCompat.getMainExecutor(context)
        val analysisThread = Executors.newSingleThreadExecutor()
        val disposed = AtomicBoolean(false)
        val delivered = AtomicBoolean(false)
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener({
            if (disposed.get()) return@addListener
            try {
                val provider = future.get()
                val preview = Preview.Builder().build().also { it.setSurfaceProvider(previewView.surfaceProvider) }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                val decoder = QrDecoder()
                analysis.setAnalyzer(analysisThread) { image ->
                    val text = image.use { if (delivered.get()) null else decodeFrame(decoder, it) }
                    if (text != null && delivered.compareAndSet(false, true)) {
                        main.execute { if (!disposed.get()) currentOnResult(text) }
                    }
                }
                provider.unbindAll()
                provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (e: Exception) {
                currentOnError(e.message ?: e.javaClass.simpleName)
            }
        }, main)
        onDispose {
            disposed.set(true)
            if (future.isDone) runCatching { future.get().unbindAll() }
            analysisThread.shutdown()
        }
    }
    AndroidView(factory = { previewView }, modifier = Modifier.fillMaxWidth().aspectRatio(3f / 4f))
}

/** Copies the Y plane into a rowStride x height buffer (the last row may be short) and decodes it. */
private fun decodeFrame(decoder: QrDecoder, image: ImageProxy): String? {
    val plane = image.planes[0]
    val buf = plane.buffer.duplicate().apply { rewind() }
    val stride = plane.rowStride
    val data = ByteArray(stride * image.height)
    buf.get(data, 0, minOf(buf.remaining(), data.size))
    return decoder.decode(data, stride, image.width, image.height)
}
