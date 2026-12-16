package dev.tryhush.app.ui

import android.util.Size
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.FlashOff
import androidx.compose.material.icons.rounded.FlashOn
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Composable
fun QrScannerView(
    onQrScanned: (String) -> Unit,
    onPasteManual: () -> Unit,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var torchOn by remember { mutableStateOf(false) }
    var cameraRef by remember { mutableStateOf<Camera?>(null) }
    val scannedOnce = remember { AtomicBoolean(false) }
    val executor = remember { Executors.newSingleThreadExecutor() }

    DisposableEffect(Unit) {
        onDispose {
            executor.shutdown()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val previewView = PreviewView(ctx).apply {
                    scaleType = PreviewView.ScaleType.FILL_CENTER
                }
                val providerFuture = ProcessCameraProvider.getInstance(ctx)
                providerFuture.addListener(
                    {
                        val provider = runCatching { providerFuture.get() }.getOrNull() ?: return@addListener
                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                        val resolutionSelector = ResolutionSelector.Builder()
                            .setResolutionStrategy(
                                ResolutionStrategy(
                                    Size(1280, 720),
                                    ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                                ),
                            )
                            .build()
                        val analysis = ImageAnalysis.Builder()
                            .setResolutionSelector(resolutionSelector)
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()

                        val reader = MultiFormatReader().apply {
                            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))
                        }
                        analysis.setAnalyzer(executor) { proxy ->
                            decodeQrFromProxy(proxy, reader)?.let { text ->
                                if (scannedOnce.compareAndSet(false, true)) {
                                    ContextCompat.getMainExecutor(ctx).execute {
                                        onQrScanned(text)
                                    }
                                }
                            }
                            proxy.close()
                        }

                        runCatching {
                            provider.unbindAll()
                            cameraRef = provider.bindToLifecycle(
                                lifecycleOwner,
                                CameraSelector.DEFAULT_BACK_CAMERA,
                                preview,
                                analysis,
                            )
                        }
                    },
                    ContextCompat.getMainExecutor(ctx),
                )
                previewView
            },
        )

        // Subtle emerald reticle frame
        Canvas(modifier = Modifier.fillMaxSize()) {
            val side = size.minDimension * 0.66f
            val left = (size.width - side) / 2f
            val top = (size.height - side) / 2f - 36f
            drawRoundRect(
                color = HushColors.Emerald,
                topLeft = Offset(left, top),
                size = androidx.compose.ui.geometry.Size(side, side),
                cornerRadius = CornerRadius(24.dp.toPx(), 24.dp.toPx()),
                style = Stroke(width = 3.dp.toPx()),
            )
        }

        // Top controls
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 48.dp, start = 16.dp, end = 16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(
                onClick = onClose,
                modifier = Modifier
                    .background(Color(0xAA080807), RoundedCornerShape(50))
                    .border(1.dp, HushColors.Border, RoundedCornerShape(50)),
            ) {
                Icon(Icons.Rounded.Close, contentDescription = "Close", tint = HushColors.Text)
            }

            Text(
                text = "Scan Hush QR",
                color = HushColors.Text,
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold,
            )

            IconButton(
                onClick = {
                    val next = !torchOn
                    torchOn = next
                    cameraRef?.cameraControl?.enableTorch(next)
                },
                modifier = Modifier
                    .background(Color(0xAA080807), RoundedCornerShape(50))
                    .border(1.dp, HushColors.Border, RoundedCornerShape(50)),
            ) {
                Icon(
                    if (torchOn) Icons.Rounded.FlashOn else Icons.Rounded.FlashOff,
                    contentDescription = "Flashlight",
                    tint = if (torchOn) HushColors.Emerald else HushColors.Text,
                )
            }
        }

        // Bottom instructions + manual paste fallback
        Column(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .background(Color(0xCC080807))
                .padding(horizontal = 24.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = "Point at the QR code from `hush devices pair --phone` or `hush ui → Devices → Add device`",
                color = HushColors.TextMuted,
                fontSize = 13.sp,
                textAlign = TextAlign.Center,
            )
            TextButton(
                onClick = onPasteManual,
                modifier = Modifier.padding(top = 8.dp),
            ) {
                Text("Or paste pairing link manually", color = HushColors.Emerald, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

private fun decodeQrFromProxy(proxy: ImageProxy, reader: MultiFormatReader): String? {
    val plane = proxy.planes.firstOrNull() ?: return null
    val buffer = plane.buffer
    val bytes = ByteArray(buffer.remaining())
    buffer.get(bytes)

    val rowStride = plane.rowStride
    val width = proxy.width
    val height = proxy.height

    val yData = if (rowStride == width) {
        bytes
    } else {
        val compact = ByteArray(width * height)
        for (row in 0 until height) {
            val srcPos = row * rowStride
            val len = minOf(width, bytes.size - srcPos)
            if (len > 0) System.arraycopy(bytes, srcPos, compact, row * width, len)
        }
        compact
    }

    return runCatching {
        val source = PlanarYUVLuminanceSource(yData, width, height, 0, 0, width, height, false)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.decodeWithState(bitmap).text
    }.getOrNull().also {
        reader.reset()
    }
}
