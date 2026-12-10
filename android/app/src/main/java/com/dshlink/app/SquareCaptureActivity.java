package com.dshlink.app;

import android.util.DisplayMetrics;

import com.journeyapps.barcodescanner.CaptureActivity;
import com.journeyapps.barcodescanner.DecoratedBarcodeView;
import com.journeyapps.barcodescanner.Size;

/**
 * 使用正方形取景框的扫码界面。
 *
 * zxing-android-embedded 默认在横屏下按预览比例画一个很宽的矩形，
 * 这里把取景框尺寸固定为正方形，扫描区域居中，二维码更容易对准。
 */
public class SquareCaptureActivity extends CaptureActivity {
    @Override
    protected DecoratedBarcodeView initializeContent() {
        DecoratedBarcodeView view = super.initializeContent();
        DisplayMetrics metrics = new DisplayMetrics();
        getWindowManager().getDefaultDisplay().getMetrics(metrics);
        int shortSide = Math.min(metrics.widthPixels, metrics.heightPixels);
        int side = Math.max(240, Math.round(shortSide * 0.72f));
        view.getBarcodeView().setFramingRectSize(new Size(side, side));
        return view;
    }
}
