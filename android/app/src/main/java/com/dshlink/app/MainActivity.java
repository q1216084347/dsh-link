package com.dshlink.app;

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.os.Build;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.LinearLayout;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.zxing.integration.android.IntentIntegrator;
import com.google.zxing.integration.android.IntentResult;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class MainActivity extends AppCompatActivity {
    private static final String CHANNEL_ID = "dsh-link";
    private static final int REQ_CAMERA = 1001;
    private static final String SECURE_PREFS = "dsh_link_secure";
    private static final String CONNECTIONS_KEY = "connections";
    private static final String KEY_ALIAS = "dsh_link_connections_key";
    private WebView webView;
    private SharedPreferences securePrefs;
    // 应用总是从本地首页启动；页面切换时由 onPageStarted 更新。
    // JavaBridge 线程会读取它，必须用 volatile 保证可见性。
    private volatile boolean localPage = true;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        securePrefs = getSharedPreferences(SECURE_PREFS, MODE_PRIVATE);

        // Android 15 强制 edge-to-edge，系统栏图标会画在窗口顶部。
        // 用原生占位条占据真实状态栏/导航栏高度，WebView 永远从占位条下方开始，
        // 避免某些厂商 ROM 忽略 WebView padding 导致图标压住页头。
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        getWindow().setStatusBarColor(Color.TRANSPARENT);
        getWindow().setNavigationBarColor(Color.TRANSPARENT);
        WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView())
                .setAppearanceLightStatusBars(true);
        WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView())
                .setAppearanceLightNavigationBars(true);

        int bg = Color.parseColor("#F5F7FC");
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(bg);
        View topSpacer = new View(this);
        topSpacer.setBackgroundColor(bg);
        topSpacer.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0));
        webView = new WebView(this);
        webView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        View bottomSpacer = new View(this);
        bottomSpacer.setBackgroundColor(bg);
        bottomSpacer.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0));
        root.addView(topSpacer);
        root.addView(webView);
        root.addView(bottomSpacer);
        setContentView(root);

        ViewCompat.setOnApplyWindowInsetsListener(root, (v, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            applySpacer(topSpacer, bars.top);
            applySpacer(bottomSpacer, bars.bottom);
            return insets;
        });
        ViewCompat.requestApplyInsets(root);

        configureWebView();
        requestPermissionsIfNeeded();
        webView.loadUrl(HOME_URL);
    }

    private void applySpacer(View spacer, int height) {
        ViewGroup.LayoutParams lp = spacer.getLayoutParams();
        if (lp.height != height) {
            lp.height = height;
            spacer.setLayoutParams(lp);
        }
    }

    private void configureWebView() {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        // 本地页面只用 CORS 白名单访问网关；不给 file:// JS 跨源读任意文件的权限。
        s.setAllowUniversalAccessFromFileURLs(false);
        s.setAllowFileAccessFromFileURLs(false);
        // 隧道地址是 HTTPS，绝不允许加载 HTTP 子资源，避免中间人注入。
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setUserAgentString(s.getUserAgentString() + " DshLink/0.1");

        // 桥在页面加载前注入；每个方法运行时再校验当前页面来源。
        // 远程 DSH Web / 外链 / XSS 都拿不到桥能力，但本地首页仍可正常调用。
        webView.addJavascriptInterface(new JsBridge(), "DshNative");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                localPage = isLocalAsset(url);
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                Uri uri = Uri.parse(url);
                if ("http".equals(uri.getScheme()) || "https".equals(uri.getScheme())) {
                    return false; // 留在 WebView 内，保证会话连续
                }
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, uri));
                } catch (Exception ignored) { }
                return true;
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                // 扫码走的是原生 IntentIntegrator，WebView 内不需要摄像头/麦克风。
                // 逐项校验资源，并且只接受本地页面发起的请求，避免远程页面无交互拿权限。
                String origin = "";
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP && request.getOrigin() != null) {
                    origin = request.getOrigin().toString();
                }
                boolean granted = isLocalAsset(origin);
                for (String resource : request.getResources()) {
                    if (!PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(resource)) {
                        granted = false;
                    }
                }
                if (granted) request.grant(request.getResources()); else request.deny();
            }
        });
    }

    private static boolean isLocalAsset(String url) {
        return url != null && url.startsWith("file:///android_asset/");
    }

    private boolean isActive() {
        return webView != null && !isFinishing() && !isDestroyed();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 从扫码/系统权限弹窗返回后，部分 ROM 上 WebView 会失去焦点，
        // 页面看着正常但触摸事件不进 DOM。显式恢复焦点和定时器。
        if (webView != null) {
            webView.resumeTimers();
            webView.setClickable(true);
            webView.setFocusable(true);
            webView.setFocusableInTouchMode(true);
            webView.requestFocus(View.FOCUS_FORWARD);
        }
    }

    /** 配对信息（含访问密码）用 Android Keystore 中的 AES-GCM 密钥加密后保存。 */
    private SecretKey connectionsKey() throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        try {
            store.load(null);
        } catch (java.io.IOException e) {
            throw new GeneralSecurityException(e);
        }
        if (!store.containsAlias(KEY_ALIAS)) {
            KeyGenerator generator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            generator.generateKey();
        }
        return (SecretKey) store.getKey(KEY_ALIAS, null);
    }

    private String encryptConnections(String plain) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, connectionsKey());
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(iv, Base64.NO_WRAP) + "."
                + Base64.encodeToString(encrypted, Base64.NO_WRAP);
    }

    private String decryptConnections(String stored) throws GeneralSecurityException {
        String[] parts = stored.split("\\.", 2);
        if (parts.length != 2) throw new GeneralSecurityException("invalid payload");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, connectionsKey(),
                new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
        return new String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)),
                StandardCharsets.UTF_8);
    }

    private String readConnections() {
        try {
            String stored = securePrefs.getString(CONNECTIONS_KEY, null);
            return stored == null ? "[]" : decryptConnections(stored);
        } catch (Exception e) {
            return "[]";
        }
    }

    private void writeConnections(String json) {
        try {
            new JSONArray(json); // 拒绝非数组内容，避免桥把任意字符串写进存储。
            securePrefs.edit().putString(CONNECTIONS_KEY, encryptConnections(json)).apply();
        } catch (Exception ignored) {
        }
    }

    /** 只有本地首页能调用 DshNative；远程页面/外链调用直接拒绝。 */
    private boolean callerIsLocal() {
        return isActive() && localPage;
    }

    private void requestPermissionsIfNeeded() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                != PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(this, new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
        }
        if (Build.VERSION.SDK_INT >= 33 &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(this,
                    new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1002);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent intent) {
        super.onActivityResult(requestCode, resultCode, intent);
        IntentResult result = IntentIntegrator.parseActivityResult(requestCode, resultCode, intent);
        if (result != null && result.getContents() != null && isActive()) {
            try {
                String json = JSONObject.quote(result.getContents());
                webView.evaluateJavascript(
                        "window.dshLinkScanned && window.dshLinkScanned(" + json + ")", null);
            } catch (Exception e) {
                Toast.makeText(this, "二维码解析失败", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private static final String HOME_URL = "file:///android_asset/app/index.html";

    private static boolean isRemoteUrl(String url) {
        return url != null && (url.startsWith("http://") || url.startsWith("https://"));
    }

    @Override
    public void onBackPressed() {
        // 从远程 DSH 页返回时不要依赖 WebView 的 goBack()：前进/后退栈里残留的
        // 旧页面可能带着失效的 dsh-auth cookie，再次打开就会命中上游 401。
        // 直接重建首页并清掉历史，让每次连接都是干净导航。
        if (isRemoteUrl(webView.getUrl())) {
            webView.loadUrl(HOME_URL);
            webView.clearHistory();
            webView.clearCache(true);
            return;
        }
        if (webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    public class JsBridge {
        /** 读取加密保存的配对列表；只有本地首页可以调用。 */
        @JavascriptInterface
        public String getConnections() {
            return callerIsLocal() ? readConnections() : "[]";
        }

        /** 写入配对列表；密码以 Keystore 密钥加密，不落明文 localStorage。 */
        @JavascriptInterface
        public void saveConnections(String json) {
            if (!callerIsLocal() || json == null || json.length() > 64 * 1024) return;
            writeConnections(json);
        }

        /**
         * 用密码换取网关会话 cookie，再让 WebView 打开干净地址。
         * 密码只出现在 POST 表单里，不进入地址栏、二维码或历史记录。
         */
        @JavascriptInterface
        public void openRemote(final String host, final String pin) {
            if (!callerIsLocal() || host == null || host.isEmpty()) return;
            Uri target = Uri.parse(host);
            if (!"http".equals(target.getScheme()) && !"https".equals(target.getScheme())) return;
            new Thread(() -> {
                int code = -1;
                String cookie = null;
                String failure = "";
                try {
                    String base = host.endsWith("/") ? host.substring(0, host.length() - 1) : host;
                    HttpURLConnection conn = (HttpURLConnection) new URL(base + "/dsh-link-login").openConnection();
                    conn.setRequestMethod("POST");
                    conn.setInstanceFollowRedirects(false);
                    conn.setDoOutput(true);
                    conn.setConnectTimeout(8000);
                    conn.setReadTimeout(8000);
                    conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                    byte[] body = ("token=" + URLEncoder.encode(pin == null ? "" : pin, "UTF-8"))
                            .getBytes("UTF-8");
                    conn.setRequestProperty("Content-Length", String.valueOf(body.length));
                    OutputStream out = conn.getOutputStream();
                    out.write(body);
                    out.flush();
                    out.close();
                    code = conn.getResponseCode();
                    cookie = conn.getHeaderField("Set-Cookie");
                    conn.disconnect();
                } catch (Exception e) {
                    failure = "连接失败：" + e.getMessage();
                }
                final int responseCode = code;
                final String responseCookie = cookie;
                final String networkFailure = failure;

                // WebView 与 CookieManager 必须在 UI 线程调用。
                runOnUiThread(() -> {
                    // 网络请求最长 16 秒，期间 Activity 可能已销毁/旋转，不能再碰 WebView。
                    if (!isActive()) return;
                    String notice = networkFailure;
                    if (notice.isEmpty() && responseCookie != null
                            && responseCookie.contains("dsh_link_session=")) {
                        try {
                            String base = host.endsWith("/") ? host.substring(0, host.length() - 1) : host;
                            CookieManager cm = CookieManager.getInstance();
                            cm.setAcceptCookie(true);
                            // 会话 cookie 由原生显式写入第一方域名，不需要第三方 Cookie。
                            if (Build.VERSION.SDK_INT >= 21) cm.setAcceptThirdPartyCookies(webView, false);
                            // 清掉该主机下所有旧 cookie（含上游 dsh-auth-*）。
                            // 回退再进入时如果残留旧的上游认证 cookie，会让登录回跳
                            // 偶发命中 dsh web authentication required。
                            String oldCookies = cm.getCookie(base);
                            if (oldCookies != null) {
                                for (String part : oldCookies.split(";")) {
                                    String name = part.split("=", 2)[0].trim();
                                    if (!name.isEmpty()) {
                                        cm.setCookie(base, name + "=; Max-Age=0; Path=/");
                                    }
                                }
                            }
                            cm.setCookie(base, responseCookie);
                            if (Build.VERSION.SDK_INT >= 21) cm.flush();
                        } catch (Exception e) {
                            notice = "写入会话失败：" + e.getMessage();
                        }
                    } else if (notice.isEmpty()) {
                        notice = responseCode == 429
                                ? "尝试次数过多，请稍后再试"
                                : "密码不正确或已重置，请在电脑控制台复制新密码后重新添加";
                    }
                    // 失败时留在本地首页，并让页面撤掉连接过渡层；
                    // 旧逻辑无论成功失败都 loadUrl，用户会看到报错后又被带到一个未授权的页面。
                    if (!notice.isEmpty()) {
                        Toast.makeText(MainActivity.this, notice, Toast.LENGTH_LONG).show();
                        try {
                            webView.evaluateJavascript(
                                    "window.dshLinkAuthFailed && window.dshLinkAuthFailed("
                                            + JSONObject.quote(notice) + ")", null);
                        } catch (Exception ignored) { }
                        return;
                    }
                    webView.loadUrl(host.endsWith("/") ? host : host + "/");
                });
            }).start();
        }

        @JavascriptInterface
        public void scan() {
            if (!callerIsLocal()) return;
            runOnUiThread(() -> {
                if (!isActive()) return;
                try {
                    IntentIntegrator integrator = new IntentIntegrator(MainActivity.this);
                    integrator.setCaptureActivity(SquareCaptureActivity.class);
                    integrator.setOrientationLocked(true);
                    integrator.setDesiredBarcodeFormats(IntentIntegrator.QR_CODE);
                    integrator.setPrompt("扫描电脑端 DSH Link 二维码");
                    integrator.setCameraId(0);
                    integrator.setBeepEnabled(false);
                    integrator.initiateScan();
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "无法启动扫码：" + e.getMessage(), Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void notify(String title, String body) {
            if (!callerIsLocal()) return;
            postNotification(title, body);
        }

        @JavascriptInterface
        public String version() {
            return callerIsLocal() ? "0.1.0" : "";
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    private void postNotification(String title, String body) {
        if (!isActive()) return;
        NotificationManager manager = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID, "DSH Link",
                    NotificationManager.IMPORTANCE_DEFAULT);
            manager.createNotificationChannel(channel);
        }
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_notify_chat)
                .setContentTitle(title)
                .setContentText(body)
                .setAutoCancel(true);
        manager.notify((int) (System.currentTimeMillis() % 100000), builder.build());
    }
}
