package com.example.ejxexporter;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.provider.Settings;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import dalvik.system.DexClassLoader;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class MainActivity extends Activity {
    private static final int PICK_APK = 401;
    private EditText linkInput;
    private EditText machineIdInput;
    private TextView output;
    private TextView apkStatus;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private DexClassLoader ejxLoader;
    private Class<?> spiderClass;
    private String configText;
    private String normalizedLink;
    private Object parsedSubscription;
    private String parsedServerPub;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        buildUi();
        String androidId = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);
        machineIdInput.setText(androidId == null ? "" : androidId);
        output.setText("1) Выбери свой EJX APK.\n2) Вставь ссылку ejx://.\n3) Разбери ссылку и запроси JSON.");
    }

    private void buildUi() {
        int pad = dp(16);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);

        TextView heading = new TextView(this);
        heading.setText("EJX → Xray JSON");
        heading.setTextSize(22);
        root.addView(heading);

        apkStatus = new TextView(this);
        apkStatus.setText("EJX APK: не выбран");
        root.addView(apkStatus);

        Button choose = new Button(this);
        choose.setText("Выбрать EJX APK");
        choose.setOnClickListener(v -> chooseApk());
        root.addView(choose);

        linkInput = new EditText(this);
        linkInput.setHint("ejx://… или spd://…");
        linkInput.setMinLines(3);
        linkInput.setGravity(48);
        linkInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        root.addView(linkInput, new LinearLayout.LayoutParams(-1, dp(112)));

        machineIdInput = new EditText(this);
        machineIdInput.setSingleLine(true);
        machineIdInput.setHint("Machine ID (по умолчанию Android ID)");
        machineIdInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        root.addView(machineIdInput);

        Button parse = new Button(this);
        parse.setText("1. Разобрать ссылку");
        parse.setOnClickListener(v -> parseLink());
        root.addView(parse);

        Button fetch = new Button(this);
        fetch.setText("2. Получить конфигурацию");
        fetch.setOnClickListener(v -> fetchConfig());
        root.addView(fetch);

        Button copy = new Button(this);
        copy.setText("Копировать JSON");
        copy.setOnClickListener(v -> copyConfig());
        root.addView(copy);

        Button save = new Button(this);
        save.setText("Сохранить JSON в загрузки");
        save.setOnClickListener(v -> saveConfig());
        root.addView(save);

        output = new TextView(this);
        output.setTextIsSelectable(true);
        output.setTextSize(13);
        output.setPadding(0, pad, 0, pad);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
    }

    private void chooseApk() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("application/vnd.android.package-archive");
        startActivityForResult(i, PICK_APK);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != PICK_APK || resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        output.setText("Извлекаю classes.dex и libgojni.so из APK…");
        executor.execute(() -> {
            try {
                File bridgeDir = new File(getFilesDir(), "ejx_bridge");
                File dexFile = new File(bridgeDir, "classes.dex");
                File nativeDir = new File(bridgeDir, "native");
                if (!bridgeDir.exists() && !bridgeDir.mkdirs()) throw new IllegalStateException("Не удалось создать каталог приложения");
                if (!nativeDir.exists() && !nativeDir.mkdirs()) throw new IllegalStateException("Не удалось создать каталог native");

                String selectedAbi = null;
                for (String abi : Build.SUPPORTED_ABIS) {
                    if (abi.equals("arm64-v8a") || abi.equals("armeabi-v7a")) { selectedAbi = abi; break; }
                }
                if (selectedAbi == null) throw new IllegalStateException("Поддерживаются только ARM64 и ARMv7 Android устройства");
                final String chosenAbi = selectedAbi;
                String nativeEntry = "lib/" + chosenAbi + "/libgojni.so";
                File libFile = new File(nativeDir, "libgojni.so");
                boolean gotDex = false, gotLib = false;

                InputStream raw = getContentResolver().openInputStream(uri);
                if (raw == null) throw new IllegalStateException("Не удалось открыть выбранный APK");
                try (ZipInputStream zip = new ZipInputStream(raw)) {
                    ZipEntry entry;
                    byte[] buf = new byte[64 * 1024];
                    while ((entry = zip.getNextEntry()) != null) {
                        String name = entry.getName();
                        File target = null;
                        if (name.equals("classes.dex")) target = dexFile;
                        else if (name.equals(nativeEntry)) target = libFile;
                        if (target != null) {
                            try (FileOutputStream out = new FileOutputStream(target)) {
                                int n;
                                while ((n = zip.read(buf)) > 0) out.write(buf, 0, n);
                            }
                            if (name.equals("classes.dex")) gotDex = true;
                            if (name.equals(nativeEntry)) gotLib = true;
                        }
                        zip.closeEntry();
                        if (gotDex && gotLib) break;
                    }
                }
                if (!gotDex || !gotLib) throw new IllegalStateException("В APK не найдены classes.dex и " + nativeEntry);

                DexClassLoader loader = new DexClassLoader(
                        dexFile.getAbsolutePath(), getCodeCacheDir().getAbsolutePath(),
                        nativeDir.getAbsolutePath(), getClassLoader());

                // Initialize gomobile's reference tracker and provide the application context.
                Class<?> seqClass = Class.forName("go.Seq", true, loader);
                try {
                    Method setContext = seqClass.getMethod("setContext", Context.class);
                    setContext.invoke(null, getApplicationContext());
                } catch (NoSuchMethodException ignored) { }

                Class<?> sp = Class.forName("spidercrypt.Spidercrypt", true, loader);
                String version = (String) sp.getMethod("version").invoke(null);
                ejxLoader = loader;
                spiderClass = sp;
                runOnUiThread(() -> {
                    apkStatus.setText("EJX bridge загружен: " + version + " (" + chosenAbi + ")");
                    output.setText("Нативный модуль загружен. Теперь вставь ejx:// ссылку и нажми «Разобрать ссылку».");
                });
            } catch (Throwable t) {
                Throwable cause = rootCause(t);
                runOnUiThread(() -> output.setText("Не удалось загрузить EJX bridge:\n" + cause));
            }
        });
    }

    private String normalizeLink(String value) {
        String link = value.trim();
        if (link.startsWith("ejx://")) return "spd://" + link.substring(6);
        if (link.startsWith("spd://")) return link;
        throw new IllegalArgumentException("Ожидается ссылка ejx:// или spd://");
    }

    private void parseLink() {
        if (spiderClass == null) { output.setText("Сначала выбери EJX APK и дождись загрузки native bridge."); return; }
        String entered = linkInput.getText().toString().trim();
        if (entered.isEmpty()) { output.setText("Вставь ссылку EJX."); return; }
        final String link;
        try { link = normalizeLink(entered); }
        catch (Throwable t) { output.setText(t.getMessage()); return; }
        executor.execute(() -> {
            try {
                Object sub = spiderClass.getMethod("parseSpdURL", String.class).invoke(null, link);
                if (sub == null) throw new IllegalStateException("Парсер вернул пустой результат");
                Class<?> c = sub.getClass();
                String host = (String) c.getMethod("getHost").invoke(sub);
                String port = (String) c.getMethod("getPort").invoke(sub);
                String path = (String) c.getMethod("getBasePath").invoke(sub);
                String sid = (String) c.getMethod("getSubscriptionID").invoke(sub);
                String pub = (String) c.getMethod("getServerStaticPubHex").invoke(sub);
                parsedSubscription = sub;
                parsedServerPub = pub;
                normalizedLink = link;
                runOnUiThread(() -> output.setText("Ссылка разобрана локально.\n\nHost: " + host
                        + "\nPort: " + port + "\nBasePath: " + path + "\nSubscriptionID: " + sid
                        + "\nServerStaticPubHex: " + pub + "\n\nТеперь можно запросить конфигурацию."));
            } catch (Throwable t) {
                Throwable cause = rootCause(t);
                runOnUiThread(() -> output.setText("Ошибка разбора:\n" + cause));
            }
        });
        output.setText("Разбираю ссылку…");
    }

    private void fetchConfig() {
        if (spiderClass == null) { output.setText("Сначала выбери EJX APK."); return; }
        String entered = linkInput.getText().toString().trim();
        if (entered.isEmpty()) { output.setText("Вставь ссылку EJX."); return; }
        final String link;
        try { link = normalizeLink(entered); }
        catch (Throwable t) { output.setText(t.getMessage()); return; }
        String machineId = machineIdInput.getText().toString().trim();
        if (machineId.isEmpty()) { output.setText("Machine ID не должен быть пустым."); return; }
        byte[] deviceBytes = machineId.getBytes(StandardCharsets.UTF_8);
        if (deviceBytes.length != 16) {
            output.setText("Для этого native API нужен идентификатор длиной ровно 16 байт. Сейчас: " + deviceBytes.length + ". По умолчанию подставляется Android ID.");
            return;
        }

        executor.execute(() -> {
            Object client = null;
            try {
                Object sub = spiderClass.getMethod("parseSpdURL", String.class).invoke(null, link);
                String serverPub = (String) sub.getClass().getMethod("getServerStaticPubHex").invoke(sub);
                spiderClass.getMethod("setMachineID", String.class).invoke(null, machineId);
                String os = "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")";
                spiderClass.getMethod("setDeviceInfo", String.class, String.class, String.class)
                        .invoke(null, Build.MANUFACTURER, Build.MODEL, os);
                client = spiderClass.getMethod("openClient").invoke(null);
                if (client == null) throw new IllegalStateException("openClient вернул null");
                Object result = client.getClass().getMethod("fetchConfigResult", String.class, byte[].class, String.class)
                        .invoke(client, link, deviceBytes, serverPub);
                if (result == null) throw new IllegalStateException("FetchConfigResult вернул null");
                Class<?> rc = result.getClass();
                long code = (Long) rc.getMethod("getCode").invoke(result);
                String err = (String) rc.getMethod("getErrMsg").invoke(result);
                byte[] config = (byte[]) rc.getMethod("getConfig").invoke(result);
                if (config == null || config.length == 0) {
                    String meta = (String) client.getClass().getMethod("lastResponseMetadata").invoke(client);
                    runOnUiThread(() -> output.setText("Сервер не вернул конфигурацию.\nCode: " + code + "\nError: " + err + "\nMetadata: " + meta));
                    return;
                }
                String text = new String(config, StandardCharsets.UTF_8);
                configText = text;
                runOnUiThread(() -> output.setText("Получено: " + config.length + " байт\nCode: " + code + "\n\n" + text));
            } catch (Throwable t) {
                Throwable cause = rootCause(t);
                runOnUiThread(() -> output.setText("Ошибка получения конфигурации:\n" + cause
                        + "\n\nСерверная авторизация не обходится. Если сервер отклоняет ID, используй разрешённый идентификатор исходной установки EJX."));
            } finally {
                if (client != null) {
                    try { client.getClass().getMethod("close").invoke(client); } catch (Throwable ignored) { }
                }
            }
        });
        output.setText("Запрос выполняется…");
    }

    private Throwable rootCause(Throwable t) {
        while (t instanceof InvocationTargetException && ((InvocationTargetException) t).getCause() != null) t = ((InvocationTargetException) t).getCause();
        return t;
    }

    private void copyConfig() {
        if (configText == null || configText.isEmpty()) { output.setText("Сначала получи конфигурацию."); return; }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("Xray config", configText));
        output.setText("JSON скопирован в буфер обмена.");
    }

    private void saveConfig() {
        if (configText == null || configText.isEmpty()) { output.setText("Сначала получи конфигурацию."); return; }
        try {
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, "ejx-export.json");
            values.put(MediaStore.Downloads.MIME_TYPE, "application/json");
            values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
            Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) throw new IllegalStateException("Не удалось создать файл");
            try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                if (out == null) throw new IllegalStateException("Не удалось открыть файл");
                out.write(configText.getBytes(StandardCharsets.UTF_8));
            }
            output.setText("Сохранено: Downloads/ejx-export.json");
        } catch (Throwable t) { output.setText("Ошибка сохранения: " + t); }
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    @Override protected void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }
}
