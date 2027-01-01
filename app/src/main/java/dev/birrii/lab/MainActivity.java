package dev.birrii.lab;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import rikka.shizuku.Shizuku;

/**
 * Base shell for a Shizuku-backed tool.
 *
 * The activity itself runs as untrusted_app, so everything that needs the
 * shell identity happens in {@link UserService}, which Shizuku starts as
 * uid 2000. This screen only connects to that service, shows the status and
 * reports what the device and kernel look like; the actual work is meant to be
 * added on top.
 */
public class MainActivity extends Activity {

    private static final String TAG = "BirriiLab";
    private static final int REQUEST_CODE = 1001;

    private int cSurface;
    private int cSurfaceContainer;
    private int cSurfaceContainerHighest;
    private int cOnSurface;
    private int cOnSurfaceVariant;
    private int cOutlineVariant;
    private int cPrimary;
    private int cOnPrimary;
    private int cSecondaryContainer;
    private int cOnSecondaryContainer;

    private static final int TAB_BAR_HEIGHT = 80;

    private static final String PREFS = "settings";
    private static final String KEY_CONNECT_ON_LAUNCH = "connect_on_launch";
    private static final String KEY_LOG_ROUND_TRIPS = "log_round_trips";
    private static final String KEY_WORKDIR_CLEARED = "workdir_cleared";
    /** The release tag the user picked, kept so the choice outlives the page. */
    private static final String KEY_RELEASE = "release_tag";
    private static final String KEY_EXPLOIT_RAN = "exploit_ran";
    private static final String KEY_EXPLOIT_RAN_AT = "exploit_ran_at";
    private static final String KEY_EXPLOIT_SECONDS = "exploit_seconds";
    private static final String KEY_EXPLOIT_BOOT = "exploit_boot";

    /** How often the live card reads the run's log while a run is in flight. */
    private static final long WATCH_MS = 400L;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private IUserService service;
    private boolean bound;
    /** A bindUserService call is in flight, its callback has not landed yet. */
    private boolean binding;
    /** True while a Shizuku start attempt owns the button. */
    private boolean shizukuStarting;
    /** The next binder arrival should raise the permission dialog. */
    private boolean askPermissionOnBind;
    /** The binder kick was already tried for this start attempt. */
    private boolean binderKicked;

    /** Set by the Connect button: a manual connect ignores the launch switch. */
    private boolean manualConnect;
    /*
     * MaterialAlertDialogBuilder builds the appcompat AlertDialog, not the
     * framework one, so the field is typed as the appcompat class.
     */
    private androidx.appcompat.app.AlertDialog roundTripDialog;

    private LinearLayout statusCard;
    private TextView statusTitle;
    private TextView statusSubtitle;
    private TextView statusBadge;
    private TextView detailModel;
    private TextView detailDevice;
    private TextView detailAndroid;
    private TextView detailAbi;
    private TextView detailPageSize;
    private TextView detailKernel;
    private TextView detailSelinux;
    private TextView detailSeccomp;
    private TextView detailShell;
    private TextView logText;
    private ScrollView logScroll;
    private LinearLayout homePage;
    private LinearLayout logPage;
    private LinearLayout exploitPage;
    private LinearLayout settingsPage;
    private TextView aboutVersion;
    private TextView aboutAppId;
    private TextView aboutKey;
    private TextView aboutShizuku;
    private MaterialButton runButton;
    private MaterialButton connectButton;
    private TextView exploitState;
    private MaterialButton workdirClear;
    private TextView workdirStatus;
    private MaterialButton releasePrepare;
    private TextView releaseStatus;
    private MaterialButton releaseFetch;
    private Spinner releaseSpinner;
    private TextView repoStatus;
    /** The list the dropdown is built from: what the last fetch left on disk. */
    private final List<ReleaseFeed.Entry> releases = new ArrayList<>();
    /** Set while the dropdown is filled in, so filling it is not a user choice. */
    private boolean spinnerSyncing;
    private BottomNavigationView nav;
    private boolean inShowTab;

    /** True from the press of Run until the run returns; read by the watcher. */
    private volatile boolean running;

    /** Whether the exploit's own record names this boot. */
    private boolean fired;
    private long runStartedAt;
    private String runStage;

    private String kernel = "-";
    private String selinux = "-";
    private String seccomp = "-";
    private String pageSize = "-";
    private String shellUid = "-";

    private ServiceConnection connection;
    /** Only the newest bind may change the state: older ones still get callbacks. */
    private int bindGeneration;
    /** What the connected process was built with, -1 when it would not say. */
    private int serviceVersion = -1;

    private ServiceConnection newConnection(int generation) {
        return new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName name, IBinder binder) {
                if (generation != bindGeneration) {
                    addLog("ignoring a callback from an older bind");
                    return;
                }
                checkVersion(IUserService.Stub.asInterface(binder));
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
                if (generation != bindGeneration) {
                    return;
                }
                service = null;
                serviceVersion = -1;
                bound = false;
                binding = false;
                addLog("user service disconnected");
                ui.post(MainActivity.this::refreshDetails);
            }
        };
    }

    private void checkVersion(IUserService connected) {
        addLog("user service connected, checking it");
        new Thread(() -> {
            String info;
            int declared;
            try {
                info = connected.info();
            } catch (Throwable t) {
                info = "error=" + t;
            }
            try {
                declared = connected.version();
            } catch (Throwable t) {
                declared = -1;
            }
            final String raw = info;
            final int version = versionFrom(info, declared);
            final int answer = declared;
            ui.post(() -> {
                service = connected;
                serviceVersion = version;
                bound = true;
                binding = false;
                addLog("user service says " + raw.trim().replace('\n', ' ')
                        + " (version() answered " + answer + ")");
                if (version == IUserService.VERSION) {
                    addLog("user service ready, version " + version);
                } else {
                    addLog("user service version " + version + ", expected "
                            + IUserService.VERSION + ": this process is not the current build");
                    addLog("run stays disabled until a connect reaches a matching service");
                }
                refreshDetails();
                refreshActions();
                refreshPayloadUi();
            });
        }).start();
    }

    /**
     * The version the service reports about itself. info() exists in every
     * version of the interface, so it answers even when the process predates
     * version() - an unknown transaction there reads back as 0, which would
     * otherwise look like a service that is merely old.
     */
    private static int versionFrom(String info, int declared) {
        if (info != null) {
            for (String line : info.split("\n")) {
                if (line.startsWith("version=")) {
                    try {
                        return Integer.parseInt(line.substring("version=".length()).trim());
                    } catch (NumberFormatException ignored) {
                        return -1;
                    }
                }
            }
        }
        return declared;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate");

        /*
         * Material You: on Android 12+ the wallpaper palette replaces every
         * color role before the UI is built. On API 30 the theme's own brand
         * tokens are used unchanged.
         */
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            getTheme().applyStyle(
                    com.google.android.material.R.style
                            .ThemeOverlay_Material3_DynamicColors_Dark, true);
        }
        initColors();
        PayloadStore.dropLegacy(this);
        expireExploitState();

        final FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(cSurface);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            /*
             * getSystemWindowInsetBottom() counts the keyboard as well, so
             * padding the root with it lifted the tab bar into the middle of
             * the screen and left a dead band under it. Only the bars are
             * padded; the keyboard hides the tab bar and shortens the page
             * instead, so the form keeps its room.
             */
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
            int keyboard = insets.getInsets(WindowInsets.Type.ime()).bottom;
            boolean typing = keyboard > 0;
            v.setPadding(bars.left, bars.top, bars.right, typing ? 0 : bars.bottom);
            if (nav != null) {
                nav.setVisibility(typing ? View.GONE : View.VISIBLE);
            }
            applyPageMargins(typing ? keyboard : dp(TAB_BAR_HEIGHT));
            if (typing) {
                bringFocusIntoView();
            }
            return insets;
        });

        homePage = buildHome();
        logPage = buildLog();
        logPage.setVisibility(View.GONE);
        exploitPage = buildExploit();
        exploitPage.setVisibility(View.GONE);
        settingsPage = buildSettings();
        settingsPage.setVisibility(View.GONE);

        FrameLayout.LayoutParams fill = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        fill.bottomMargin = dp(TAB_BAR_HEIGHT);
        root.addView(homePage, fill);
        root.addView(logPage, fill);
        root.addView(exploitPage, fill);
        root.addView(settingsPage, fill);

        FrameLayout.LayoutParams barParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM);
        root.addView(buildBottomNav(), barParams);

        setContentView(root);
        attachShizukuListeners();
        showTab(0);
        refreshDetails();
        addLog("ready");
        if (setting(KEY_CONNECT_ON_LAUNCH, true)
                && safePing() && safePermission() == 0 && !binding && !bound) {
            /* The sticky binder listener has already connected us if the
             * binder was there at attach time; bindService() twice would leave
             * two connections for one service. */
            bindService();
        }
    }

    // ------------------------------------------------------------- Shizuku

    /**
     * The binder arrives late when this activity started the server itself, so
     * the listeners have to be attached: without them pingBinder() stays false
     * for the whole process after a start.
     */
    private void attachShizukuListeners() {
        try {
            Shizuku.addBinderReceivedListenerSticky(binderReceivedListener);
            Shizuku.addBinderDeadListener(binderDeadListener);
            Shizuku.addRequestPermissionResultListener(permissionListener);
        } catch (Throwable t) {
            addLog("Shizuku listeners unavailable: " + t);
        }
    }

    private void bindIfReady() {
        if (!manualConnect && !setting(KEY_CONNECT_ON_LAUNCH, true)) {
            addLog("auto-connect off: press Connect Shizuku");
            return;
        }
        if (!safePing() || safePermission() != 0) {
            return;
        }
        if (service == null && !bound && !binding) {
            bindService();
        }
    }

    private void requestShizukuPermission() {
        try {
            Shizuku.requestPermission(REQUEST_CODE);
            addLog("permission requested");
        } catch (Throwable t) {
            addLog("permission request failed: " + t);
        }
    }

    private final Shizuku.OnBinderReceivedListener binderReceivedListener = () -> {
        addLog("Shizuku binder received");
        dismissRoundTripDialog();
        refreshDetails();
        /*
         * The permission dialog only appears when a button asked for it: a
         * sticky call at activity start would otherwise prompt on every launch
         * just because the server happens to be alive.
         */
        if (askPermissionOnBind && safePermission() != 0) {
            askPermissionOnBind = false;
            requestShizukuPermission();
            return;
        }
        bindIfReady();
    };

    private final Shizuku.OnBinderDeadListener binderDeadListener = () -> {
        addLog("Shizuku binder lost");
        binding = false;
        bound = false;
        service = null;
        ui.post(this::refreshDetails);
    };

    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (code, grantResult) -> {
                boolean granted = grantResult == PackageManager.PERMISSION_GRANTED;
                addLog("Shizuku permission " + (granted ? "granted" : "denied"));
                toast(granted ? "Shizuku access granted" : "Shizuku access denied");
                if (granted) {
                    bindIfReady();
                }
            };

    /**
     * The one button a user presses to connect: report the state, start
     * Shizuku when it is not running, then wait for the binder, request
     * permission and bind the user service - in that order, because each step
     * needs the one before it.
     */
    private void showShizuku() {
        manualConnect = true;
        if (shizukuStarting) {
            toast("Starting Shizuku...");
            return;
        }
        addLog(shizukuState());
        if (safePing()) {
            if (safePermission() != 0) {
                requestShizukuPermission();
                toast("Grant Shizuku access, then press again");
                return;
            }
            if (service == null && !bound && !binding) {
                bindService();
                toast("Connecting to Shizuku...");
                return;
            }
            toast("Shizuku is connected");
            return;
        }
        startShizukuThenConnect();
    }

    private String shizukuState() {
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("running: ").append(Shizuku.pingBinder()).append('\n');
            sb.append("permission: ").append(Shizuku.checkSelfPermission()).append('\n');
            sb.append("pre-v11: ").append(Shizuku.isPreV11()).append('\n');
            sb.append("bound: ").append(bound);
        } catch (Throwable t) {
            sb.append("Shizuku not available: ").append(t);
        }
        return sb.toString();
    }

    /**
     * Brings the server up and finishes the connect once its binder arrives.
     * Both waits are bounded, so a start that goes nowhere reports where it
     * stopped instead of leaving the button spinning.
     */
    private void startShizukuThenConnect() {
        if (!ShizukuStarter.installed(this)) {
            addLog("Shizuku is not installed");
            new MaterialAlertDialogBuilder(this)
                    .setTitle("Shizuku is not installed")
                    .setMessage("This app runs its shell commands through Shizuku,"
                            + " and Shizuku is not on this device.\n\n"
                            + "Install it from github.com/RikkaApps/Shizuku/"
                            + " releases, open it once and give it"
                            + " wireless-debugging access, then press this"
                            + " button again.")
                    .setPositiveButton("OK", null)
                    .show();
            return;
        }
        shizukuStarting = true;
        askPermissionOnBind = true;
        binderKicked = false;
        toast("Starting Shizuku...");
        addLog("Shizuku is not running - trying to start it");
        new Thread(() -> {
            ShizukuStarter.Result result = ShizukuStarter.start(this);
            if (!result.output.isEmpty()) {
                addLog("starter output: " + tailText(result.output));
            }
            addLog("start path " + result.path + ": " + result.detail);
            boolean up = waitForBinder(result);
            /*
             * The round-trip question is decided here, on this thread: it costs
             * an ADB probe, and a probe on the UI thread is a 15 s ANR window.
             */
            boolean serverUp = result.started
                    && (up || ShizukuStarter.awaitServer(this, 5000));
            ui.post(() -> {
                shizukuStarting = false;
                if (up) {
                    toast("Shizuku started");
                    refreshDetails();
                    if (askPermissionOnBind && safePermission() != 0) {
                        askPermissionOnBind = false;
                        requestShizukuPermission();
                    } else {
                        bindIfReady();
                    }
                    return;
                }
                if (serverUp) {
                    /*
                     * The server is up but this process holds no binder: it
                     * pushes one per pid, when that pid comes to the front, and
                     * this process was already there when the server started.
                     */
                    addLog("shizuku_server is running but its binder has not"
                            + " been delivered");
                    toast("Finishing the Shizuku connection...");
                    kickBinder();
                    return;
                }
                askPermissionOnBind = false;
                toast(result.started ? "Shizuku did not answer" : result.detail);
                showShizukuHelp(result);
            });
        }, "shizuku-start").start();
    }

    /**
     * Asks Shizuku to push its binder again, without the user leaving the app.
     *
     * The server pushes the binder when a pid it has pushed to before goes
     * foreground - once per pid. This app started the server while it was
     * already in front, so its own pid never made that transition. Leaving and
     * returning would make one, but Android blocks a backgrounded app from
     * bringing itself back (BAL_BLOCK), so a second, invisible process makes
     * that transition instead. The push is addressed to the package, so this
     * process receives it.
     */
    private void kickBinder() {
        if (binderKicked) {
            addLog("binder kick already tried; asking the user to switch apps");
            showBinderRoundTripDialog();
            return;
        }
        binderKicked = true;
        toast("Finishing the Shizuku connection...");
        addLog("shizuku_server is up but its binder was not pushed; bringing a"
                + " second process to the front so the server pushes to it");
        try {
            startActivity(new Intent(this, BinderKickActivity.class));
        } catch (Throwable t) {
            addLog("helper process could not start: " + t);
            showBinderRoundTripDialog();
            return;
        }
        ui.postDelayed(() -> {
            if (!safePing()) {
                addLog("the helper process did not bring the binder");
                showBinderRoundTripDialog();
            }
        }, 15000);
    }

    /**
     * Last-resort instructions, shown only when the automatic kick failed: the
     * gesture stays the same, leave and come back.
     */
    private void showBinderRoundTripDialog() {
        dismissRoundTripDialog();
        roundTripDialog = new MaterialAlertDialogBuilder(this)
                .setTitle("Shizuku is running")
                .setMessage("Shizuku has started but has not handed this app"
                        + " access yet, and the automatic reconnect did not"
                        + " take.\n\n"
                        + "Leave the app and come back once - home, then the"
                        + " app icon or Recents - and it connects on its own:"
                        + " no permission tap, no Shizuku app."
                        + "\n\nThis happens once per start, not on every use.")
                .setPositiveButton("OK", (d, w) -> roundTripDialog = null)
                .setOnDismissListener(d -> roundTripDialog = null)
                .show();
    }

    private void dismissRoundTripDialog() {
        androidx.appcompat.app.AlertDialog dialog = roundTripDialog;
        if (dialog != null && dialog.isShowing()) {
            roundTripDialog = null;
            dialog.dismiss();
        }
    }

    private static final long START_BINDER_WAIT_MS = 40000;

    /**
     * Polls for the binder after a start attempt. The loopback channel lets the
     * wait check whether the server process is actually there, which tells
     * "still starting" apart from "never started".
     */
    private boolean waitForBinder(ShizukuStarter.Result result) {
        final long began = System.currentTimeMillis();
        final long deadline = began + START_BINDER_WAIT_MS;
        boolean sawServer = false;
        while (System.currentTimeMillis() < deadline) {
            if (safePing()) {
                return true;
            }
            if (result.started && !sawServer) {
                sawServer = ShizukuStarter.serverRunning(this);
                if (sawServer) {
                    addLog("shizuku_server is up, waiting for its binder");
                }
            }
            /*
             * The server pushes at start if it is going to push at all. Once it
             * is up and the binder is still missing a moment later, waiting on
             * only delays the kick that does deliver it.
             */
            if (sawServer && System.currentTimeMillis() - began > 2500) {
                return safePing();
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return false;
            }
        }
        return safePing();
    }

    /**
     * The manual steps, for the case where no automatic path exists. The
     * dialog names why, so "not working" turns into a specific next action
     * instead of the same instructions every time.
     */
    private void showShizukuHelp(ShizukuStarter.Result result) {
        StringBuilder message = new StringBuilder();
        if (result != null && !result.detail.isEmpty()) {
            message.append(result.detail).append("\n\n");
        }
        message.append("Start Shizuku by hand:\n\n")
                .append("1. open the Shizuku app\n")
                .append("2. use Start via wireless debugging (or pair over USB)\n")
                .append("3. come back here and press the button again");
        if (result != null && result.needsAuthorization) {
            message.append("\n\nThis app also has an ADB key waiting to be"
                    + " authorized: it can only be approved from a computer"
                    + " (adb devices) or from the prompt the device shows on"
                    + " its own after a reboot.");
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Could not start Shizuku")
                .setMessage(message.toString())
                .setPositiveButton("Open Shizuku", (d, w) -> {
                    if (!ShizukuStarter.openManager(this)) {
                        toast("Shizuku is not installed");
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private int safePermission() {
        try {
            return Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            return -1;
        }
    }

    private boolean safePing() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    private void bindService() {
        try {
            binding = true;
            connection = newConnection(++bindGeneration);
            Shizuku.bindUserService(serviceArgs(), connection);
            addLog("binding user service, tag " + tag());
        } catch (Throwable t) {
            binding = false;
            addLog("bind failed: " + t);
            toast("Could not bind Shizuku: " + t);
        }
    }

    /**
     * The tag and the process name carry the AIDL version, and both are what
     * make a stale process impossible: Shizuku keys its records by
     * package + tag, so a new version means a new record, a new process and a
     * dex from the build that is actually installed. Bumping only the version
     * asks Shizuku to replace the record, which leaves the old binder able to
     * deliver its callbacks afterwards.
     */
    private Shizuku.UserServiceArgs serviceArgs() {
        return new Shizuku.UserServiceArgs(
                new ComponentName(getPackageName(), UserService.class.getName()))
                .daemon(false)
                .processNameSuffix("shell" + IUserService.VERSION)
                .tag(tag())
                .debuggable(false)
                .version(IUserService.VERSION);
    }

    /**
     * The tag is the record key on Shizuku's side, so it carries the install
     * time as well as the AIDL version: every reinstall gets a record of its
     * own, and therefore a process running the code that was just installed.
     * Without the stamp, a process from a previous install can answer forever,
     * and an older server that ignores the version never replaces it.
     */
    private String tag() {
        long stamp = 0;
        try {
            stamp = getPackageManager().getPackageInfo(getPackageName(), 0).lastUpdateTime;
        } catch (Throwable ignored) {
        }
        return "v" + IUserService.VERSION + "-" + stamp;
    }

    // --------------------------------------------------------------- state

    private void refreshDetails() {
        detailModel.setText(Build.MANUFACTURER + " " + Build.MODEL);
        detailDevice.setText(Build.DEVICE + " / " + Build.PRODUCT);
        detailAndroid.setText("Android " + Build.VERSION.RELEASE
                + " (SDK " + Build.VERSION.SDK_INT + ")");
        detailAbi.setText(Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "-");
        applyDetails();
        if (service == null) {
            return;
        }
        new Thread(() -> {
            long started = SystemClock.elapsedRealtime();
            try {
                String info = service.info();
                parseInfo(info);
                probeFired();
                ui.post(this::applyDetails);
                if (setting(KEY_LOG_ROUND_TRIPS, false)) {
                    addLog("info (" + (SystemClock.elapsedRealtime() - started) + " ms): "
                            + info.replace('\n', ' '));
                }
            } catch (Throwable t) {
                Log.i(TAG, "info failed: " + t);
            }
        }).start();
    }

    /**
     * The exploit writes the boot it fires in, before it arms anything, and
     * refuses a second run against that record. The card follows that record
     * rather than a flag of its own: it is older than the app, it survives the
     * app's data being cleared, and it also covers a run started from a shell.
     */
    private void probeFired() {
        if (service == null) {
            return;
        }
        new Thread(() -> {
            String raw;
            try {
                raw = service.run("cat " + Workdir.FIRED + " 2>/dev/null").trim();
            } catch (Throwable t) {
                raw = "";
            }
            final boolean now = !raw.isEmpty() && raw.equals(Boot.raw());
            ui.post(() -> {
                if (fired == now) {
                    return;
                }
                fired = now;
                addLog("exploit: " + (now
                        ? "this boot has already fired, run disabled"
                        : "no fire recorded for this boot"));
                refreshActions();
            });
        }).start();
    }

    private void parseInfo(String raw) {
        if (raw == null) {
            return;
        }
        for (String line : raw.split("\n")) {
            int eq = line.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = line.substring(0, eq).trim();
            String value = line.substring(eq + 1).trim();
            if (value.isEmpty()) {
                continue;
            }
            if (key.equals("kernel")) {
                kernel = value;
            } else if (key.equals("selinux")) {
                selinux = value;
            } else if (key.equals("seccomp")) {
                seccomp = value;
            } else if (key.equals("pagesize")) {
                pageSize = value;
            } else if (key.equals("uid")) {
                shellUid = value;
            }
        }
    }

    private void applyDetails() {
        detailKernel.setText(kernel);
        detailSelinux.setText(selinux);
        detailSeccomp.setText(seccomp);
        detailPageSize.setText(pageSize);
        detailShell.setText("uid=" + shellUid + " · u:r:shell:s0");
        refreshActions();
        refreshPayloadUi();
    }

    /**
     * The card carries one subject at a time: the run in flight, the run that
     * finished this boot, or Shizuku. After a successful run the connection has
     * nothing left to say, so it is not shown until the machine reboots.
     */
    private void renderStatus() {
        if (statusTitle == null) {
            return;
        }
        if (running) {
            long seconds = (SystemClock.elapsedRealtime() - runStartedAt) / 1000L;
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("\u25b6", cOnPrimary, cPrimary);
            statusTitle.setText(runStage == null ? "Running" : runStage);
            statusSubtitle.setText("Exploit running · " + seconds + " s"
                    + (runStage == null ? " · no line yet" : ""));
            return;
        }
        long at = exploitRanAt();
        if (at > 0) {
            String seconds = settings().getString(KEY_EXPLOIT_SECONDS, null);
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("\u2713", cOnPrimary, cPrimary);
            statusTitle.setText("Exploit ran successfully");
            statusSubtitle.setText("Root in the manager's context"
                    + (seconds == null ? "" : " · " + seconds + " s")
                    + " · " + clock.format(new Date(at))
                    + " · until the next reboot");
            return;
        }
        if (fired) {
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("!", cOnSurfaceVariant, cSurfaceContainerHighest);
            statusTitle.setText("The exploit already fired");
            statusSubtitle.setText("Its own record names this boot, and it will refuse a"
                    + " second run \u00b7 reboot to start over");
            return;
        }
        if (bound) {
            statusTitle.setText("Ready");
            statusSubtitle.setText("Shizuku connected · user service bound");
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("\u2713", cOnPrimary, cPrimary);
        } else {
            boolean shizuku = safePing();
            statusTitle.setText("Not connected");
            if (shizuku) {
                statusSubtitle.setText(safePermission() == 0
                        ? "Shizuku is running · connecting..."
                        : "Shizuku is running · grant permission");
            } else {
                statusSubtitle.setText("Start Shizuku first");
            }
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("?", cOnSurfaceVariant, cSurfaceContainerHighest);
        }
    }

    private void styleStatus(int titleColor, int subtitleColor) {
        statusTitle.setTextColor(titleColor);
        statusSubtitle.setTextColor(subtitleColor);
    }

    /**
     * A run's result belongs to the boot it happened in, so it is dropped once
     * the machine has started over. Everything the exploit arranged is gone by
     * then, and the card has to speak about Shizuku again.
     */
    private void expireExploitState() {
        if (!setting(KEY_EXPLOIT_RAN, false)) {
            return;
        }
        if (Boot.same(settings().getString(KEY_EXPLOIT_BOOT, null), Boot.id())) {
            return;
        }
        settings().edit()
                .remove(KEY_EXPLOIT_RAN)
                .remove(KEY_EXPLOIT_RAN_AT)
                .remove(KEY_EXPLOIT_SECONDS)
                .remove(KEY_EXPLOIT_BOOT)
                .apply();
        addLog("a reboot cleared the last run");
    }

    /** When this boot ran the exploit, or 0 when it has not. */
    private long exploitRanAt() {
        if (!setting(KEY_EXPLOIT_RAN, false)) {
            return 0L;
        }
        return settings().getLong(KEY_EXPLOIT_RAN_AT, 0L);
    }

    // ------------------------------------------------------------------ ui

    private LinearLayout buildHome() {
        LinearLayout page = page();
        LinearLayout body = scrollBody(page);
        body.addView(brandHeader("Shizuku shell service · base"));

        body.addView(spacer(20));
        statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.HORIZONTAL);
        statusCard.setGravity(Gravity.CENTER_VERTICAL);
        statusCard.setPadding(dp(20), dp(20), dp(20), dp(20));
        statusCard.setBackground(cardBackground(cSurfaceContainer));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView label = new TextView(this);
        label.setText("STATUS");
        label.setTextColor(cOnSurfaceVariant);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        label.setTypeface(Typeface.DEFAULT_BOLD);
        label.setLetterSpacing(0.16f);
        statusTitle = new TextView(this);
        statusTitle.setText("Not connected");
        statusTitle.setTextColor(cOnSurface);
        statusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        statusTitle.setTypeface(Typeface.DEFAULT_BOLD);
        statusSubtitle = new TextView(this);
        statusSubtitle.setText("Start Shizuku first");
        statusSubtitle.setTextColor(cOnSurfaceVariant);
        statusSubtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusSubtitle.setLineSpacing(dp(2), 1f);
        texts.addView(label);
        texts.addView(spacer(6));
        texts.addView(statusTitle);
        texts.addView(spacer(4));
        texts.addView(statusSubtitle);
        statusCard.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        statusBadge = new TextView(this);
        statusBadge.setGravity(Gravity.CENTER);
        statusBadge.setMinWidth(dp(58));
        statusBadge.setMinHeight(dp(58));
        statusBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        statusBadge.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams badgeParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeParams.leftMargin = dp(14);
        statusCard.addView(statusBadge, badgeParams);
        body.addView(statusCard);

        body.addView(spacer(16));
        runButton = primaryButton("Run Exploit", v -> runExploit());
        body.addView(runButton);
        body.addView(spacer(10));
        connectButton = tonalButton("Connect Shizuku", v -> showShizuku());
        body.addView(connectButton);

        exploitState = new TextView(this);
        exploitState.setTextColor(cOnSurfaceVariant);
        exploitState.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        exploitState.setGravity(Gravity.CENTER);
        exploitState.setPadding(0, dp(12), 0, 0);
        body.addView(exploitState);

        addSection(body, "Device");
        LinearLayout device = card();
        detailModel = addRow(device, "MODEL", "-", true);
        detailDevice = addRow(device, "DEVICE", "-", true);
        detailAndroid = addRow(device, "ANDROID", "-", true);
        detailAbi = addRow(device, "ABI", "-", true);
        detailPageSize = addRow(device, "PAGE SIZE", "-", false);
        body.addView(device);

        addSection(body, "Kernel");
        LinearLayout kernelCard = card();
        detailKernel = addRow(kernelCard, "KERNEL", "-", true);
        detailSelinux = addRow(kernelCard, "SELINUX", "-", true);
        detailSeccomp = addRow(kernelCard, "SECCOMP", "-", true);
        detailShell = addRow(kernelCard, "SHELL", "-", false);
        body.addView(kernelCard);

        body.addView(spacer(24));
        body.addView(hintCard("Connect Shizuku first: the shell rows come from the"
                + " user service, which runs as uid 2000."));
        return page;
    }

    private LinearLayout buildLog() {
        LinearLayout page = page();
        page.setPadding(dp(20), dp(16), dp(20), dp(16));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Log");
        title.setTextColor(cOnSurface);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 30);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        TextView subtitle = new TextView(this);
        subtitle.setText("App and shell service activity");
        subtitle.setTextColor(cOnSurfaceVariant);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        titles.addView(title);
        titles.addView(subtitle);
        header.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(compactButton("Copy", v -> copyLog()),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        header.addView(hspace(8));
        header.addView(compactButton("Clear", v -> {
            logText.setText("");
            addLog("log cleared");
        }), new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(header);
        page.addView(spacer(16));

        logText = new TextView(this);
        logText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextColor(cOnSurfaceVariant);
        logText.setTextIsSelectable(true);
        logText.setLineSpacing(dp(2), 1f);
        logScroll = new ScrollView(this);
        logScroll.setFillViewport(true);
        logScroll.setVerticalScrollBarEnabled(false);
        LinearLayout panel = card();
        panel.setPadding(dp(16), dp(16), dp(16), dp(16));
        panel.addView(logText);
        logScroll.addView(panel, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(logScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return page;
    }

    private LinearLayout buildExploit() {
        LinearLayout page = page();
        LinearLayout body = scrollBody(page);
        body.addView(brandHeader("The payload a run needs, and where it runs from"));

        addSection(body, "Release");
        PayloadCard release = prepareCard(
                "Prepare fetches the release chosen below: its " + PayloadStore.ASSET_EXPLOIT
                        + " and " + PayloadStore.ASSET_PROFILE + " land together in "
                        + PayloadStore.root(this) + "/<tag>/ , one directory per release, so"
                        + " a release already downloaded is never fetched twice and switching"
                        + " between two costs nothing. Either both files arrive or neither does.",
                v -> prepareRelease());
        releasePrepare = release.prepare;
        releaseStatus = release.status;
        body.addView(release.card);

        addSection(body, "Repository");
        body.addView(repositoryCard());

        addSection(body, "Working directory");
        LinearLayout workdir = card();
        TextView workdirNote = new TextView(this);
        workdirNote.setText("The exploit runs from " + Workdir.PATH + ", which holds "
                + PayloadStore.EXPLOIT + " and " + PayloadStore.PROFILE + ". A run copies"
                + " them there only when the hashes no longer match, so the pair is not"
                + " pushed again on every run. Clearing removes those two files and keeps"
                + " what the exploit wrote itself: its record of the boot it fired in, and"
                + " its log. Deleting the record would allow a second run in a boot the"
                + " exploit means to refuse.");
        workdirNote.setTextColor(cOnSurfaceVariant);
        workdirNote.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        workdirNote.setLineSpacing(dp(3), 1f);
        workdirNote.setPadding(dp(16), dp(16), dp(16), dp(12));
        workdir.addView(workdirNote);
        LinearLayout workdirActions = new LinearLayout(this);
        workdirActions.setPadding(dp(16), 0, dp(16), dp(12));
        workdirClear = compactButton("Clear Working Directory", v -> clearWorkdir());
        workdirActions.addView(workdirClear, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        workdir.addView(workdirActions);
        workdirStatus = new TextView(this);
        workdirStatus.setTextColor(cOnSurfaceVariant);
        workdirStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        workdirStatus.setLineSpacing(dp(2), 1f);
        workdirStatus.setPadding(dp(16), 0, dp(16), dp(16));
        workdir.addView(workdirStatus);
        body.addView(workdir);

        body.addView(spacer(24));
        body.addView(hintCard("Prepare needs two things: a release chosen in the dropdown,"
                + " and the user service bound - the run copies the pair through it, so a"
                + " payload prepared without it would have nowhere to go."));

        releases.addAll(ReleaseFeed.cached(this));
        bindReleases();
        return page;
    }

    private LinearLayout buildSettings() {
        LinearLayout page = page();
        LinearLayout body = scrollBody(page);
        body.addView(brandHeader("What the app remembers between launches"));

        addSection(body, "Connection");
        LinearLayout connection = card();
        addSwitch(connection, "Connect on launch",
                "Bind the user service when the screen opens, if Shizuku is running"
                        + " and access has been granted.",
                KEY_CONNECT_ON_LAUNCH, true);
        addDivider(connection);
        addSwitch(connection, "Log service round trips",
                "Write every info() call, and how long it took, to the log.",
                KEY_LOG_ROUND_TRIPS, false);
        body.addView(connection);

        addSection(body, "ADB key");
        LinearLayout keys = card();
        TextView note = new TextView(this);
        note.setText("The RSA key offered on this app's own localhost ADB channel."
                + " Resetting it replaces the identity the device authorized, so the"
                + " next start asks for authorization again.");
        note.setTextColor(cOnSurfaceVariant);
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        note.setLineSpacing(dp(3), 1f);
        note.setPadding(dp(16), dp(16), dp(16), dp(12));
        keys.addView(note);
        LinearLayout actions = new LinearLayout(this);
        actions.setPadding(dp(16), 0, dp(16), dp(16));
        actions.addView(compactButton("Reset ADB key", v -> confirmResetKey()),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        keys.addView(actions);
        body.addView(keys);

        addSection(body, "About");
        LinearLayout about = card();
        aboutVersion = addRow(about, "VERSION", "-", true);
        aboutAppId = addRow(about, "APP ID", "-", true);
        aboutKey = addRow(about, "ADB KEY", "-", true);
        aboutShizuku = addRow(about, "SHIZUKU", "-", false);
        body.addView(about);

        body.addView(spacer(24));
        body.addView(hintCard("Settings apply at once and survive restarts. The"
                + " launch switch only skips the automatic bind; the Connect button"
                + " always connects."));
        return page;
    }

    private SharedPreferences settings() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    private boolean setting(String key, boolean fallback) {
        return settings().getBoolean(key, fallback);
    }

    private void addSwitch(LinearLayout parent, String label, String description,
                           String key, boolean fallback) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(12), dp(12), dp(12));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText(label);
        title.setTextColor(cOnSurface);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        TextView sub = new TextView(this);
        sub.setText(description);
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        texts.addView(title);
        texts.addView(spacer(2));
        texts.addView(sub);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        MaterialSwitch toggle = new MaterialSwitch(this);
        toggle.setChecked(setting(key, fallback));
        toggle.setOnCheckedChangeListener((button, checked) -> {
            settings().edit().putBoolean(key, checked).apply();
            addLog("setting " + key + " = " + checked);
        });
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        params.leftMargin = dp(12);
        row.addView(toggle, params);
        parent.addView(row);
    }

    private void addDivider(LinearLayout parent) {
        View line = new View(this);
        line.setBackgroundColor(cOutlineVariant);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        params.leftMargin = dp(16);
        params.rightMargin = dp(16);
        parent.addView(line, params);
    }

    private void refreshSettingsInfo() {
        if (aboutVersion == null) {
            return;
        }
        String version = "-";
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            version = info.versionName + " (" + info.getLongVersionCode() + ")";
        } catch (Throwable t) {
            Log.i(TAG, "version lookup failed: " + t);
        }
        aboutVersion.setText(version);
        aboutAppId.setText(getPackageName());
        aboutKey.setText(AdbKey.stored(this) ? "stored" : "not generated");
        refreshPayloadUi();
        if (!safePing()) {
            aboutShizuku.setText("not running");
        } else {
            aboutShizuku.setText(safePermission() == 0 ? "running, access granted"
                    : "running, no access");
        }
    }

    private void confirmResetKey() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("Reset the ADB key?")
                .setMessage("The stored RSA key is replaced. The device has to"
                        + " authorize the new one before Shizuku can be started over ADB.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Reset", (dialog, which) -> resetKey())
                .show();
    }

    private void resetKey() {
        AdbKey.reset(this);
        try {
            AdbKey.keyPair(this);
        } catch (Throwable t) {
            addLog("key reset failed: " + t);
            toast("Could not generate a key: " + t);
            return;
        }
        addLog("ADB key reset");
        refreshSettingsInfo();
        toast("New ADB key generated");
    }

    private void runExploit() {
        if (fired || exploitRanAt() > 0) {
            toast("Already fired this boot \u00b7 reboot to run again");
            return;
        }
        if (!bound || service == null) {
            toast("Connect Shizuku first");
            return;
        }
        String tag = selectedTag();
        if (tag.isEmpty()) {
            toast("Select a release on the Exploit tab first");
            return;
        }
        if (!PayloadStore.exists(this, tag)) {
            toast("Prepare " + tag + " first");
            return;
        }
        running = true;
        runStartedAt = SystemClock.elapsedRealtime();
        runStage = null;
        try {
            /* The watcher must not read the previous run's stages. */
            service.run("rm -f " + Workdir.RUN_LOG);
        } catch (Throwable ignored) {
        }
        refreshActions();
        startWatcher();
        addLog("run: checking " + Workdir.PATH);
        new Thread(() -> {
            String failure = null;
            try {
                String uid = service.run("id -u").trim();
                if (!Workdir.isShell(uid)) {
                    failure = "the user service runs as uid " + uid
                            + ", not shell: the exploit would not mean anything";
                } else if (Workdir.current(this, service, tag)) {
                    addLog("run: uid " + uid + ", " + Workdir.PATH + " already holds " + tag);
                } else {
                    addLog("run: uid " + uid + ", copying " + tag + " into " + Workdir.PATH);
                    failure = Workdir.copy(this, service, tag);
                    if (failure == null && !Workdir.current(this, service, tag)) {
                        failure = "the copy does not match the stored hashes";
                    }
                    if (failure == null) {
                        settings().edit().putBoolean(KEY_WORKDIR_CLEARED, false).apply();
                    }
                }
            } catch (Throwable t) {
                failure = t.toString();
            }
            if (failure != null) {
                final String message = failure;
                ui.post(() -> {
                    running = false;
                    addLog("run failed: " + message);
                    toast("Run failed: " + tailText(message));
                    refreshActions();
                });
                return;
            }
            String output;
            try {
                output = Workdir.run(service);
            } catch (Throwable t) {
                output = t.toString();
            }
            final String shown = output;
            final int exit = Workdir.exitCode(shown);
            final RunOutcome outcome = RunOutcome.parse(shown);
            /* The record is the authority when it is there: it is written by the
             * same binary that did the work, and unlike the log it survives a
             * reboot. */
            final RunStatus record = RunStatus.parse(shown);
            /* A run that stops early leaves its reason in the exploit's own
             * log, which is fsynced per line and so outlives a panic. */
            String diag = "";
            if (!outcome.finished) {
                try {
                    diag = service.run("tail -n 12 " + Workdir.EXPLOIT_LOG
                            + " 2>/dev/null").trim();
                } catch (Throwable ignored) {
                }
            }
            final String own = diag;
            ui.post(() -> {
                running = false;
                addLog("run finished: " + outcome.summary(exit) + "\n" + tailText(shown));
                if (!own.isEmpty()) {
                    addLog("the exploit's own log, last lines:\n" + own);
                }
                if (record != null) {
                    addLog("record: " + record.describe());
                }
                if (record == null && exit == 0 && !outcome.finished && !outcome.swapped
                        && !outcome.root && !outcome.manager) {
                    addLog("warning: the run exited cleanly but printed nothing this"
                            + " build understands - the exploit's output may have changed,"
                            + " and the verdict above is only what the log parser could see");
                }
                boolean ok = record != null ? record.ok() : outcome.ok();
                boolean partial = record != null
                        ? record.swapped() && !record.ok() : outcome.partial();
                if (ok) {
                    settings().edit()
                            .putBoolean(KEY_EXPLOIT_RAN, true)
                            .putLong(KEY_EXPLOIT_RAN_AT, System.currentTimeMillis())
                            .putString(KEY_EXPLOIT_SECONDS, record != null && record.seconds > 0
                                    ? String.format(Locale.US, "%.1f", record.seconds)
                                    : outcome.seconds)
                            .putString(KEY_EXPLOIT_BOOT, Boot.id())
                            .apply();
                    toast("Root, manager live");
                } else if (record != null && record.refused()) {
                    toast("parked".equals(record.detail)
                            ? "An anchor is still held this boot \u00b7 reboot first"
                            : "The exploit refused: this boot already fired");
                } else if (record != null && record.stopped()) {
                    toast("Stopped in " + record.label()
                            + " \u00b7 the run did not come back");
                } else if (partial) {
                    toast(outcome.swapped || (record != null && record.swapped())
                            ? "Credentials swapped, manager did not come up"
                            : "Root, manager did not come up");
                } else if (record != null && record.failed()) {
                    toast("Failed in " + record.label()
                            + (record.detail.isEmpty() ? "" : " (" + record.detail + ")"));
                } else if (exit == 1) {
                    toast("The exploit refused: this boot already fired");
                } else if (exit == 3) {
                    toast("An anchor is still held this boot \u00b7 reboot first");
                } else if (exit == 2) {
                    toast("The profile was rejected");
                } else {
                    toast(exit < 0 ? "Run did not finish" : "Run failed (exit " + exit + ")");
                }
                probeFired();
                refreshActions();
            });
        }).start();
    }

    /**
     * Follows the log file while the run is in flight. A stage appears only once
     * the exploit has flushed that line, so the card can sit on the clock and
     * then jump; the verdict at the end comes from the whole output the run
     * returns, not from this.
     */
    private void startWatcher() {
        Thread watcher = new Thread(() -> {
            while (running) {
                String probe = null;
                try {
                    probe = service.run(Workdir.probe());
                } catch (Throwable ignored) {
                    /* A busy or gone service must not end the watch. */
                }
                int at = probe == null ? -1 : probe.indexOf(Workdir.PROBE_SPLIT);
                RunStatus record = RunStatus.parse(at < 0 ? probe : probe.substring(0, at));
                String log = probe == null || at < 0 ? null
                        : probe.substring(at + Workdir.PROBE_SPLIT.length());
                /* The record names the step the exploit is in; the log is what
                 * an older payload leaves behind instead. */
                final String stage = record != null ? record.label() : RunOutcome.stage(log);
                ui.post(() -> {
                    if (!running) {
                        return;
                    }
                    if (stage != null) {
                        runStage = stage;
                    }
                    renderStatus();
                });
                try {
                    Thread.sleep(WATCH_MS);
                } catch (InterruptedException e) {
                    return;
                }
            }
        });
        watcher.setDaemon(true);
        watcher.start();
    }

    private void clearWorkdir() {
        if (!bound || service == null) {
            toast("Connect Shizuku first");
            return;
        }
        workdirClear.setEnabled(false);
        addLog("clearing " + Workdir.PATH);
        new Thread(() -> {
            String output;
            try {
                output = Workdir.clear(service);
            } catch (Throwable t) {
                output = t.toString();
            }
            final boolean cleared = output != null && output.trim().isEmpty();
            final String shown = output;
            ui.post(() -> {
                if (cleared) {
                    settings().edit().putBoolean(KEY_WORKDIR_CLEARED, true).apply();
                    addLog("cleared " + Workdir.PATH);
                    toast("Cleared");
                } else {
                    addLog("clear failed: " + shown);
                    toast("Clear failed: " + tailText(shown));
                }
                refreshPayloadUi();
            });
        }).start();
    }

    /**
     * Connect is only useful while the service is not bound, and the run is
     * only possible once it is. Disabled buttons are dimmed by hand because
     * their colors are single-state lists, which the theme cannot grey out.
     */
    /**
     * The buttons follow the card. Once the exploit has run there is nothing
     * left for either of them to do this boot, so both go dim: the manager holds
     * root, and the app's part is over until the machine reboots.
     */
    /**
     * The buttons follow the card. A run consumes the boot the moment the
     * exploit records it, so Run is finished after any run, and both are
     * finished once the manager holds root.
     */
    private void refreshActions() {
        if (connectButton == null) {
            return;
        }
        boolean success = !running && exploitRanAt() > 0;
        boolean blocked = running || success || fired;
        boolean runnable = !blocked && bound && serviceVersion == IUserService.VERSION;
        runButton.setEnabled(runnable);
        runButton.setAlpha(runnable ? 1f : 0.38f);
        boolean connectable = !running && !success && !runnable;
        connectButton.setEnabled(connectable);
        connectButton.setAlpha(connectable ? 1f : 0.38f);
        if (exploitState != null) {
            if (running) {
                exploitState.setText("Following the run in " + Workdir.RUN_LOG);
            } else if (success) {
                exploitState.setText("The manager holds root \u00b7 reboot to start over");
            } else if (fired) {
                exploitState.setText("This boot has fired \u00b7 reboot to run again");
            } else if (bound && serviceVersion != IUserService.VERSION) {
                exploitState.setText("Service is from another build (version "
                        + serviceVersion + ") \u00b7 press Connect again");
            } else {
                exploitState.setText("Exploit has not run yet");
            }
        }
        renderStatus();
    }

    /** One download block: the information, the link field, Prepare, the state. */
    private static final class PayloadCard {
        LinearLayout card;
        MaterialButton prepare;
        TextView status;
    }

    private PayloadCard prepareCard(String information, View.OnClickListener click) {
        PayloadCard holder = new PayloadCard();
        LinearLayout card = card();
        card.setPadding(dp(16), dp(16), dp(16), dp(16));

        TextView info = new TextView(this);
        info.setText(information);
        info.setTextColor(cOnSurfaceVariant);
        info.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        info.setLineSpacing(dp(3), 1f);
        card.addView(info);

        card.addView(spacer(12));
        MaterialButton prepare = compactButton("Prepare", click);
        card.addView(prepare);

        card.addView(spacer(10));
        TextView status = new TextView(this);
        status.setTextColor(cOnSurfaceVariant);
        status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        status.setLineSpacing(dp(2), 1f);
        card.addView(status);

        holder.card = card;
        holder.prepare = prepare;
        holder.status = status;
        return holder;
    }

    /**
     * The repository the releases come from, and the list itself. Fetch is the
     * only thing here that touches the network, and what it returns is cached,
     * so the page opens on the last known list instead of asking again.
     */
    private LinearLayout repositoryCard() {
        LinearLayout card = card();
        card.setPadding(dp(16), dp(16), dp(16), dp(16));

        TextView info = new TextView(this);
        info.setText("The releases of this repository, newest first. Fetch reads them"
                + " from its GitHub API and keeps the list on disk: the dropdown is filled"
                + " from that cache when the page opens, so it survives a restart and the"
                + " API is only asked when you press Fetch.");
        info.setTextColor(cOnSurfaceVariant);
        info.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        info.setLineSpacing(dp(3), 1f);
        card.addView(info);
        card.addView(spacer(12));

        TextView url = new TextView(this);
        url.setText(ReleaseFeed.REPO_URL);
        url.setTextIsSelectable(true);
        url.setTypeface(Typeface.MONOSPACE);
        url.setTextColor(cOnSurface);
        url.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        GradientDrawable field = new GradientDrawable();
        field.setColor(cSurfaceContainerHighest);
        field.setCornerRadius(dp(14));
        url.setBackground(field);
        url.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.addView(url);
        card.addView(spacer(12));

        releaseFetch = compactButton("Fetch Releases", v -> fetchReleases());
        card.addView(releaseFetch);
        card.addView(spacer(12));

        releaseSpinner = new Spinner(this);
        GradientDrawable spinnerField = new GradientDrawable();
        spinnerField.setColor(cSurfaceContainerHighest);
        spinnerField.setCornerRadius(dp(14));
        releaseSpinner.setBackground(spinnerField);
        releaseSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (spinnerSyncing) {
                    return;
                }
                String tag = position > 0 && position - 1 < releases.size()
                        ? releases.get(position - 1).tag : "";
                if (tag.equals(selectedTag())) {
                    return;
                }
                settings().edit().putString(KEY_RELEASE, tag).apply();
                addLog(tag.isEmpty()
                        ? "release: none selected"
                        : "release selected: " + tag);
                refreshPayloadUi();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        card.addView(releaseSpinner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        card.addView(spacer(10));

        repoStatus = new TextView(this);
        repoStatus.setTextColor(cOnSurfaceVariant);
        repoStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        repoStatus.setLineSpacing(dp(2), 1f);
        card.addView(repoStatus);
        return card;
    }

    /** Fills the dropdown from {@link #releases}, keeping the saved choice selected. */
    private void bindReleases() {
        if (releaseSpinner == null) {
            return;
        }
        List<String> labels = new ArrayList<>();
        labels.add("No release selected");
        for (ReleaseFeed.Entry entry : releases) {
            labels.add(entry.label());
        }
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_item, labels) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                return styleSpinner(super.getView(position, convertView, parent));
            }

            @Override
            public View getDropDownView(int position, View convertView, ViewGroup parent) {
                return styleSpinner(super.getDropDownView(position, convertView, parent));
            }
        };
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinnerSyncing = true;
        releaseSpinner.setAdapter(adapter);
        String tag = selectedTag();
        int position = 0;
        for (int i = 0; i < releases.size(); i++) {
            if (releases.get(i).tag.equals(tag)) {
                position = i + 1;
                break;
            }
        }
        releaseSpinner.setSelection(position);
        /* The spinner reports the selection it was given from the queue, after
         * this method returns, so the flag has to clear behind that report. */
        releaseSpinner.post(() -> spinnerSyncing = false);
        refreshPayloadUi();
    }

    private View styleSpinner(View view) {
        if (view instanceof TextView) {
            TextView text = (TextView) view;
            text.setTextColor(cOnSurface);
            text.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            text.setPadding(dp(14), dp(12), dp(14), dp(12));
        }
        return view;
    }

    private String selectedTag() {
        return settings().getString(KEY_RELEASE, "");
    }

    private ReleaseFeed.Entry selectedRelease() {
        String tag = selectedTag();
        for (ReleaseFeed.Entry entry : releases) {
            if (entry.tag.equals(tag)) {
                return entry;
            }
        }
        return null;
    }

    /** The line under the dropdown: what is cached, and what the choice is. */
    private String repoSummary() {
        if (releases.isEmpty()) {
            return "Nothing cached yet. Press Fetch to read the release list.";
        }
        long at = ReleaseFeed.cachedAt(this);
        String when = at > 0
                ? new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date(at))
                : "unknown";
        String tag = selectedTag();
        return releases.size() + " release(s), newest first \u00b7 fetched " + when
                + (tag.isEmpty() ? " \u00b7 nothing selected yet" : " \u00b7 using " + tag);
    }

    private void fetchReleases() {
        if (releaseFetch == null) {
            return;
        }
        releaseFetch.setEnabled(false);
        releaseFetch.setAlpha(0.38f);
        addLog("fetching releases from " + ReleaseFeed.REPO_URL);
        new Thread(() -> {
            List<ReleaseFeed.Entry> fetched = null;
            String failure = null;
            try {
                fetched = ReleaseFeed.fetch();
                ReleaseFeed.cache(this, fetched);
            } catch (Throwable t) {
                failure = t.getMessage() == null ? t.toString() : t.getMessage();
            }
            final List<ReleaseFeed.Entry> list = fetched;
            final String error = failure;
            ui.post(() -> {
                releaseFetch.setEnabled(true);
                releaseFetch.setAlpha(1f);
                if (error != null) {
                    addLog("release list failed: " + error);
                    toast("Fetch failed: " + error);
                } else {
                    releases.clear();
                    releases.addAll(list);
                    bindReleases();
                    addLog("release list: " + list.size() + " release(s), newest first");
                    toast(list.isEmpty() ? "No releases" : list.size() + " release(s)");
                }
                refreshPayloadUi();
            });
        }).start();
    }

    private void prepareRelease() {
        String tag = selectedTag();
        if (tag.isEmpty()) {
            toast("Select a release first");
            return;
        }
        if (!bound) {
            toast("Connect Shizuku first");
            return;
        }
        releasePrepare.setEnabled(false);
        addLog("preparing " + tag);
        new Thread(() -> {
            PayloadStore.Result result = PayloadStore.fetchRelease(this, tag);
            ui.post(() -> {
                if (result.ok()) {
                    addLog("release " + tag + (result.cached ? " already cached: " : " ready: ")
                            + PayloadStore.EXPLOIT + " "
                            + PayloadStore.describe(PayloadStore.exploit(this, tag)) + ", "
                            + PayloadStore.PROFILE + " "
                            + PayloadStore.describe(PayloadStore.profile(this, tag)));
                    toast(result.cached
                            ? "Release " + tag + " was already cached"
                            : "Release " + tag + " ready");
                } else {
                    addLog("release " + tag + " failed: " + result.error);
                    toast("Failed: " + result.error);
                }
                refreshPayloadUi();
            });
        }).start();
    }

    /**
     * Prepare has two conditions, and both are about the run rather than the
     * download: a release chosen, because the tag names the directory, and the
     * user service bound, because the pair only leaves the app through it.
     */
    private void refreshPayloadUi() {
        if (releaseStatus == null) {
            return;
        }
        String tag = selectedTag();
        ReleaseFeed.Entry entry = selectedRelease();
        boolean connected = bound;
        boolean chosen = !tag.isEmpty();
        /* A release the list already knows to be incomplete cannot be prepared;
         * one the cache has not seen yet is given the benefit of the doubt. */
        boolean usable = entry == null || entry.hasAssets;

        boolean prepareReady = connected && chosen && usable;
        releasePrepare.setEnabled(prepareReady);
        releasePrepare.setAlpha(prepareReady ? 1f : 0.38f);

        if (repoStatus != null) {
            repoStatus.setText(repoSummary());
        }
        if (workdirClear != null) {
            workdirClear.setEnabled(connected);
            workdirClear.setAlpha(connected ? 1f : 0.38f);
            workdirStatus.setText(!connected
                    ? "Connect Shizuku first: clearing needs the user service."
                    : setting(KEY_WORKDIR_CLEARED, false)
                    ? "Cleared. The next run creates " + Workdir.PATH
                            + " again and copies both files."
                    : "Left in place between runs: a run reuses it while the hashes match.");
        }

        StringBuilder text = new StringBuilder();
        if (!chosen) {
            text.append("No release selected. Choose one in the repository card below;"
                    + " Prepare stays disabled until then.");
        } else if (!connected) {
            text.append(tag).append(": connect Shizuku first, Prepare stays disabled until"
                    + " the user service is bound.");
        } else if (!usable) {
            text.append(tag).append(": that release has no ").append(PayloadStore.ASSET_EXPLOIT)
                    .append(" or no ").append(PayloadStore.ASSET_PROFILE)
                    .append(", so there is nothing to prepare. Pick another one.");
        } else if (PayloadStore.exists(this, tag)) {
            text.append(tag).append(" \u00b7 ")
                    .append(PayloadStore.EXPLOIT).append(' ')
                    .append(PayloadStore.describe(PayloadStore.exploit(this, tag))).append('\n')
                    .append(PayloadStore.PROFILE).append(' ')
                    .append(PayloadStore.describe(PayloadStore.profile(this, tag)));
        } else {
            text.append(tag).append(": not downloaded yet. Press Prepare.");
        }
        releaseStatus.setText(text);
    }

    private BottomNavigationView buildBottomNav() {
        BottomNavigationView bar = new BottomNavigationView(this);
        bar.getMenu().add(0, 1, 0, "Home").setIcon(R.drawable.ic_home);
        bar.getMenu().add(0, 2, 0, "Log").setIcon(R.drawable.ic_log);
        bar.getMenu().add(0, 3, 0, "Exploit").setIcon(R.drawable.ic_exploit);
        bar.getMenu().add(0, 4, 0, "Settings").setIcon(R.drawable.ic_settings);
        bar.setOnItemSelectedListener(item -> {
            showTab((int) item.getItemId() - 1);
            return true;
        });
        bar.setBackgroundColor(cSurfaceContainer);
        int[][] states = {{android.R.attr.state_checked}, {}};
        ColorStateList tint = new ColorStateList(states,
                new int[]{cOnSurface, cOnSurfaceVariant});
        bar.setItemIconTintList(tint);
        bar.setItemTextColor(tint);
        bar.setItemActiveIndicatorColor(ColorStateList.valueOf(cSecondaryContainer));
        bar.setItemRippleColor(ColorStateList.valueOf(
                (cOnSurface & 0x00FFFFFF) | 0x1F000000));
        nav = bar;
        return bar;
    }

    private void showTab(int index) {
        if (inShowTab) {
            return;
        }
        inShowTab = true;
        homePage.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        logPage.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        exploitPage.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        settingsPage.setVisibility(index == 3 ? View.VISIBLE : View.GONE);
        if (index == 2) {
            refreshPayloadUi();
        }
        if (index == 3) {
            refreshSettingsInfo();
        }
        try {
            if (nav != null && nav.getSelectedItemId() != index + 1) {
                nav.setSelectedItemId(index + 1);
            }
        } finally {
            inShowTab = false;
        }
    }

    // ------------------------------------------------------------- widgets

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    /** Resolves the Material You color roles from the (dynamic) theme. */
    private void initColors() {
        cSurface = token(com.google.android.material.R.attr.colorSurface);
        cSurfaceContainer = token(
                com.google.android.material.R.attr.colorSurfaceContainer);
        cSurfaceContainerHighest = token(
                com.google.android.material.R.attr.colorSurfaceContainerHighest);
        cOnSurface = token(com.google.android.material.R.attr.colorOnSurface);
        cOnSurfaceVariant = token(
                com.google.android.material.R.attr.colorOnSurfaceVariant);
        cOutlineVariant = token(
                com.google.android.material.R.attr.colorOutlineVariant);
        cPrimary = token(com.google.android.material.R.attr.colorPrimary);
        cOnPrimary = token(com.google.android.material.R.attr.colorOnPrimary);
        cSecondaryContainer = token(
                com.google.android.material.R.attr.colorSecondaryContainer);
        cOnSecondaryContainer = token(
                com.google.android.material.R.attr.colorOnSecondaryContainer);
    }

    private int token(int attr) {
        TypedValue value = new TypedValue();
        if (!getTheme().resolveAttribute(attr, value, true)) {
            return 0xFFFFFFFF;
        }
        return value.data;
    }

    private LinearLayout page() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(cSurface);
        return page;
    }

    private LinearLayout scrollBody(LinearLayout page) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(16), dp(20), dp(28));
        scroll.addView(body, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        return body;
    }

    /** Home header: the rounded display face, then a quiet subtitle. */
    private LinearLayout brandHeader(String subtitle) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        AppTitleView name = new AppTitleView(this);
        name.setText("Birrii Lab");
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        TextView sub = new TextView(this);
        sub.setText(subtitle);
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        header.addView(name);
        header.addView(spacer(6));
        header.addView(sub);
        return header;
    }

    /** Keeps the pages clear of whatever sits at the bottom: tabs or keyboard. */
    private void applyPageMargins(int bottomPx) {
        for (LinearLayout page : new LinearLayout[]{homePage, logPage, settingsPage}) {
            if (page == null) {
                continue;
            }
            ViewGroup.LayoutParams params = page.getLayoutParams();
            if (params instanceof FrameLayout.LayoutParams) {
                FrameLayout.LayoutParams fill = (FrameLayout.LayoutParams) params;
                if (fill.bottomMargin != bottomPx) {
                    fill.bottomMargin = bottomPx;
                    page.setLayoutParams(fill);
                }
            }
        }
    }

    /** Scrolls the field being typed in above the keyboard. */
    private void bringFocusIntoView() {
        View focused = getCurrentFocus();
        if (focused == null) {
            return;
        }
        focused.post(() -> focused.requestRectangleOnScreen(
                new Rect(0, 0, focused.getWidth(), focused.getHeight() + dp(24)), false));
    }

    private View spacer(int height) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(height)));
        return view;
    }

    private View hspace(int width) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(dp(width), 1));
        return view;
    }

    private void addSection(LinearLayout body, String title) {
        body.addView(spacer(26));
        TextView label = new TextView(this);
        label.setText(title.toUpperCase(Locale.US));
        label.setTextColor(cOnSurfaceVariant);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        label.setTypeface(Typeface.DEFAULT_BOLD);
        label.setLetterSpacing(0.14f);
        body.addView(label);
        body.addView(spacer(10));
    }

    private LinearLayout card() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(cardBackground(cSurfaceContainer));
        return card;
    }

    /** M3 filled tonal card: surface container low, soft 20dp corners. */
    private LinearLayout hintCard(String text) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(cSurfaceContainer);
        bg.setCornerRadius(dp(20));
        bg.setStroke(dp(1), cOutlineVariant);
        card.setBackground(bg);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        TextView body = new TextView(this);
        body.setText(text);
        body.setTextColor(cOnSurfaceVariant);
        body.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        body.setLineSpacing(dp(3), 1f);
        card.addView(body);
        return card;
    }

    private GradientDrawable cardBackground(int color) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(20));
        return drawable;
    }

    private MaterialButton styledButton(int themeOverlay) {
        return new MaterialButton(
                new android.view.ContextThemeWrapper(this, themeOverlay), null,
                com.google.android.material.R.attr.materialButtonStyle);
    }

    private MaterialButton decorate(MaterialButton button, int minHeight,
                                    View.OnClickListener click) {
        button.setMinHeight(dp(minHeight));
        button.setOnClickListener(click);
        button.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        return button;
    }

    private MaterialButton primaryButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_FilledButton);
        button.setText(text);
        button.setBackgroundTintList(ColorStateList.valueOf(cPrimary));
        button.setTextColor(cOnPrimary);
        button.setRippleColor(ColorStateList.valueOf(
                (cOnPrimary & 0x00FFFFFF) | 0x33000000));
        return decorate(button, 56, click);
    }

    private MaterialButton tonalButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_TonalButton);
        button.setText(text);
        button.setBackgroundTintList(ColorStateList.valueOf(cSecondaryContainer));
        button.setTextColor(cOnSecondaryContainer);
        button.setRippleColor(ColorStateList.valueOf(
                (cOnSecondaryContainer & 0x00FFFFFF) | 0x33000000));
        return decorate(button, 56, click);
    }

    private MaterialButton compactButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_TonalButton);
        button.setText(text);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        button.setBackgroundTintList(ColorStateList.valueOf(cSecondaryContainer));
        button.setTextColor(cOnSecondaryContainer);
        return decorate(button, 44, click);
    }

    /** Round status glyph: a solid tonal circle with a high-contrast mark. */
    private void styleBadge(String text, int glyphColor, int circleColor) {
        if (statusBadge == null) {
            return;
        }
        statusBadge.setText(text);
        statusBadge.setTextColor(glyphColor);
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(circleColor);
        statusBadge.setBackground(bg);
    }

    private TextView addRow(LinearLayout parent, String label, String value,
                            boolean divider) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(dp(18), dp(13), dp(18), dp(13));

        TextView name = new TextView(this);
        name.setText(label);
        name.setTextColor(cOnSurfaceVariant);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        name.setLetterSpacing(0.1f);

        TextView val = new TextView(this);
        val.setText(value);
        val.setTextColor(cOnSurface);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        val.setLineSpacing(dp(2), 1f);

        row.addView(name);
        row.addView(spacer(4));
        row.addView(val);
        parent.addView(row);
        if (divider) {
            View line = new View(this);
            line.setBackgroundColor(cOutlineVariant);
            LinearLayout.LayoutParams lineParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 1);
            lineParams.leftMargin = dp(18);
            lineParams.rightMargin = dp(18);
            parent.addView(line, lineParams);
        }
        return val;
    }

    // ------------------------------------------------------------ plumbing

    private void toast(String text) {
        ui.post(() -> Toast.makeText(this, text, Toast.LENGTH_SHORT).show());
    }

    private static String tailText(String text) {
        String trimmed = text.trim();
        return trimmed.length() > 300
                ? trimmed.substring(trimmed.length() - 300) : trimmed;
    }

    private void copyLog() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Birrii Lab",
                        logText.getText()));
                addLog("log copied");
            }
        } catch (Throwable t) {
            addLog("copy failed: " + t);
        }
    }

    /**
     * Drops the Shizuku listeners when the activity goes away. They hold a
     * reference to this instance and are static in the library, so a rotation
     * would otherwise leak the old activity and keep firing into it.
     */
    @Override
    protected void onDestroy() {
        running = false;
        try {
            Shizuku.removeBinderReceivedListener(binderReceivedListener);
            Shizuku.removeBinderDeadListener(binderDeadListener);
            Shizuku.removeRequestPermissionResultListener(permissionListener);
        } catch (Throwable ignored) {
        }
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshDetails();
        refreshSettingsInfo();
    }

    private void addLog(String text) {
        String stamp = clock.format(new Date());
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\n")) {
            sb.append(stamp).append("  ").append(line).append('\n');
        }
        Log.i(TAG, text.replace('\n', ' '));
        ui.post(() -> {
            if (logText != null) {
                logText.append(sb.toString());
            }
            if (logScroll != null) {
                logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
            }
        });
    }
}
