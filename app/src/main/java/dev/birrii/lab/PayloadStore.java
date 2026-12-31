package dev.birrii.lab;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The two files the lab works with, kept side by side in one directory that
 * holds nothing else: the exploit binary and the profile JSON.
 *
 * Both come from one GitHub release, so they are fetched together: a version
 * names the release and the two assets are staged in the cache directory
 * first. Either both land in the payload directory or neither does, because a
 * mismatched pair is worse than no pair - the profile describes the kernel the
 * exploit was built for.
 *
 * A new profile never lands on top of the old one: the old copy goes to the
 * backup directory under a timestamped name first.
 */
final class PayloadStore {

    static final String REPO = "birrii/CVE-2026-99491";
    static final String RELEASE_BASE = "https://github.com/" + REPO + "/releases/download/";

    /** Asset names inside the release. */
    static final String ASSET_EXPLOIT = "exp";
    static final String ASSET_PROFILE = "profile.json";

    /** Names in the payload directory. */
    static final String EXPLOIT = "exploit";
    static final String PROFILE = "profile.json";

    private static final Pattern VERSION = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    private static final long MAX_BYTES = 64L * 1024 * 1024;

    /** Null error means both files are in place. */
    static final class Result {
        final String error;

        private Result(String error) {
            this.error = error;
        }

        static Result success() {
            return new Result(null);
        }

        static Result failed(String error) {
            return new Result(error);
        }

        boolean ok() {
            return error == null;
        }
    }

    private PayloadStore() {
    }

    static String releaseUrl(String base, String version, String asset) {
        return base + version + "/" + asset;
    }

    static File dir(Context context) {
        return new File(context.getFilesDir(), "payload");
    }

    static File backups(Context context) {
        return new File(context.getFilesDir(), "payload-backup");
    }

    static File exploit(Context context) {
        return new File(dir(context), EXPLOIT);
    }

    static File profile(Context context) {
        return new File(dir(context), PROFILE);
    }

    /** Blocking: call from a worker thread. */
    static Result fetchRelease(Context context, String version) {
        return fetchRelease(context, RELEASE_BASE, version);
    }

    /** The base is a parameter so the release host can be pointed elsewhere. */
    static Result fetchRelease(Context context, String base, String version) {
        String tag = version == null ? "" : version.trim();
        if (!VERSION.matcher(tag).matches()) {
            return Result.failed("the version may only hold letters, digits, dot, dash"
                    + " and underscore");
        }
        File staging = new File(context.getCacheDir(), "release-" + tag);
        try {
            deleteTree(staging);
            if (!staging.mkdirs()) {
                return Result.failed("could not create " + staging);
            }
            File stagedExploit = new File(staging, EXPLOIT);
            File stagedProfile = new File(staging, PROFILE);
            String exploitError = fetch(releaseUrl(base, tag, ASSET_EXPLOIT), stagedExploit);
            if (exploitError != null) {
                return Result.failed(ASSET_EXPLOIT + ": " + exploitError);
            }
            String profileError = fetch(releaseUrl(base, tag, ASSET_PROFILE), stagedProfile);
            if (profileError != null) {
                return Result.failed(ASSET_PROFILE + ": " + profileError);
            }
            File directory = dir(context);
            if (!directory.isDirectory() && !directory.mkdirs()) {
                return Result.failed("could not create " + directory);
            }
            backUpProfile(context);
            Files.move(stagedExploit.toPath(), exploit(context).toPath(),
                    StandardCopyOption.REPLACE_EXISTING);
            Files.move(stagedProfile.toPath(), profile(context).toPath(),
                    StandardCopyOption.REPLACE_EXISTING);
            purge(directory);
            return Result.success();
        } catch (IOException e) {
            return Result.failed(e.toString());
        } finally {
            deleteTree(staging);
        }
    }

    /** Returns null when the file landed, or why it did not. */
    private static String fetch(String link, File target) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(link).openConnection();
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(30000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent", "BirriiLab");
            int code = connection.getResponseCode();
            if (code / 100 != 2) {
                return "HTTP " + code;
            }
            long total = 0;
            try (InputStream in = connection.getInputStream();
                 OutputStream out = new FileOutputStream(target)) {
                byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    total += read;
                    if (total > MAX_BYTES) {
                        return "larger than 64 MB";
                    }
                    out.write(buffer, 0, read);
                }
            }
            if (total == 0) {
                return "the server sent no data";
            }
            return null;
        } catch (IOException e) {
            return e.toString();
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static void backUpProfile(Context context) throws IOException {
        File current = profile(context);
        if (!current.isFile()) {
            return;
        }
        File directory = backups(context);
        if (!directory.isDirectory() && !directory.mkdirs()) {
            throw new IOException("could not create " + directory);
        }
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
        File copy = new File(directory, "profile-" + stamp + ".json");
        for (int attempt = 2; copy.exists(); attempt++) {
            copy = new File(directory, "profile-" + stamp + "-" + attempt + ".json");
        }
        Files.copy(current.toPath(), copy.toPath());
    }

    /** Leaves the payload directory holding exactly the exploit and the profile. */
    private static void purge(File directory) {
        File[] files = directory.listFiles();
        if (files == null) {
            return;
        }
        for (File file : files) {
            String name = file.getName();
            if (EXPLOIT.equals(name) || PROFILE.equals(name)) {
                continue;
            }
            deleteTree(file);
        }
    }

    private static void deleteTree(File file) {
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    deleteTree(child);
                }
            }
        }
        file.delete();
    }

    /** "1.2 MB · 18:40", or "missing". */
    static String describe(File file) {
        if (file == null || !file.isFile()) {
            return "missing";
        }
        long bytes = file.length();
        String size;
        if (bytes < 1024) {
            size = bytes + " B";
        } else if (bytes < 1024 * 1024) {
            size = (bytes / 1024) + " KB";
        } else {
            size = String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0));
        }
        String when = new SimpleDateFormat("HH:mm", Locale.US)
                .format(new Date(file.lastModified()));
        return size + " · " + when;
    }
}
