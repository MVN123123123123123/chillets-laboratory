package dev.birrii.lab;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The exploit binary and the profile it was built for, one directory per
 * release tag under {@code files/payload}.
 *
 * A tag names a release, and both assets are fetched together into that tag's
 * directory: either both land or neither does, because a mismatched pair is
 * worse than no pair - the profile describes the kernel the exploit was built
 * for. One directory per tag is what makes a version worth caching: a release
 * already on disk is not downloaded again, and switching between two of them
 * costs nothing.
 */
final class PayloadStore {

    static final String REPO = "birrii/CVE-2026-99491";
    static final String RELEASE_BASE = "https://github.com/" + REPO + "/releases/download/";

    /** Asset names inside the release. */
    static final String ASSET_EXPLOIT = "exp";
    static final String ASSET_PROFILE = "profile.json";

    /** Names in a tag's payload directory. */
    static final String EXPLOIT = "exploit";
    static final String PROFILE = "profile.json";

    private static final String HASHES = "payload.sha256";

    private static final Pattern VERSION = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    private static final long MAX_BYTES = 64L * 1024 * 1024;

    /** Null error means both files are in place. */
    static final class Result {
        final String error;
        /** True when the release was already on disk, so nothing was fetched. */
        final boolean cached;

        private Result(String error, boolean cached) {
            this.error = error;
            this.cached = cached;
        }

        static Result success() {
            return new Result(null, false);
        }

        static Result cached() {
            return new Result(null, true);
        }

        static Result failed(String error) {
            return new Result(error, false);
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

    /** The directory holding one directory per release tag. */
    static File root(Context context) {
        return new File(context.getFilesDir(), "payload");
    }

    static File dir(Context context, String tag) {
        return new File(root(context), tag);
    }

    static File exploit(Context context, String tag) {
        return new File(dir(context, tag), EXPLOIT);
    }

    static File profile(Context context, String tag) {
        return new File(dir(context, tag), PROFILE);
    }

    private static File hashes(Context context, String tag) {
        return new File(dir(context, tag), HASHES);
    }

    /** Cheap enough for the UI thread: are both files there at all? */
    static boolean exists(Context context, String tag) {
        return tag != null && !tag.isEmpty()
                && exploit(context, tag).isFile() && profile(context, tag).isFile();
    }

    /**
     * Hashes of one tag's pair, one "&lt;sha256&gt; &lt;name&gt;" line each, the shape
     * sha256sum prints. A run copies the pair to /data/local/tmp/cve99491 and
     * compares against this, so a pair left over from another release is not run
     * by mistake.
     */
    static String storedHash(Context context, String tag, String name) {
        File file = hashes(context, tag);
        if (!file.isFile()) {
            return null;
        }
        try {
            for (String line : Files.readAllLines(file.toPath(), StandardCharsets.UTF_8)) {
                String[] parts = line.trim().split("\\s+", 2);
                if (parts.length == 2 && parts[1].equals(name)) {
                    return parts[0];
                }
            }
        } catch (IOException ignored) {
            return null;
        }
        return null;
    }

    /** Whether one tag's pair is on disk and still matches the hashes recorded with it. */
    static boolean verify(Context context, String tag) {
        if (!exists(context, tag)) {
            return false;
        }
        String exploitHash = storedHash(context, tag, EXPLOIT);
        String profileHash = storedHash(context, tag, PROFILE);
        if (exploitHash == null || profileHash == null) {
            return false;
        }
        try {
            return exploitHash.equalsIgnoreCase(sha256(exploit(context, tag)))
                    && profileHash.equalsIgnoreCase(sha256(profile(context, tag)));
        } catch (IOException e) {
            return false;
        }
    }

    static String sha256(File file) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 is missing from this device", e);
        }
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte b : digest.digest()) {
            hex.append(String.format(Locale.US, "%02x", b));
        }
        return hex.toString();
    }

    private static void recordHashes(Context context, String tag) throws IOException {
        String text = sha256(exploit(context, tag)) + " " + EXPLOIT + "\n"
                + sha256(profile(context, tag)) + " " + PROFILE + "\n";
        Files.write(hashes(context, tag).toPath(), text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Blocking: call from a worker thread. A tag already on disk is not fetched
     * again, which is the whole point of one directory per release.
     */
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
        if (verify(context, tag)) {
            return Result.cached();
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
            File directory = dir(context, tag);
            if (!directory.isDirectory() && !directory.mkdirs()) {
                return Result.failed("could not create " + directory);
            }
            Files.move(stagedExploit.toPath(), exploit(context, tag).toPath(),
                    StandardCopyOption.REPLACE_EXISTING);
            Files.move(stagedProfile.toPath(), profile(context, tag).toPath(),
                    StandardCopyOption.REPLACE_EXISTING);
            recordHashes(context, tag);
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

    /**
     * Removes what the single-directory layout left behind: the pair at the root
     * of the payload directory, its hash file and the profile backups. One
     * directory per tag supersedes all three.
     */
    static void dropLegacy(Context context) {
        File[] files = root(context).listFiles();
        if (files != null) {
            for (File file : files) {
                if (file.isFile()) {
                    file.delete();
                }
            }
        }
        deleteTree(new File(context.getFilesDir(), "payload-backup"));
        new File(context.getFilesDir(), "payload.sha256").delete();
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
        return size + " \u00b7 " + when;
    }
}
