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
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * The two files the lab works with, kept side by side in one directory that
 * holds nothing else: the exploit binary and the profile JSON.
 *
 * The directory is the contract. Everything that reads them looks in one place
 * and can assume both are there, so anything else that turns up in it is
 * removed, and a download lands in the cache directory first so a broken
 * transfer never leaves half a file where a whole one is expected.
 *
 * A new profile never lands on top of the old one: the old copy goes to the
 * backup directory under a timestamped name first, because a profile that came
 * from another device is the first thing to check when a run stops working.
 */
final class PayloadStore {

    static final String EXPLOIT = "exploit";
    static final String PROFILE = "profile.json";

    private static final long MAX_BYTES = 64L * 1024 * 1024;

    /** Either the file that is now in place, or the reason there is none. */
    static final class Result {
        final File file;
        final String error;

        private Result(File file, String error) {
            this.file = file;
            this.error = error;
        }

        static Result ok(File file) {
            return new Result(file, null);
        }

        static Result failed(String error) {
            return new Result(null, error);
        }

        boolean ok() {
            return error == null;
        }
    }

    private PayloadStore() {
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
    static Result download(Context context, String url, boolean asProfile) {
        String link = url == null ? "" : url.trim();
        if (!link.startsWith("https://") && !link.startsWith("http://")) {
            return Result.failed("the link must start with https:// or http://");
        }
        File directory = dir(context);
        if (!directory.isDirectory() && !directory.mkdirs()) {
            return Result.failed("could not create " + directory);
        }
        File temporary = new File(context.getCacheDir(), "payload-download");
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(link).openConnection();
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(30000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent", "BirriiLab");
            int code = connection.getResponseCode();
            if (code / 100 != 2) {
                return Result.failed("HTTP " + code);
            }
            long total = 0;
            try (InputStream in = connection.getInputStream();
                 OutputStream out = new FileOutputStream(temporary)) {
                byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    total += read;
                    if (total > MAX_BYTES) {
                        return Result.failed("the file is larger than 64 MB");
                    }
                    out.write(buffer, 0, read);
                }
            }
            if (total == 0) {
                return Result.failed("the server sent no data");
            }
            if (asProfile) {
                backUpProfile(context);
            }
            File target = asProfile ? profile(context) : exploit(context);
            if (target.exists() && !target.delete()) {
                return Result.failed("could not replace " + target.getName());
            }
            if (!temporary.renameTo(target)) {
                return Result.failed("could not move the download into place");
            }
            purge(directory);
            return Result.ok(target);
        } catch (IOException e) {
            return Result.failed(e.toString());
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
            if (temporary.exists() && !temporary.delete()) {
                temporary.deleteOnExit();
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

    /** "1.2 MB · 18:40", or "not downloaded". */
    static String describe(File file) {
        if (file == null || !file.isFile()) {
            return "not downloaded";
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
