package dev.birrii.lab;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * The releases of the exploit repository, newest first.
 *
 * The list is fetched from the GitHub API only when the user asks for it, and
 * what came back is written to disk: an unauthenticated caller gets sixty
 * requests an hour, and the dropdown has to be right rather than live. The page
 * therefore opens on the cached list and a fetch replaces it.
 */
final class ReleaseFeed {

    /** Shown on the page; the API endpoint is derived from the same repository. */
    static final String REPO_URL = "https://github.com/" + PayloadStore.REPO;

    private static final String API = "https://api.github.com/repos/" + PayloadStore.REPO
            + "/releases?per_page=100";
    private static final long MAX_BYTES = 4L * 1024 * 1024;

    static final class Entry {
        final String tag;
        final long published;
        final boolean prerelease;
        /** Whether the release carries both assets a run needs. */
        final boolean hasAssets;

        Entry(String tag, long published, boolean prerelease, boolean hasAssets) {
            this.tag = tag;
            this.published = published;
            this.prerelease = prerelease;
            this.hasAssets = hasAssets;
        }

        /** "v1 · 2026-12-31", and why a release cannot be prepared when it cannot. */
        String label() {
            StringBuilder text = new StringBuilder(tag);
            if (published > 0) {
                text.append(" \u00b7 ").append(new SimpleDateFormat("yyyy-MM-dd", Locale.US)
                        .format(new Date(published)));
            }
            if (prerelease) {
                text.append(" \u00b7 pre-release");
            }
            if (!hasAssets) {
                text.append(" \u00b7 no ").append(PayloadStore.ASSET_EXPLOIT).append('/')
                        .append(PayloadStore.ASSET_PROFILE);
            }
            return text.toString();
        }
    }

    private static final Comparator<Entry> NEWEST_FIRST = (a, b) -> {
        int byDate = Long.compare(b.published, a.published);
        return byDate != 0 ? byDate : b.tag.compareTo(a.tag);
    };

    private ReleaseFeed() {
    }

    private static File cacheFile(Context context) {
        return new File(context.getFilesDir(), "releases.json");
    }

    /** What the last fetch left behind, newest first, or an empty list. */
    static List<Entry> cached(Context context) {
        File file = cacheFile(context);
        if (!file.isFile()) {
            return new ArrayList<>();
        }
        try {
            String text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            return parse(text);
        } catch (Exception e) {
            return new ArrayList<>();
        }
    }

    /** When that fetch happened, or 0. */
    static long cachedAt(Context context) {
        File file = cacheFile(context);
        if (!file.isFile()) {
            return 0;
        }
        try {
            String text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            return new JSONObject(text).optLong("fetched", 0);
        } catch (Exception e) {
            return 0;
        }
    }

    static void cache(Context context, List<Entry> releases) throws IOException {
        try {
            JSONArray items = new JSONArray();
            for (Entry entry : releases) {
                JSONObject item = new JSONObject();
                item.put("tag", entry.tag);
                item.put("published", entry.published);
                item.put("prerelease", entry.prerelease);
                item.put("assets", entry.hasAssets);
                items.put(item);
            }
            JSONObject root = new JSONObject();
            root.put("fetched", System.currentTimeMillis());
            root.put("releases", items);
            Files.write(cacheFile(context).toPath(),
                    root.toString().getBytes(StandardCharsets.UTF_8));
        } catch (JSONException e) {
            throw new IOException(e.getMessage(), e);
        }
    }

    private static List<Entry> parse(String text) throws JSONException {
        JSONArray items = new JSONObject(text).optJSONArray("releases");
        List<Entry> releases = new ArrayList<>();
        if (items == null) {
            return releases;
        }
        for (int i = 0; i < items.length(); i++) {
            JSONObject item = items.getJSONObject(i);
            String tag = item.optString("tag", "");
            if (!tag.isEmpty()) {
                releases.add(new Entry(tag, item.optLong("published", 0),
                        item.optBoolean("prerelease", false),
                        item.optBoolean("assets", false)));
            }
        }
        Collections.sort(releases, NEWEST_FIRST);
        return releases;
    }

    /** Blocking: call from a worker thread. Throws with a message worth showing. */
    static List<Entry> fetch() throws IOException {
        String body = get(API);
        List<Entry> releases = new ArrayList<>();
        try {
            JSONArray array = new JSONArray(body);
            for (int i = 0; i < array.length(); i++) {
                JSONObject release = array.getJSONObject(i);
                if (release.optBoolean("draft", false)) {
                    continue;
                }
                String tag = release.optString("tag_name", "");
                if (tag.isEmpty()) {
                    continue;
                }
                List<String> names = new ArrayList<>();
                JSONArray assets = release.optJSONArray("assets");
                for (int a = 0; assets != null && a < assets.length(); a++) {
                    names.add(assets.getJSONObject(a).optString("name", ""));
                }
                releases.add(new Entry(tag, published(release.optString("published_at", "")),
                        release.optBoolean("prerelease", false),
                        names.contains(PayloadStore.ASSET_EXPLOIT)
                                && names.contains(PayloadStore.ASSET_PROFILE)));
            }
        } catch (JSONException e) {
            throw new IOException("the API answered something that is not a release list", e);
        }
        Collections.sort(releases, NEWEST_FIRST);
        return releases;
    }

    private static long published(String stamp) {
        try {
            return Instant.parse(stamp).toEpochMilli();
        } catch (RuntimeException e) {
            return 0;
        }
    }

    private static String get(String link) throws IOException {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(link).openConnection();
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(20000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent", "BirriiLab");
            connection.setRequestProperty("Accept", "application/vnd.github+json");
            int code = connection.getResponseCode();
            if (code == 403 || code == 429) {
                throw new IOException("rate limited (HTTP " + code
                        + "): the list is cached, try again later");
            }
            if (code == 404) {
                throw new IOException("HTTP 404: " + PayloadStore.REPO
                        + " is not visible without a token");
            }
            if (code / 100 != 2) {
                throw new IOException("HTTP " + code);
            }
            StringBuilder text = new StringBuilder();
            try (InputStream in = connection.getInputStream()) {
                byte[] buffer = new byte[16 * 1024];
                int read;
                long total = 0;
                while ((read = in.read(buffer)) != -1) {
                    total += read;
                    if (total > MAX_BYTES) {
                        throw new IOException("the answer is larger than 4 MB");
                    }
                    text.append(new String(buffer, 0, read, StandardCharsets.UTF_8));
                }
            }
            return text.toString();
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }
}
