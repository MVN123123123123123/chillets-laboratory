# Birrii Lab — base

A minimal Android app that runs its privileged work through a **Shizuku user
service**. Nothing else: the screen is a status card, the device rows and the
kernel rows, plus a log. It is the starting point for a new tool, not a tool
itself.

The app process is `untrusted_app`, so it cannot read tracefs, `/proc` entries
owned by system, or run a shell. `UserService` is started by Shizuku as the
shell user (`uid 2000`, `u:r:shell:s0`) and hands the app exactly two things:

```aidl
String run(String command);   // one command through /system/bin/sh
String info();                // uid, kernel, pagesize, selinux, seccomp
```

## What is in the box

| Part | What it does |
|---|---|
| `MainActivity` | Base GUI: status card, **Connect Shizuku**, device rows, kernel rows, log tab |
| `UserService` | The shell-side implementation behind the AIDL above |
| `ShizukuStarter` | Starts Shizuku without leaving the app: over the loopback ADB channel, then through `su` |
| `AdbLocal` / `AdbKey` | Minimal ADB client for `127.0.0.1` and the RSA key adbd expects |
| `BinderKickActivity` | Second, invisible process that makes the server push its binder |
| `AppTitleView` | The rounded display face used for the app title |

## Screens

Four tabs: **Home**, **Log**, **Exploit**, **Settings**.

**Home** — status card, two actions, then the facts:

| Card | Meaning |
|---|---|
| Not connected | Shizuku is not running, or access has not been granted |
| Ready | Shizuku connected and the user service bound |

**Run Exploit** stays dimmed until the user service is bound; **Connect Shizuku**
is the reverse - it dims once the service is bound, because there is nothing
left for it to do.

The user service carries an AIDL version, and the record it lives in is keyed
by a tag that holds the version *and* the install time, so every reinstall gets
a process of its own; the version is also part of the process name. Shizuku keys its records by package and tag, so a
build with a different version gets a record of its own, a process of its own,
and code from the APK that is actually installed. Bumping only `.version()`
would ask Shizuku to replace the record instead, and the old binder can still
deliver its callbacks afterwards - Shizuku's own source warns about exactly
that, and a connect can then land on the previous build's process, which
answers `null` to every method it does not know. The version is checked after
connecting through `info()`, which every version of the interface has, so it
answers even from a process that predates `version()` - an unknown transaction
there reads back as 0 and would otherwise look like a merely old service. A
mismatch keeps Run disabled and says which version answered, rather than
crashing in the middle of a copy, and the log records the pid and the apk the
answering process was started from.

A run works from the shell-side copy of the pair, `/data/local/tmp/cve99491`,
and always as the shell user: the service asks `id -u` first and refuses to go
on unless it answers 2000. The chain is fixed anyway - Shizuku starts the
service as uid 2000, the files are 0700 and owned by it - but a run under the
wrong identity would look exactly like an exploit that failed.

- the files are pushed there only when the sha256 of what already sits there no
  longer matches `files/payload.sha256`, so every run after the first moves
  nothing;
- the copy goes through the user service: it opens the file, the app writes the
  bytes through the descriptor, then the service makes it executable and renames
  it onto the final name. The rename is atomic, so a half-written file never
  becomes the runnable one, and the service returns the sha256 of what landed;
- the command is

  ```
  rm -f /data/local/tmp/cve99491.run.log
  cd /data/local/tmp/cve99491 && ./exploit --mode=real_cred \
      --profile ./profile.json --manager com.sukisu.nova \
      > /data/local/tmp/cve99491.run.log 2>&1
  rc=$?; echo "[exit $rc]"; cat /data/local/tmp/cve99491.run.log
  ```

  The mode and the manager package are fixed for now. The output goes to a file
  beside the working directory, so the app can read it while the run is still
  going and still receive the whole text when it returns. The exit line is
  printed before the log, so it survives a log that ends early.

That directory survives reboots and even uninstalls, which is exactly why the
hash check is there: a pair left over from an older release must not be run by
mistake.

Home tracks two states only: the exploit has run, or it has not. The state is
read from the exploit's own lines, not from its exit status, because a run can
exit 0 on a path that never reached the manager:

| Line | What it proves |
|---|---|
| `[+] cred == real_cred` | the credentials were swapped |
| `[+] exec late-load in place (cred == real_cred)` | handed on to the manager's library with the swap in place |
| `[*] module Live after N polls` and `[*] policy patch rc=0` | the manager's module is loaded and the policy patched |
| `uid=0(root) gid=0(root) ... context=u:r:ksu:s0` | the shell ended as root in the manager's context |
| `[+] TOTAL_SECONDS=` | the run reached its own last line |

**The card carries one subject at a time.** While a run is in flight it says
what the run is doing and counts the seconds, read from the run's log; Shizuku's
state is not shown at all, because the run is the only thing that matters then.
A successful run freezes the card on `Exploit ran successfully`, with the time,
the seconds and the note that it holds until the next reboot - and dims both
buttons, since the manager holds root and the app has nothing left to do.

That record is per boot. The kernel's `boot_id` is stored with the result and
compared on the next start, so the card comes back to the Shizuku state after a
reboot, when everything the run arranged is gone.

The card follows the exploit's own record, not only its own. `exp.bootid` in the
working directory is written before the exploit arms anything, and it is what the
exploit itself checks before refusing a second run in the same boot. The app
reads that file and compares it with the boot it is in, so:

- a run that succeeds freezes the card on the success state;
- a run that fails still consumes the boot, because the kernel state it touched
  is what the exploit will not touch again - the card says the exploit has
  already fired and leaves Run dimmed until a reboot;
- a run started from a shell, with the app never involved, is honoured too.

**The record comes first.** Before each step the exploit writes
`/data/local/tmp/cve99491/status`: one line, replaced whole, fsynced and renamed
into place, so a reader never sees half of it:

```
stage=late-load result=begin seconds=12.4 pid=23177 detail=
```

`result` is `ok` when the step reported back, `begin` while it is in progress,
`fail` with a short `detail`, and `refused` for the two cases where the exploit
declines before touching anything. The app reads that file instead of guessing
from prose, and the watch reads it while the run is in flight - it moves the
moment a step is entered, while the log only moves once a step has flushed a
line.

It exists for the one case the log cannot cover: a phone that goes down mid-run
takes the pipe the log was written to with it. After the reboot the record still
says `stage=oracle result=begin`, which is the difference between "it failed"
and "it died in the uinput oracle". The verdicts follow from it: `done` + `ok` is
success, `begin` is a run that never came back, `refused` is a refusal and not a
failure, and anything past the credential swap without a `done` is reported as
root without a manager.

The exit status is read too, for a payload that predates the record: 0 done, 1
this boot already fired, 2 the profile was rejected, 3 an anchor is still held,
41 the in-place exec failed. When the record is there it wins, because a run that
dies in the oracle exits 1 and the code alone would call that "already fired".

Root and the manager together are what counts as success. Swapped credentials
without the module are a partial run: the toast says so, Home stays as it was,
and the log keeps the lines that stopped it, since a phone that panics mid-run
leaves its output cut off at the same place. The exit status stays in the log
line as well - it says how far a failing run did not get, which the markers
alone cannot.

Device rows: model, device, Android release, ABI, page size.
Kernel rows: kernel release, SELinux mode, seccomp mode, shell uid/domain.

**Log** — app and shell-service activity, with Copy and Clear.

**Exploit** — the payload a run needs, and where it runs from. Two cards: the
release that is going to be prepared, and the repository the releases come from.

**Repository** names the source once, `https://github.com/birrii/CVE-2026-99491`,
and offers **Fetch Releases**, which reads the release list from that
repository's GitHub API, keeps the newest first and writes it to
`files/releases.json`. The dropdown is filled from that file when the page
opens, so the list survives a restart and the API is only asked when the button
is pressed - an unauthenticated caller gets sixty requests an hour, and the list
has to be right rather than live. The tag you pick is saved the moment you pick
it, so returning to the page lands on the same release, and the row under the
dropdown names it.

**Prepare** is enabled by two things, and neither is about the download itself:
a release chosen, because the tag is the directory name, and the user service
bound, because the pair only leaves the app through it. A release the list
already knows to be missing `exp` or `profile.json` is refused with the reason
instead of a failed transfer.

Prepare takes the tag and fetches the two assets of that release:

```
https://github.com/birrii/CVE-2026-99491/releases/download/<tag>/exp
https://github.com/birrii/CVE-2026-99491/releases/download/<tag>/profile.json
```

One directory per release, so a version is cached rather than downloaded again:

```
files/payload/
├── v1/
│   ├── exploit          the release asset `exp`, renamed
│   ├── profile.json     always this name
│   └── payload.sha256   one `<sha256> <name>` line per file, as sha256sum prints
└── v2/
    └── ...
files/releases.json      the release list, with when it was fetched
```

A tag whose pair is already on disk and still matches `payload.sha256` is not
fetched at all: Prepare reports it as cached. Switching between two prepared
releases costs nothing, and a run copies the pair of the chosen tag.

Both files of a release land together: they are staged in the cache directory
first, so a release missing an asset, or a transfer that dies halfway, leaves
the pair already in place untouched.

Under them, **Clear Working Directory** removes the payload pair from
`/data/local/tmp/cve99491`; the next run copies both files again, and the row says so
until that happens. What the exploit wrote there itself stays: `exp.bootid`, its
record of the boot it fired in, and `exp2.log`, its own log. The record is what
makes a second run in the same boot refuse to start, so clearing it would open
exactly the door the exploit closes - the app removes the payload, not the
exploit's memory.

**Settings** — what the app remembers between launches:

| Setting | Default | Effect |
|---|---|---|
| Connect on launch | on | Bind the user service when the screen opens, when Shizuku is running and access is granted. The Connect button always connects, whatever this says |
| Log service round trips | off | Write every `info()` call, and how long it took, to the log |

**Reset ADB key** replaces the RSA key offered on the localhost ADB
channel; the device then has to authorize the new key before Shizuku can be
started over ADB. The About rows show version, app id, whether a key is stored,
and the current Shizuku state.

## Requirements

- Android 12 or newer (`minSdk 30`).
- [Shizuku](https://shizuku.rikka.app/) installed and running. Press **Connect
  Shizuku**: it starts the server when it is not running, requests access and
  binds the user service.

## Build

```sh
./gradlew assembleDebug      # app/build/outputs/apk/debug/app-debug.apk
```

The debug APK is signed with a key the machine generates, so it installs as is
but a new build will not install over an older one - Android refuses an update
signed with a different key. Sign the release instead when the app has to be
updated in place.

### Signing

Four environment variables switch release signing on: `RELEASE_KEYSTORE` (path
to the keystore), `RELEASE_KEYSTORE_PASSWORD`, `RELEASE_KEY_ALIAS` and
`RELEASE_KEY_PASSWORD`. Without them the release build is unsigned and still
succeeds, so a clone builds without any setup.

`RELEASE_KEY_ALIAS` may be left out: the alias is read from the keystore, and
it has to be given only when the store holds more than one key.

In CI the keystore comes from the `KEYSTORE_BASE64` secret, with
`KEYSTORE_PASSWORD` and optionally `KEY_ALIAS` and `KEY_PASSWORD` alongside it.
The workflow decodes it into the runner's temp directory, lists the entries, and
runs `apksigner verify` before uploading, so an unsigned APK cannot pass as a
signed one.

```sh
keytool -genkeypair -keystore birrii.jks -storetype PKCS12 -alias birrii \
        -keyalg RSA -keysize 4096 -validity 10000 \
        -storepass 'change-me-123' -dname "CN=Birrii Lab, O=Birrii, C=VN"

base64 -w0 birrii.jks > birrii.jks.b64        # macOS: base64 -i birrii.jks -o birrii.jks.b64
gh secret set KEYSTORE_BASE64 -R birrii/birrii-lab < birrii.jks.b64
gh secret set KEYSTORE_PASSWORD -R birrii/birrii-lab --body 'change-me-123'
```

Things that cost a build each when they are wrong:

- `-storepass` must be at least six characters for PKCS12, and `-keypass` should
  be left alone: PKCS12 does not support a key password that differs from the
  store password, so keeping them equal avoids a keystore whose second password
  is silently not what you think it is.
- Give `gh secret set` the value with `--body`, or pipe it with `printf`
  without a newline. A secret typed through stdin ends in a newline, and the
  build reads that newline as part of the value. Everything is trimmed now, but
  a secret that differs only by whitespace is a bad hour to debug.
- The alias is whatever `-alias` said. The build reads it from the store and
  says which one it used, so it no longer has to be remembered - but if the
  store has several keys, `KEY_ALIAS` has to name one of them.
- Never commit the keystore (`*.jks` and `*.keystore` are ignored). Losing it
  means no further updates: Android refuses an APK signed with a different key.

### CI

A push to `main` alone does not build. `.github/workflows/build.yml` starts only
when the commit message carries `[build]`, and then builds both APKs and uploads
them as the `birrii-lab-apk` artifact. A manual run - `gh workflow run
build.yml`, or the Run workflow button on the Actions tab - always builds, which
is how a commit pushed without the suffix gets its APK afterwards.

The suffix is looked for anywhere in the commit message, body included, so a
body that mentions it builds as well. That is the harmless direction to be
wrong in: an extra build costs a run, a missed one leaves a commit with no APK.
A push that does not ask for a build still creates a run, which finishes in
seconds as skipped without a runner - and it no longer cancels a build that is
already running.

The build runs on JDK 25 with Gradle 9.9.4 and AGP 9.5.3. Java 25 needs Gradle
9.1 or newer to run the build itself; AGP 9.5 needs Gradle 9.6 and build-tools
36.0.0, so the version is pinned there. The runner installs platform 36 and
build-tools 36.0.0, which is also where `aidl` and `apksigner` come from, so no
Android SDK has to be present already.

The language level stays at 11 (`compileOptions` in `app/build.gradle`): the JDK
that runs Gradle and the Java version the code is compiled against are separate
choices, and raising the first does not require raising the second.

AGP 9 no longer accepts `<uses-sdk>` in the manifest for setting the SDK
versions, so `minSdk`, `targetSdk` and `compileSdk` live only in
`app/build.gradle`, and the manifest carries neither the tag nor a `package`
attribute - `namespace` is the one source of the application id.

Application id and namespace are `dev.birrii.lab`.

`dev.rikka.shizuku:api` and `:provider` come from Maven Central; `aidl` is
enabled in `app/build.gradle` because the service interface is defined in
`app/src/main/aidl/dev/birrii/lab`.

## Adding your own feature

1. Add the call to `IUserService` (and its implementation in `UserService`).
2. Bump `IUserService.VERSION` in the AIDL. It feeds the tag, the process name
   and `.version()`, so a new build gets a record and a process of its own
   instead of the one Shizuku cached for the previous build. Add the version to
   `info()` too, which is where the app reads it from.
3. Call it from the UI through `service`, and log the result with `addLog()`.

## License

MIT for the app code; see [LICENSE](LICENSE).
