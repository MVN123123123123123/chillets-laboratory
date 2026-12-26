# Supported devices

A profile matches a **kernel build**, not a device name: the app picks the `conf`
for `uname -r` and page size and refuses to run when nothing matches.

```bash
adb shell getprop ro.product.device
adb shell uname -r
adb shell getconf PAGESIZE
```

| Status | Meaning |
|---|---|
| **tested** | Full chain run on hardware. |
| **verified in QEMU** | F7–F11 ran against the factory kernel in `qemu-system-aarch64`. |
| **untested** | Profile exists, never run. |
| **unsupported by configuration** | The kernel cannot be exploited (no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, or the exec path dequeues the timers too early); profile stays in `conf/cve-2026-98260/unsupported/` and is not shipped. |

## CVE-2026-98260 (timer)

### Google

| Device | Kernel | Status |
|---|---|---|
| Pixel 10 (`frankel`), 10 Pro (`blazer`), 10 Pro XL (`mustang`), 10 Pro Fold (`rango`) | `6.12.81-android16-6-ge0dafbce8d5c-ab16588451` | 4K/16K, verified in QEMU; `blazer` tested 2026-12-04 |
| Pixel 11 (`cubs`), 11 Pro (`grizzly`), 11 Pro XL (`kodiak`), 11 Pro Fold (`yogi`) | `6.12.81-android16-6-gda51e9e59a3c-ab16583845` | 4K/16K, verified in QEMU |
| Pixel 10 (`frankel`), 10 Pro (`blazer`), 10 Pro XL (`mustang`), 10 Pro Fold (`rango`) | `6.12.81-android16-6-g4a1a020d156e-ab16388316` | 4K/16K, verified in QEMU; `blazer` tested |
| Pixel 11 (`cubs`), 11 Pro (`grizzly`), 11 Pro XL (`kodiak`), 11 Pro Fold (`yogi`) | `6.12.81-android16-6-gf5369e7496cb-ab16467452` | 4K/16K, verified in QEMU |
| Pixel 11 (`cubs`), 11 Pro (`grizzly`), 11 Pro XL (`kodiak`), 11 Pro Fold (`yogi`) | `6.12.69-android16-6-g70777328ed0e-ab16108597-4k` | verified in QEMU |
| Pixel 10 (`frankel`), 10 Pro (`blazer`), 10 Pro XL (`mustang`), 10 Pro Fold (`rango`) | `6.6.127-android15-8-g91d825611104-ab16252310-4k` | verified in QEMU; `blazer` tested (flaky) |
| Pixel 8 Pro (`husky`) | `6.1.176-android14-11-g8bc4db3e2da0-ab16799669` | 4K/16K, verified in QEMU |
| Pixel 6a (`bluejay`), 7 (`panther`), 7 Pro (`cheetah`), 7a (`lynx`), 8 (`shiba`), 8 Pro (`husky`), 8a (`akita`), 9 (`tokay`), 9 Pro (`caiman`), 9 Pro XL (`komodo`), 9a (`tegu`), 9 Pro Fold (`comet`), Fold (`felix`), Tablet (`tangorpro`) | `6.1.172-android14-11-g685790ab5382-ab16614533` | 4K/16K, verified in QEMU; `bluejay` tested 2026-12-04 |
| Pixel 10a (`stallion`) | `6.1.172-android14-11-g7275f8d02a81-ab16585500` | 4K/16K, verified in QEMU |
| Pixel 6a, 7, 7 Pro, 7a, 8, 8 Pro, 8a, 9, 9 Pro, 9 Pro XL, 9a, 9 Pro Fold, Fold, Tablet, 10a | `6.1.172-android14-11-g8d0115b07367-ab16385437` | 4K/16K, verified in QEMU; `lynx` tested 2026-11-16 |
| Pixel 6 (`oriole`), 6 Pro (`raven`), 6a, 7, 7 Pro, 7a, Fold, Tablet, 8, 8 Pro, 8a, 9, 9 Pro, 9 Pro XL, 9 Pro Fold, 9a, 10a | `6.1.162-android14-11-g9dd05ae3a1de-ab16261587` | 4K/16K, verified in QEMU; `lynx` tested 2026-11-16, `stallion` tested 2026-11-28, `tegu` tested, `bluejay` tested (flaky) |

### Samsung

Samsung confs pin `device_model`; the banner alone is not unique, so each SKU
is its own profile under `conf/cve-2026-98260/samsung/`.

| Device | Model | Kernel | Status |
|---|---|---|---|
| Galaxy A06 | SM-A066B, SM-A066E, SM-A066M | `6.18.21-android17-5` | verified in QEMU |
| Galaxy F06 | SM-E066B (`E066BXXS9DZK2`) | `6.18.21-android17-5` | verified in QEMU |
| Galaxy A07 | SM-A076B, SM-A076E, SM-A076M | `6.18.21-android17-5` | verified in QEMU |
| Galaxy A15 | SM-A1560, SM-A156B, SM-A156E, SM-A156L, SM-A156M, SM-A156U, SM-A156W | `6.18.21-android17-5` | verified in QEMU |
| Galaxy A07 | SM-A075F, SM-A075M, SM-A077F | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A15 | SM-A155F, SM-A155M, SM-A155N | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A16 | SM-A165F, SM-A165M, SM-A165N | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A16 | SM-A165F (`A165FXXSCEZL2`) | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A07 | SM-A075F (`A075FXXS8DZL1`) | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A17 | SM-A175F, SM-A175N | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A24 | SM-A245N | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A57 | SM-A5760, SM-A576B, SM-A576S, SM-A576U, SM-A576W | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A25 | SM-A2560, SM-A256B, SM-A256E, SM-A256N, SM-A256U | `6.6.127-android15-8` | verified in QEMU |
| Galaxy A26 | SM-A266M | `6.6.127-android15-8` | verified in QEMU |
| Galaxy A34 | SM-A3460, SM-A346B, SM-A346E, SM-A346M, SM-A346N | `6.6.127-android15-8` | verified in QEMU |
| Galaxy A56 | SM-A5660, SM-A566B, SM-A566E, SM-A566S, SM-A566W | `6.6.127-android15-8` | verified in QEMU |
| Galaxy S26 FE | SM-S741B | `6.6.127-android15-8` | verified in QEMU |
| Galaxy S25 Edge | SM-S937B | `6.6.127-android15-8` | verified in QEMU |
| Galaxy S25 Ultra | SM-S938B (`S938BXXSEDZL1`) | `6.6.127-android15-8` | verified in QEMU |
| Galaxy S26 | SM-S942U (`S942USQS7BZL5`) | `6.12.69-android16-6` | verified in QEMU |
| Galaxy A27 | SM-A2760, SM-A276B, SM-A276U | `6.6.118-android15-8` | verified in QEMU |
| Galaxy A36 | SM-A3660, SM-A366B, SM-A366E, SM-A366N, SM-A366U, SM-A366W | `6.6.118-android15-8` | verified in QEMU |
| Galaxy S24 FE | SM-S721B | `6.1.162-android14-11` | verified in QEMU |
| Galaxy A37 | SM-A3760, SM-A376B, SM-A376E, SM-A376N, SM-A376U, SM-A376W | `6.1.162-android14-11` | verified in QEMU |
| Galaxy A55 | SM-A5560, SM-A556B, SM-A556E, SM-A556S | `6.1.162-android14-11` | verified in QEMU |
| Galaxy S24 / S26 Ultra | SM-S921N / SM-S948U | `6.1.162-android14-11` | untested |
| Galaxy A15 5G (legacy) | SM-A1560 | `5.15.189-android13-8` | unsupported by configuration |
| Galaxy S23 | SM-S911B | `5.15.197-android13-8` | unsupported by configuration |
| Galaxy S23 FE | SM-S711B | `5.10.240-android12-9` | unsupported by configuration |

### Xiaomi and Redmi

| Device | Kernel | Status |
|---|---|---|
| Xiaomi 18 Pro (`hongkong`), 18 Pro Max (`madrid`) | `6.18.21-android17-5-g284297031c53-abogki555938958-4k` | verified in QEMU |
| Xiaomi 18 Fold (`lhasa`), Pad 9 Pro Max (`yingtian`) | `6.18.21-android17-5-g805aa6adea19-abogki565292102-4k` | verified in QEMU |
| Redmi K100 Pro / POCO F9 Pro (`athens`), K100 Pro Max / POCO F9 Ultra (`songyuan`), Xiaomi 17T Pro (`warhol`) | `6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k` | verified in QEMU |
| Xiaomi 17 Pro Max (`popsicle`) | `6.12.69-android16-6-g43b5ab7e247d-abogki558343811-4k` | verified in QEMU |
| Xiaomi 17 (`pudding`), 17 Pro (`pandora`), 17 Ultra (`nezha`), 17 Max (`byron`) | `6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k` | verified in QEMU |
| Redmi Note 15 4G (`spinel`) | `6.12.69-android16-6-g014ca48a80ee-ab15889839-4k` | verified in QEMU |
| Redmi Note 17 Pro Max 5G (`brussels`) | `6.12.69-android16-6-g586bfab1b9c5-abogki537510563-4k` | verified in QEMU |
| Redmi Note 15 Pro 4G (`charoite`) | `6.12.30-android16-5-g6e872b4863d6-ab13847919-4k` | verified in QEMU |
| Xiaomi 15 (`dada`, OS3) | `6.6.118-android15-8-gc44b714366cc-abogki519650608-4k` | verified in QEMU |
| Xiaomi 15 (`dada`, OS4), Xiaomi 15T Pro (`klimt`, OS4), Redmi Turbo 4 Pro / POCO F7 (`onyx`, OS4) | `6.6.118-android15-8-g0908354dac1b-ab16143355-4k` | verified in QEMU; `klimt` tested 2026-12-20 |
| Redmi Note 15 5G (`kunzite`), Redmi Turbo 4 Pro / POCO F7 (`onyx`, OS3) | `6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k` | verified in QEMU |
| Redmi Note 17 5G (`mist`) | `6.6.118-android15-8-g666ad52b8230-ab15657065-4k` | verified in QEMU |
| Redmi Note 17 Pro 5G (`iolite`) | `6.6.118-android15-8-gb9cc6ec16bc8-abogki536571621-4k` | verified in QEMU |
| Xiaomi 15 Pro (`haotian`), Redmi K80 Pro (`miro`), Xiaomi 15 Ultra (`xuanyuan`) | `6.6.118-android15-8-gf72a02f47f4b-abogki551678766-4k` | verified in QEMU |
| Xiaomi 15T Pro (`klimt`, OS3) | `6.6.118-android15-8-g30c6145e49e0-ab15416827-4k` | verified in QEMU |
| Xiaomi 17T (`chagall`) / Redmi Turbo 5 (`klee`) | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | verified in QEMU |
| Xiaomi 14 Ultra (`aurora`) | `6.1.157-android14-11-g2b8d37d00a12-mi` | verified in QEMU |
| Redmi K80 / POCO F7 Pro (`zorn`) | `6.1.157-android14-11-g2de7246565ac-mi` | verified in QEMU |
| MIX Fold 4 (`goku`) | `6.1.157-android14-11-g5655d633b31a-mi` | verified in QEMU |
| Redmi Note 15 Pro+ 5G (`flourite`) | `6.1.138-android14-11-g0c3d559bcd85-ab14529422` | verified in QEMU |
| Redmi Note 15 Pro 5G (`lapis`) | `6.1.138-android14-11-g51f8c580613d-ab13911623` | verified in QEMU |
| Redmi K70E / POCO X6 Pro (`duchamp`), Xiaomi 14T Pro / Redmi K70 Ultra (`rothko`) | `6.1.138-android14-11-g6ab8c9a86a33-ab14396278` | verified in QEMU |
| Xiaomi 14T (`degas`) | `6.1.138-android14-11-g44bda9e8f6e9-ab13792638` | verified in QEMU |
| Redmi Note 17 4G (`zephyr`) | `5.15.194-android13-8-00015-gf5526d1116e5-ab15004895` | unsupported by configuration |
| Redmi K70 / POCO F6 Pro (`vermeer`) | `5.15.194-android13-8-00019-gf4321180a397-ab15212794` | unsupported by configuration |
| Redmi Note 13 Pro+ 5G (`zircon`) | `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` | unsupported by configuration |
| Redmi Note 13 Pro 5G / POCO X6 5G (`garnet`) | `5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284` | unsupported by configuration |

### OPPO and OnePlus

| Device | Model | Kernel | Status |
|---|---|---|---|
| Find X9, X9 Pro, X9 (CN), X9 Pro (CN), X9 Ultra | CPH2797, CPH2791, PLG110, PLJ110, CPH2841 | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | verified in QEMU |
| Pad mini | OPD2515 | `6.12.69-android16-6-g242e1a07f878-ab15865446-4k` | untested |
| OnePlus Pad 2 | OPD2403 | `6.1.157-android14-11-o-g3ea239305afa` | verified in QEMU |
| Pad mini | OPD2515 | `6.12.58-android16-6-g7704a1ae279b-ab15213644-4k` | untested |
| Find X8 | CPH2651 | `6.6.118-android15-8-gebdfad32d749-ab15099304-4k` | verified in QEMU |
| Find X8 Pro, Find X8 (CN), Find X8 Pro (CN), Find X9s, OnePlus 13 | CPH2659, PKB110, PKC110, CPH2671, CPH2653 | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | verified in QEMU; OnePlus 13 tested 2026-11-27 |
| Find X8s (CN), Find X8 Ultra (CN) | PKT110, PKJ110 | `6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k` | verified in QEMU |

### vivo

| Device | Model | Kernel | Status |
|---|---|---|---|
| X200, X200 Pro, X200 Pro mini, X200s | PD2415, PD2405, PD2419, PD2458 | `6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k` | verified in QEMU; X200 Pro mini tested 2026-12-20 |
| X200 Ultra | PD2454 | `6.6.127-android15-8-g468e81627094-abogki530796776-4k` | verified in QEMU |
| iQOO 13 | PD2408 | `6.6.127-android15-8-g24b70dd1cb81-abogki543627741-4k` | verified in QEMU |
| X Fold5 | PD2436 | `6.1.172-android14-11-maybe-dirty` | verified in QEMU |

### Honor

| Device | Model | Kernel | Status |
|---|---|---|---|
| MagicPad 4 | YLE-W09 (EEA) | `6.12.58-android16-6-g09eda8c8505a-ab15950084-4k` | verified in QEMU |

### realme

| Device | Model | Kernel | Status |
|---|---|---|---|
| realme (CN) | RMX6699 | `6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k` | untested |

### Meizu

| Device | Model | Kernel | Status |
|---|---|---|---|
| Meizu 21 Pro | MEIZU 21 Pro | `6.1.25-android14-11-maybe-dirty` | untested |
| Meizu 22 | MEIZU 22 | `6.6.66-android15-8-maybe-dirty-4k` | untested |

## CVE-2026-143466 (UAR466)

| Device | Kernel | Status |
|---|---|---|
| Pixel 7a (`lynx`) | `6.1.172-android14-11-g8d0115b07367-ab16385437` | tested 2026-12-26 |

## CVE-2026-145930 (DirtyWrap)

DirtyWrap is switched off in this build: the app does not select these
profiles and the shipped binary has no DirtyWrap endgame. The rows below stay
as the porting record for turning it back on (`ProfileRules.DIRTYWRAP_ENABLED`
and `scripts/build-timer.sh --with-dirtywrap`).

Every kernel below also has a timer profile, and automatic selection runs the
timer first, so DirtyWrap needs **Settings -> Exploit settings -> Change
exploit -> Use DirtyWrap** (or a pinned profile). Profiles are
`conf/cve-2026-145930/<kernel>.conf`. Evidence is `insmod tls.ko` plus a non-zero
`setup` `changed=` in QEMU as uid 2000; no device run yet. All ten are proven
that way. Eight use the build's own `system_dlkm` copy; `charoite` uses
`tanzanite`'s (same banner, pin verified) and `gb1422e39c313` uses the
`gec30016c2cfd` module, because no vendor still serves PND110 `A.51`.
`changed=` counts payload bytes that differ from the busybox the harness copies
in as the stand-in ELF, so only `changed>0` matters.

| Kernel | Devices |
|---|---|
| `6.6.118-android15-8-g0908354dac1b-ab16143355-4k` | Xiaomi 15 (`dada`), Xiaomi 15T Pro (`klimt`) |
| `6.6.118-android15-8-gb1422e39c313-abogki552867473-4k` | OPPO Reno17 Pro (PND110), Reno16 Pro (PMK110), Reno16 / Reno16t (PMM110) |
| `6.6.118-android15-8-ge10635625ae9-abogki577807702-4k` | OPPO Reno17 (PYK110) |
| `6.6.118-android15-8-gec30016c2cfd-abogki573470180-4k` | OPPO Find X10 E (PNA110), Reno17 Pro (PND110, newer builds) |
| `6.12.30-android16-5-g6e872b4863d6-ab13847919-4k` | Redmi Note 15 Pro 4G (`charoite`), OS3.0.304.0 only — OS4.0.9.0 moves to `6.12.69-…g0a1dc0413ec7` with `# CONFIG_TLS is not set` |
| `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k` | vivo S60 Vitality Edition (PD2572) |
| `6.12.58-android16-6-g690108013dcc-abogki576129896-4k` | iQOO 15R (PD2536) |
| `6.12.58-android16-6-g925a103d123c-ab15898589-4k` | OPPO A7 Pro Max (PYC110) |
| `6.12.58-android16-6-gdd6fd5c98918-abogki543627742-4k` | vivo X300 FE (PD2527), vivo S50 Pro mini (PD2527), vivo Y600 Pro / Y600s Pro (PD2561 / V2527A / V2561A) |
| `6.12.58-android16-6-o-g30e3d33e669d-4k` | OPPO A6 Pro Global / India (CPH2799) |

## Profile matching rules

- `release` must equal `uname -r`; a trailing `-4k` is optional on both sides.
  `release_prefix` matches at `-` boundaries and is what Samsung profiles use.
- `page_size` must equal `sysconf(_SC_PAGESIZE)`. A profile without it is a 4K
  profile, not a wildcard.
- `conf/cve-2026-98260/dirty/` profiles also pin `device_model`,
  `android_release` and `sdk_int`, and fail closed without them.
- `conf/cve-2026-98260/samsung/` is only scanned in Samsung mode; a profile
  whose `device_model` names the device beats an unpinned one.
- The top level is scanned before `dirty/`, so a generic profile wins.
- A device name alone never selects a profile; the kernel build is the identity.
