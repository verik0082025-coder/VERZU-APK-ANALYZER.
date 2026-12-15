# VERZU APK ANALYZER

Offline-first APK static analyzer for Termux.

## Install

```bash
pkg update -y
pkg install -y python binutils git
 git clone https://github.com/verik0082025-coder/VERZU-APK-ANALYZER..git
cd VERZU-APK-ANALYZER.
```

## Run

```bash
python analyzer.py scan ~/T3MP3ST_decoded
```

Or scan an APK directly:

```bash
python analyzer.py scan /path/to/app.apk
```

Reports are written to `VERZU_REPORT/report.md` and `report.json`.

The scanner inventories files, searches Smali/XML/JSON/source for JNI, networking, authentication, updater and integrity evidence, and extracts ELF symbols/strings when `readelf` and `strings` are installed. Static matches are evidence, not proof of runtime behavior.
