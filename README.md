# 🐍 ViperScan

**ViperScan** is a Python-based command-line malware analysis tool designed for quick static analysis of suspicious files.

It combines local file analysis with optional **YARA** scanning and **VirusTotal** integration, providing useful information such as hashes, entropy, embedded indicators, binary metadata, and detection results directly from the terminal.

> **Current version:** 0.1.1

---

## ✨ Features

### 🔎 Static File Analysis

ViperScan can analyse individual files or entire directories and collect:

* File size and extension
* MIME type
* File format detection
* File entropy
* MD5 hash
* SHA-1 hash
* SHA-256 hash

Supported format detection currently includes:

* PE / Windows executables
* ELF / Linux executables
* Mach-O / macOS binaries
* ZIP archives
* PDF files
* Unknown/raw files

---

### 🧬 Binary Analysis

ViperScan performs additional analysis when a supported executable format is detected.

#### PE Files

* Architecture detection
* Windows subsystem information
* Compilation timestamp
* PE section analysis
* Section entropy
* Executable section detection
* Imported DLLs and functions
* Detection of interesting API imports
* Basic packed-binary indicators

Interesting APIs include functions commonly seen during malware analysis such as:

`VirtualAlloc`, `VirtualProtect`, `WriteProcessMemory`, `CreateRemoteThread`, `LoadLibrary`, `GetProcAddress`, and others.

#### ELF Files

* Architecture
* ELF file type
* Entry point
* Interpreter
* Linked libraries
* Section information

#### Mach-O Files

* CPU architecture
* Mach-O file type
* Loaded dynamic libraries
* Runtime paths
* Multi-architecture/FAT binary detection

---

### 📝 String & IOC Extraction

ViperScan extracts ASCII and UTF-16 strings and searches them for potentially useful indicators.

Currently detected indicators include:

* 🌐 URLs
* 📧 Email addresses
* 🌍 IPv4 addresses
* 🪟 Windows Registry paths
* ⚠️ Suspicious commands and API names

Examples of suspicious strings include:

```text
powershell
cmd.exe
rundll32
regsvr32
CreateRemoteThread
VirtualAlloc
WriteProcessMemory
/bin/sh
/bin/bash
```

---

### 🧪 YARA Support

ViperScan supports scanning files with custom **YARA rules**.

You can provide either:

* A single `.yar` / `.yara` file
* A directory containing multiple YARA rules

Example:

```bash
viperscan scan suspicious.exe --yara rules/
```

Or:

```bash
python -m viperscan scan suspicious.exe --yara rules/
```

YARA results include:

* Rule name
* Namespace
* Tags
* Rule metadata

> YARA functionality requires `yara-python`.

---

### 🌐 VirusTotal Integration

ViperScan can query the **VirusTotal API** for a scanned file.

```bash
viperscan scan suspicious.exe --vt
```

By default, if the file's SHA-256 hash is not already known to VirusTotal, ViperScan uploads the entire file for analysis. To only ever send the file's hash and never upload the file, use `--vt-hash-only`:

```bash
viperscan scan suspicious.exe --vt-hash-only
```

This is useful for files larger than VirusTotal's public upload limit, which would otherwise fail to upload.

VirusTotal results can include:

* Malicious detections
* Suspicious detections
* Undetected results
* Harmless results
* File type information

> ⚠️ **Privacy Warning:**
> Do not upload confidential, private, or sensitive files to VirusTotal. Files submitted to VirusTotal may be shared with security researchers and security vendors.

The current VirusTotal upload limit used by ViperScan is **32 MB**.

---

## 📁 Directory Scanning

ViperScan can scan an entire directory:

```bash
viperscan scan ./samples
```

Directory scanning is recursive by default.

Disable recursive scanning with:

```bash
viperscan scan ./samples --no-recursive
```

For detailed information about every file:

```bash
viperscan scan ./samples --verbose
```

---

## #️⃣ Hashing

ViperScan also provides a standalone hashing command.

```bash
viperscan hash suspicious.exe
```

Example output:

```text
MD5:    ...
SHA1:   ...
SHA256: ...
```

Directories can also be hashed:

```bash
viperscan hash ./samples
```

---

## 📊 Report Formats

ViperScan currently supports three output formats:

### Text

```bash
viperscan scan suspicious.exe
```

### JSON

```bash
viperscan scan suspicious.exe --format json
```

### CSV

```bash
viperscan scan suspicious.exe --format csv
```

Results can also be written directly to a file:

```bash
viperscan scan suspicious.exe --format json --output report.json
```

---

## 📏 File Size Limits

By default, ViperScan skips files larger than **32 MB**.

A custom limit can be supplied using:

```bash
viperscan scan ./samples --max-size 50000000
```

The value can be a raw byte count, or use a size suffix:

* `k` / `m` / `g` — kilobit / megabit / gigabit (SI, base 1000, ÷8 for bytes)
* `K` / `M` / `G` — kilobyte / megabyte / gigabyte (base 1024)

```bash
viperscan scan ./samples --max-size 50M
```

---

## 🛠️ Installation

### Requirements

* Python
* Poetry
* VirusTotal API key *(optional)*
* `yara-python` *(optional, required for YARA scanning)*

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/ViperScan.git
cd ViperScan
```

Install dependencies:

```bash
poetry install
```

Enter the Poetry environment or run commands through Poetry:

```bash
poetry run viperscan --help
```

ViperScan can also be executed as a Python module:

```bash
poetry run python -m viperscan --help
```

---

## 🔑 VirusTotal API Setup

Create a `.env` file in the project directory:

```env
VT_API_KEY=your_virustotal_api_key_here
```

ViperScan automatically loads the API key using `python-dotenv`.

> Never commit your `.env` file or API key to GitHub.

Make sure `.env` is included in `.gitignore`.

---

## 💻 Usage

General syntax:

```bash
viperscan COMMAND [OPTIONS]
```

Available commands:

```text
scan    Scan and analyse a file or directory
hash    Calculate hashes for a file or directory
```

View help:

```bash
viperscan --help
```

Scan help:

```bash
viperscan scan --help
```

---

## 🚀 Example

Perform local static analysis with YARA and VirusTotal:

```bash
viperscan scan suspicious.exe --yara rules/ --vt
```

Perform the same scan but only send the file's hash (no upload):

```bash
viperscan scan suspicious.exe --yara rules/ --vt-hash-only
```

Generate a JSON report:

```bash
viperscan scan suspicious.exe --yara rules/ --vt --format json --output report.json
```

Scan an entire directory:

```bash
viperscan scan ./samples --yara rules/ --verbose
```

---

## 🗂️ Project Structure

```text
viperscan/
├── __init__.py
├── __main__.py
├── binary.py
├── cli.py
├── files.py
├── hashing.py
├── report.py
├── scanner.py
├── sizeparse.py
├── strings.py
├── vt.py
└── yara_scan.py
```

The project is separated into modules so additional malware-analysis capabilities can be added without making the CLI itself overly complex.

---

## 🛣️ Planned Improvements

ViperScan is still under active development.

Potential future additions include:

* Expanded static malware indicators
* Improved packer detection
* File reputation scoring
* More detailed PE analysis
* Improved YARA rule management
* Configurable scanning profiles
* Improved terminal output
* Additional report formats
* Batch VirusTotal handling
* Detection scoring / risk classification

More updates will be added as the project develops.

---

## ⚠️ Disclaimer

ViperScan is intended for **educational, research, and defensive cybersecurity purposes**.

Always analyse suspicious files inside an appropriately isolated environment such as a virtual machine or malware-analysis sandbox.

The author is not responsible for misuse of this software.

---

## 📜 License

See the repository's `LICENSE` file for licensing information.

---

**ViperScan v0.1.1** 🐍
*Simple static malware analysis from the command line.*
