# 🔍 VERIFY
> A lightweight desktop File Integrity Monitor (FIM) built with Python, `watchdog`, and `pywebview` to track SHA-256 file baselines, directory changes, and exportable audit logs.

## 🛡️ Features
- **SHA-256 Baseline Tracking:** Generates and maintains a baseline of file hashes (`verify_baseline.json`) and detects additions, modifications, and deletions.
- **Real-Time File & Folder Monitoring:** Watches target directories and subdirectories via `watchdog` and streams events to a dark-mode `pywebview` UI.
- **Audit Log Exports:** Exports timestamped integrity logs into a dedicated `logs/` folder alongside the application.

## 🚀 Quick Start
1. **Clone the Repository:**
   ```bash
   git clone [https://github.com/build-with-yashvi/verify.git](https://github.com/build-with-yashvi/verify.git)
   cd verify