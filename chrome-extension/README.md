# ⚡ OmniBridge Gemini Auto-Sync Chrome Extension

A dedicated Google Chrome extension that automatically extracts and continuously sends the `__Secure-1PSID` and `__Secure-1PSIDTS` cookies to the OmniBridge proxy.

---

## 🎯 Features
* **Anti session-burn:** As soon as Google rotates the cookies in the background, the new cookie is sent to your server within a fraction of a second.
* **Periodic auto-sync:** Every 15 minutes it checks that the server connection and the cookies are still valid.
* **Modern glassmorphism UI (Dark Glassmorphism):** Shows browser cookie status, server address, and last sync time.
* **Dual support:** Detects and syncs both Gemini and ChatGPT.

---

## 🚀 Install in Chrome (30 seconds)

1. Open **Google Chrome**.
2. In the address bar, enter:
   ```text
   chrome://extensions
   ```
3. In the top-right, turn on **Developer mode**.
4. Click **Load unpacked**.
5. Select this folder:
   ```text
   <path to the cloned repo>/chrome-extension
   ```
6. Done! The extension is added to your browser and starts working, shown in green in the toolbar.
