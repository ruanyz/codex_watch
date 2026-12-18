# Tibo Codex Watch (Windows)

Windows desktop monitor for public X account @thsottiaux. It checks at 09:00 and 18:00 Asia/Shanghai by default and sends new Codex reset signals to a Feishu custom bot.

## Features
- Configure X API Bearer Token, Feishu webhook, and optional signing secret in the GUI.
- Manual check and Feishu test buttons.
- Optional Windows logon autostart.
- Closing the window minimizes it; use the Exit button to stop monitoring.
- Sensitive credentials are protected at rest with Windows DPAPI.
- State and logs are stored in %APPDATA%\TiboCodexWatch.

## Download the EXE
Every push to main builds a Windows x64 single-file executable. Open the repository Actions tab, select "Build Windows EXE", open the latest successful run, and download the TiboCodexWatch-Windows-x64 artifact. The artifact contains TiboCodexWatch.exe and SHA256SUMS.txt (30-day retention).

## First launch
1. Run TiboCodexWatch.exe.
2. Enter an X API Bearer Token with access to read user timelines.
3. Paste your Feishu webhook. If signature verification is enabled, enter its signing secret.
4. Keep or change the default times (09:00 and 18:00).
5. Click Save Settings, then Test Feishu.
6. Enable Windows logon autostart if desired.

The app must be running for scheduled checks. Windows autostart runs after the current user signs in. Sleep/hibernation pauses checks until the PC wakes.

## Security
Do not commit webhook URLs, X tokens, or signing secrets to this public repository. Configure credentials locally in the app. If a webhook has been exposed, regenerate it in Feishu before use.

The app uses X API v2 and respects the access level and rate limits of the supplied X API plan.
