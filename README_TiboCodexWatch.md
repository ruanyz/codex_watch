# Tibo Codex Watch — Hourly Public RSS Edition

Windows desktop monitor for public posts from X account @thsottiaux. This build uses a free public RSS feed and does **not** call the X Developer API. No X login, Bearer Token, or X API credits are required.

## Monitoring schedule
- Performs one check shortly after the application starts.
- Then checks every 60 minutes while the application is running.
- Time display and logs use Asia/Shanghai (Beijing time).
- The application must be running; Windows sleep/hibernation pauses checks until the PC wakes.
- Optional Windows logon autostart is supported.

## Public RSS limitations
Default feed: https://rsshub.app/twitter/user/thsottiaux. If the configured RSSHub host returns an HTTP error or invalid feed, the app automatically tries other public RSSHub instances listed in RSSHub's public-instance documentation.

The public, unauthenticated feed only exposes a limited slice of posts visible to logged-out visitors. It commonly contains around five recent original posts, but the exact number and availability are not guaranteed. Replies and reposts may be omitted. If more posts are published than the feed retains between hourly checks, older posts may be missed. RSSHub and X page changes, rate limits, or service outages can also affect availability.

## Features
- No X Developer API credentials or paid API credits.
- Configure RSS URL, Feishu webhook, and optional Feishu signing secret.
- Test RSS, test Feishu, and manually check now.
- Detect Codex reset / banked reset signals and send Feishu alerts.
- Deduplicate previously seen RSS entry IDs.
- Automatically fail over across multiple public RSSHub instances when the selected host returns HTTP errors, invalid XML, or network failures.
- Closing the window minimizes it; use Exit to stop monitoring.
- Feishu credentials are protected at rest with Windows DPAPI.
- Existing saved Feishu webhook and signing-secret settings are migrated from earlier app versions where available.
- State and logs are stored under %APPDATA%\TiboCodexWatch.

## First launch / upgrade
1. Run TiboCodexWatch.exe.
2. No X API token or X login is required.
3. Check the RSS URL and paste your Feishu webhook. Enter the signing secret only if the Feishu bot requires signature verification.
4. Click Save Settings, then Test RSS and Test Feishu.
5. The app performs an initial check to establish a baseline; it does not alert on old posts. New posts are checked every 60 minutes.
6. Enable Windows logon autostart if desired.

## Security
Do not commit webhook URLs or signing secrets to this public repository. Enter them locally in the app. If a webhook has been exposed, regenerate it in Feishu before use.


## Optional personal ChatGPT / Codex allowance monitoring

The desktop app can also monitor the remaining five-hour and weekly allowance shown on the signed-in ChatGPT Settings > Usage page.

- This feature uses a dedicated local Microsoft Edge profile under %APPDATA%\\TiboCodexWatch\\chatgpt_edge_profile.
- Click **Connect ChatGPT account** once. Edge opens the official ChatGPT Usage page; sign in directly in Edge. The app does not collect passwords or read/export browser cookies.
- The app reads only visible page text through browser automation. It does not call private OpenAI account endpoints or the OpenAI API.
- After the first successful read, hourly checks run headlessly using the saved local Edge profile.
- The app records the five-hour and weekly remaining percentages locally. A large jump back toward 90–100% is treated as a *suspected* reset and sent to Feishu. This is an inference from the visible quota change, not an official reset event label.
- If ChatGPT changes the Usage page layout or the session expires, account monitoring may fail until you reconnect in Edge.
- Microsoft Edge must be installed. Do not share the dedicated browser profile folder; it contains your signed-in browser session.


## Tibo reset detection rules (expanded)

The Tibo post classifier preserves the original keyword/context rules and adds deterministic local semantic-pattern recognition. It does not call an external LLM or use X/OpenAI APIs.

New recognition includes:
- Direct completion phrases: "Reset landed", "reset is live", "usage limits have reset", "weekly quota refreshed", "credits restored".
- Planned announcements: "reset lands by 8pm PST", "reset should land tonight", "global reset tomorrow", "reset schedule".
- Banked reset signals: distinguishes a banked reset credit from a completed allowance refresh.
- Policy changes: detects 3x / increased / permanent allowance announcements as a policy notice, not a reset.
- Negation and false-positive filtering: "no reset", "we did not reset", "reset has not landed", and unrelated password/router/device resets are ignored.

The Windows build runs 22 classifier regression cases before packaging the EXE. A "Reset landed" post from @thsottiaux is treated as a strong completion signal even when the post does not mention Codex, quota, or usage-limit context. "Banked reset granted" is not treated as a completed weekly/5-hour allowance refresh.
