# Set up CPQA Crypto Agent

1. Extract the whole ZIP to a folder on this computer.
2. Open a terminal in that folder and run setup once as your normal user.
   - Windows PowerShell: `powershell -NoProfile -File .\setup.ps1`
   - macOS or Linux: `bash ./setup.sh`
   - On Linux, first run `sudo bash ./install-linux-policy.sh` once to install the system action.
3. Enable the extension in the browser profile you use for CPQA.
4. Sign in to CPQA, open **Security Keys**, and choose **Check Crypto Agent**.

## Chrome, Edge, Brave, and other Chromium browsers

1. Open your browser's **Extensions** page.
   - Chrome and Chromium: `chrome://extensions`
   - Microsoft Edge: `edge://extensions`
   - Brave: `brave://extensions`
   - Vivaldi: `vivaldi://extensions`
2. Turn on **Developer mode** and choose **Load unpacked**.
3. Select the installed `extension` folder printed by setup, then reload CPQA.
   Use that local folder so the extension remains available after you delete
   the extracted ZIP folder.

If your browser administrator disables unpacked extensions or Native Messaging,
ask them to approve the extension for your profile. Chromium variants may use
a different native host location or restrict access to desktop native hosts.

## Safari on macOS

1. Open **Safari → Settings → Advanced** and turn on **Show features for web developers**.
2. In **Developer** settings, select **Allow unsigned extensions**.
3. Under **Extensions**, enable **CPQA Crypto Agent** and allow access to your CPQA site.
4. Reload CPQA and choose **Check Crypto Agent**.

Setup opens the installed app once to register the extension. If macOS asks you
to approve the app, open it from `~/Applications` and follow the system prompt.
Use this Safari package for local testing.

## System verification

Every registration and signature requires a fresh OS verification:

- Windows: Windows Hello. Keep the Chrome or Edge window in front.
- macOS: Touch ID, Apple Watch, or the account password through LocalAuthentication.
- Linux: the account's authentication method through polkit. The desktop needs a
  running polkit authentication agent and a Secret Service provider such as GNOME
  Keyring. Ubuntu Desktop supplies these services in the graphical login session.

On Ubuntu installations without these services, an administrator can install
`polkitd`, `policykit-1-gnome`, and `gnome-keyring`. Start the authentication agent
in the graphical login session and unlock the user's keyring there. Run agent
setup as the browser user. Do not run the browser or agent as root.

Cancelling, failing, or timing out verification stops the operation. The Linux
action uses `auth_self` without retaining authorization between operations.
