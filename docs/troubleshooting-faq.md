# FAQ & Troubleshooting

For end-user instructions and UI walkthroughs, see the [User Guide](user-guide.md).

## Installation fails: the package is not compatible with the device

Error `0x80073CFD`, *"The package requires OS version 10.0.26100.0 or higher"*, means your Windows is too old. KeePassPasskey needs **Windows 11 24H2 or later** (any edition), because the Windows passkey plugin API it is built on doesn't exist in Windows 10 or Windows 11 23H2.

Check your version with `winver` (Win + R). On 23H2, upgrade to 24H2 or later. Windows Update doesn't always offer this feature update right away, and on a work PC your IT department may need to roll it out.

## Why is a TPM required?

Windows requires it. When it registers a third-party passkey provider, Windows creates a hardware-backed signing key in the TPM and uses it to sign every passkey request it hands to the provider. That lets the provider check that a request really came from Windows and that you approved it, and that no other software on the PC forged it. KeePassPasskey can't opt out of this.

Without a TPM that is present and enabled, Windows can't create that key, so KeePassPasskey can't register as a passkey provider. It then doesn't appear under **Settings → Accounts → Passkeys → Advanced options** and can't be enabled there. Usually the TPM is turned off, so turn it on in the BIOS/firmware settings. `tpm.msc` (Win + R) shows its status in Windows.

If the TPM is enabled and registration still fails, the hardware may not be suitable. Windows 11 24H2 requires a TPM 2.0, so almost every PC has one. Older TPMs can work too, since Windows tries several key algorithms, and one user reported KeePassPasskey working on a TPM 1.2. That's no guarantee for every TPM 1.2: other TPM or Windows Hello problems can still come up, and a Windows update could change which TPMs are accepted.

## Why is Windows Hello required?

For the same reason as the TPM: Windows Hello protects the signing key Windows creates for every third-party passkey provider. Without Windows Hello (a PIN, fingerprint or face), Windows refuses to register any third-party passkey provider, with error `0x80090029` ("not supported"). A TPM alone isn't enough, and your Windows password doesn't replace it.

Windows Hello also has to stay set up. Removing it stops KeePassPasskey and every other third-party passkey provider from working.

Two things that can help:

- A Windows Hello PIN doesn't have to be a short number. Tick **Include letters and symbols** when you create it, and it can be a full passphrase.
- KeePassPasskey can skip the Windows Hello step and rely on its own confirmation prompt (see [Confirmation and verification](user-guide.md#confirmation-and-verification)). This weakens the check: confirming is then a single click, but KeePassPasskey still tells the website that you were verified.

<a id="i-cannot-set-up-a-windows-hello-pin"></a>
## I can't set up a Windows Hello PIN

When **Settings → Accounts → Sign-in options** offers no way to add a PIN, or registration fails with `0x80090029` even though you tried to set one up:

- **Remote Desktop:** Windows doesn't offer PIN setup over a Remote Desktop session. Sign in at the PC itself, set up the PIN, then reconnect.
- **Hyper-V virtual machine:** Hyper-V's **Enhanced Session** is a Remote Desktop connection too. Switch to a basic session (**View →** untick **Enhanced Session**) and set up the PIN there. The VM also needs a virtual TPM: shut it down, open its **Settings → Security** and enable **Trusted Platform Module** (Generation 2 VMs only), then confirm with `tpm.msc` inside the VM.
- **Broken Windows Hello state:** if a PIN already exists, try [re-enrolling it](#re-enrolling-your-windows-hello-pin).

Then click **Register** in the KeePassPasskey app again.

## The download or installer is flagged as malware

Microsoft Defender, SmartScreen, or your browser may flag the release `.zip` or the files inside the MSIX as a Trojan, with names such as `Trojan:Script/Wacatac.B!ml`, `Trojan:Win32/Tecabans.STV!cl`, or `Trojan:Win32/Wacatac.B!ml`. **These are false positives.** The `!ml` and `!cl` suffixes mean the verdict came from Microsoft's machine-learning models in the cloud, which flag files that look suspicious, rather than from a match against known malware. Such guesses are wrong far more often than matches against known malware.

What you can do, in order:

1. **Check whether it is already reported.** Search the [issues](https://github.com/yusei36/KeePassPasskey/issues) to see if the detection is already tracked (for example [issue #20](https://github.com/yusei36/KeePassPasskey/issues/20)). If it isn't, open a new issue with the exact detection name and version so it can be submitted to Microsoft as a false positive.
2. **Wait for Microsoft to clear it.** After review, Microsoft removes the detection and the new definitions roll out over time, so the flag usually goes away by itself. Update your definitions and try again: **Windows Security → Virus & threat protection → Check for updates**.
3. **Use the [Microsoft Store version](https://apps.microsoft.com/detail/9nwnfhjpspgz).** Microsoft checks and signs Store packages, so they don't get these false positives.
4. **Allow it manually**, only if you trust the source and need it before the detection is cleared:
   - If your browser blocked the download, download it again from the release page's direct link and choose **Keep** when prompted.
   - If Defender quarantined it, open **Windows Security → Virus & threat protection → Protection history**, select the detection, and choose **Actions → Allow** (then **Restore** if the file was removed).

## Smart App Control blocks KeePassPasskey.dll

With Smart App Control turned on, Windows may block the KeePass plugin when KeePass loads it, saying that part of the app was blocked.

This is a false positive, and it's cleared by submitting the plugin file to Microsoft. [Open an issue](https://github.com/yusei36/KeePassPasskey/issues), or comment on an existing one, with your KeePassPasskey version so the plugin can be submitted. Once Microsoft clears it, the block goes away with the next Defender definition update, usually within 24 hours. To get it sooner, use **Windows Security → Virus & threat protection → Check for updates**.

Smart App Control can't allow a single file, so wait for the definition update rather than turning Smart App Control off.

<a id="keepasspasskey-does-not-appear-in-the-provider-list"></a>
## KeePassPasskey doesn't appear in the provider list

- Open the KeePassPasskey app, click **Advanced passkey options** (opens Windows Settings), and make sure **KeePassPasskey** is enabled.
- If it isn't listed at all, check the status indicators and the **Diagnostics** page in the app for errors. Click **Unregister** and then **Register**, and if that fails too, look for errors in the log files. The most common causes are a missing or disabled TPM (see [Why is a TPM required?](#why-is-a-tpm-required)) and a broken Windows Hello setup.
- Make sure a Windows Hello PIN is set up (see [Why is Windows Hello required?](#why-is-windows-hello-required) and [I can't set up a Windows Hello PIN](#i-cant-set-up-a-windows-hello-pin)). Sometimes [removing and adding the PIN again](#re-enrolling-your-windows-hello-pin) fixes it.

## Re-enrolling your Windows Hello PIN

Windows Hello sometimes breaks and reports itself as unsupported on hardware that supports it, often with error `0x80090029` ("not supported"). Removing and adding your PIN again resets it and sometimes fixes this.

1. Open **Settings** (Win + I).
2. Go to **Accounts → Sign-in options**.
3. Under **PIN (Windows Hello)**, click **Remove** and confirm with your account password.
4. Click **Set up** (or **Add**) under **PIN (Windows Hello)** again.
5. Enter your account password when prompted, then choose a new PIN.

Then click **Register** in the KeePassPasskey app again.

<a id="the-keepass-plugin-status-indicator-is-not-green"></a>
## The KeePass plugin status indicator isn't green

- Make sure KeePass is running with a database open.
- Check that the plugin is installed: **Tools → Plugins** in KeePass should list `KeePassPasskey`.
- If the plugin is listed but the indicator is still red, restart KeePass.
- If it shows **Version mismatch** (yellow), the app and the plugin are on different but compatible versions. Passkeys keep working, but update the older one to get every feature. The **Diagnostics** page shows both versions.
- If it shows **Incompatible version** (red), passkeys don't work until the older one is updated. The app tells you which one is older.
- **When the plugin is older**, KeePass offers the update at its next start. You can also get it anytime with **Tools → KeePassPasskey → Update Plugin from Installed App** in KeePass, or with **Install plugin** in the app. The new plugin comes from the installed app, so nothing is downloaded. See [Updates](user-guide.md#updates).
- **When the app is older**, update it. Microsoft Store installs update themselves, and GitHub installs are updated by installing the newest release. KeePass then offers the matching plugin at its next start.

## I tried creating a passkey but it failed saying one already exists

When you create a passkey, the website can send the credential IDs it already knows for your account and ask not to create another passkey in the same place. If KeePass holds one of them, KeePassPasskey declines, and creating the passkey fails. This keeps you from collecting several passkeys for the same account in one place.

To create a new one anyway, delete the existing passkey entry for that website and try again. The website still lists the old passkey, but KeePassPasskey no longer finds it.

If you keep passkeys for the same account in several databases on purpose, choose a looser **Duplicate passkey check** in the app instead, see [Passkey entries](user-guide.md#passkey-entries).

<a id="a-site-asks-for-enterprise-attestation"></a>
## A website asks for enterprise attestation

Some websites, usually workplace or government logins, ask for **enterprise attestation**: proof of exactly which authenticator holds the passkey, so they can insist on approved hardware. KeePassPasskey mentions this in the creation dialog and creates the passkey without it.

It can't provide that proof. Attestation relies on a private key that the vendor builds into a security key or TPM and signs, and that the device can prove it holds without ever revealing it. KeePassPasskey is software, and your passkeys live in your KeePass database so you can back them up, sync them and move them between PCs. There's no place for such a key, and no way to honestly claim which device a passkey is on.

A website that asks for attestation doesn't always require it, so the passkey may be accepted anyway. If a website refuses it, you need a hardware security key for that website. No setting changes this.

## The website says there are no passkeys on this device

Windows keeps its own copy of your passkeys to offer them in its sign-in prompt. When that copy is empty or out of date, Windows never asks KeePassPasskey: you get no Windows Hello prompt and no confirmation prompt, and the browser reports that there's no passkey for the website.

- Check that **Windows credential cache** is on under **Settings → Expert**. With it off, passkeys never reach the sign-in prompt.
- Make sure KeePass is running with your database open, then click **Sync now** on the app's **Diagnostics** page.
- If that doesn't help, click **Clear** and then **Sync now** to rebuild the copy.
- Older versions could get this copy stuck when two entries held the same passkey, for example after duplicating an entry or copying a passkey, or with the same database open twice. New passkeys then never reached Windows, so sign-in failed even though creating passkeys worked. Update to the latest version, then click **Sync now**.
- To report the problem, click **Write to log** on the **Diagnostics** page and attach `Provider.log`. User names aren't written to the log in full.

## Passkey prompts never show the Windows provider selection or KeePassPasskey

A browser extension of another password manager, such as KeePassXC-Browser or any extension with passkey support, may take passkey requests before they reach Windows. The browser then hands the request to the extension, and neither Windows nor KeePassPasskey ever sees it.

Turn off or remove passkey-capable browser extensions and try again. If the Windows provider selection appears then, the extension was the cause.

## Passkey creation fails without showing the KeePassPasskey dialog

KeePass has to be running with a database. If the database is locked, KeePass comes to the front and asks you to unlock it (see [When KeePass is locked](user-guide.md#when-keepass-is-locked)). If you cancel that, or no database is open in KeePass at all, KeePassPasskey has nowhere to save the passkey and fails before the dialog opens. KeePass only needs to be open during the passkey operation itself.

If a database is open and it still fails, look for errors in the log files.

## How is the private key protected?

- The private key, the credential ID and the user handle are protected fields with KeePass's in-memory protection, like a KeePass password field.
- To sign in, the plugin decrypts the private key inside KeePass only for the signature itself and overwrites the decrypted copy right afterward. Only the signature leaves KeePass. Copying or moving a passkey between entries never decrypts the key.
- Windows' copy of your passkeys holds only the credential ID, website and user name, never the key.
- All of this happens inside KeePass, so KeePass Portable works the same way.

## Can I use my passkeys with KeePassXC?

Yes. KeePassPasskey uses KeePassXC's `KPEX_PASSKEY_*` fields and key format (see [Passkey entry format](user-guide.md#passkey-entry-format)), so KeePassXC, KeePassDX and other apps that use the format can use passkeys created here, and the other way round. If KeePassPasskey ever stops working on your PC, open the same database in one of them and keep signing in, without creating your passkeys again.

## How do I uninstall KeePassPasskey completely?

See [Uninstalling](user-guide.md#uninstalling) in the User Guide.
