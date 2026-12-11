# User Guide

KeePassPasskey makes KeePass a native passkey provider in Windows 11. Websites and apps that support passkeys then offer KeePassPasskey as a place to save them, and the passkeys go straight into your KeePass database.

## Requirements

- [KeePass](https://keepass.info/) 2.54 or later
- Windows 11 24H2 or later, with TPM[*](troubleshooting-faq.md#why-is-a-tpm-required) enabled and Windows Hello[*](troubleshooting-faq.md#why-is-windows-hello-required) set up

## Installation

The setup steps are in the [README](../README.md#installation). Afterward, both status indicators in the KeePassPasskey app should show green. Open the app from the Start menu whenever you want to check the status, change settings or look into a problem. It doesn't need to stay open, since Windows starts KeePassPasskey by itself for each passkey request.

## Updates

The app and the plugin are updated separately. The app includes the matching plugin, and after an app update KeePass offers it to you.

**The plugin update prompt.** When KeePass starts and the installed KeePassPasskey app includes a newer plugin than the one loaded, a dialog offers three choices:

| Choice | What it does |
|---|---|
| Update now | Replaces the plugin file, then offers to restart KeePass to load it. Without a restart, the old version keeps running until KeePass next starts |
| Later | Asks again the next time KeePass starts |
| Skip version *x.y.z* | Asks again only for a version newer than that one |

The **Don't check for plugin updates again** checkbox works with any of them, so you can tick it and still install this update. Turn the check back on under [Advanced](#advanced) settings. Closing the dialog counts as Later.

The dialog names your version, the new version, the installed app it comes from and the folder it writes to. For a KeePass under `C:\Program Files\`, the update asks for administrator rights once. Portable and per-user installations update without a prompt. The administrator prompt names **Windows Command Processor**: Windows doesn't let a Store app ask for administrator rights itself, so a script included with the app does the copy. The prompt's details show the script's path in the KeePassPasskey app folder.

If you dismiss the administrator prompt or the copy fails, the dialog says so and offers **Try again**. Nothing changes, your current plugin keeps running, and KeePass asks again at its next start. To check yourself, choose **Tools → KeePassPasskey → Update Plugin from Installed App** in KeePass. It asks even after **Skip version** or the checkbox. Nothing is downloaded: the plugin always comes from the KeePassPasskey app installed on this PC. The same submenu has **Passkey Settings**, which opens the app's Settings page, also when the app is running in the system tray.

**Microsoft Store installs** update the app automatically in the background, so the plugin prompt is usually the first sign of a new version.

**GitHub installs** are updated by running `InstallMsix.bat` from the new release as an administrator, or by installing its MSIX package. KeePass then offers the plugin at its next start. The installer itself never writes to your KeePass `Plugins` folder.

**Installing or removing the plugin from the app.** The app's **Install plugin** dialog installs, updates and removes the plugin. It detects your KeePass folder, which you can change or browse for. It accepts the KeePass folder, its `Plugins` folder, or any folder inside `Plugins`. Before anything happens, it shows which file will be written where. It can also show the plugin file in File Explorer, so you can copy it into the `Plugins` folder yourself. Use it for the first installation, when no plugin is loaded yet to offer an update.

Updates keep KeePassPasskey enabled as a passkey provider in Windows Settings, so you don't need to enable it again.

## Uninstalling

**The app.** Uninstall it under **Settings → Apps → Installed apps → KeePassPasskey → Uninstall**. Windows then removes KeePassPasskey as a passkey provider, and with it the app's settings and log files, which live in the app's own storage. You can first click **Clear** under **Windows credential cache** and **Unregister** under **Provider registration** on the [Diagnostics](#diagnostics) page, but Windows normally does both by itself.

After a GitHub installation, also delete the certificate it trusted, if you haven't already: open **certlm.msc → Trusted People → Certificates**, find **KeePassPasskey**, and delete it.

**The plugin.** Close KeePass and delete `KeePassPasskey.dll` from KeePass's `Plugins` folder, or use **Remove** in the app's **Install plugin** dialog before uninstalling the app. Optionally, also remove:

- The plugin log: the folder `%LOCALAPPDATA%\KeePassPasskey`, with `Plugin.log` and `Plugin.log.bak`.
- The plugin settings: the `KeePassPasskey.*` entries in `KeePass.config.xml` (next to `KeePass.exe` for KeePass Portable). They do nothing without the plugin. Edit the file only while KeePass is closed.

**Your passkeys** stay in your database as ordinary entries, by default in the **Passkeys** group. Delete them if you no longer need them.

## Creating a passkey

When a website or app asks you to create a passkey, Windows asks where to save it. KeePassPasskey may not be preselected.

**Step 1: Click Change to select a different provider**

Windows shows a "Saving your passkey" dialog. If KeePassPasskey isn't listed as the destination, click **Change**.

<img src="images/passkey-creation-step1.png" width="450" alt="Windows Save your passkey dialog showing the destination with the Change button">

**Step 2: Select KeePassPasskey**

A list of available passkey providers appears. Select **KeePassPasskey**.

<img src="images/passkey-creation-step2.png" width="450" alt="Windows passkey provider list with KeePassPasskey selected">

**Step 3: Confirm in the KeePassPasskey dialog**

A KeePassPasskey dialog opens, headed with the website, for example **"github.com wants to create a passkey"**. Pick the database from the **Database** list, which shows every unlocked database, and click **Create passkey**. **Cancel**, the close button and Escape decline the request.

The dialog counts down in its title bar and cancels the request when it runs out (see [Confirmation timeout](#confirmation-and-verification)).

<img src="images/passkey-creation-step3.png" width="400" alt="KeePassPasskey dialog asking to create a passkey, with the database dropdown and the Create passkey button">

**Step 4: Passkey saved in KeePass**

The passkey is now an entry in the **Passkeys** group of that database.

<img src="images/passkey-creation-step4.png" width="450" alt="KeePass database showing the newly created passkey entry in the Passkeys group">

### Saving a passkey to an existing entry

If you already have an entry for the website, for example with your password, KeePassPasskey can save the new passkey to that entry instead of creating a new one.

When there are matching entries, the dialog shows a **New entry** / **Existing entry** switch above the database list. It starts on **New entry**. Switch to **Existing entry** to see the matching entries, grouped by database, pick one and click **Create passkey**.

All matching entries are listed. Type in the search box to filter them by title, user name or database. The key button next to it switches between three filters: all entries, only entries with a passkey, and only entries without one. Click a database's name to collapse its group.

Each entry shows its KeePass icon, title and user name. The entry selected in KeePass comes first, marked with a dot, and entries that already have a passkey are marked with a key. Picking one of those shows a warning, because saving replaces its passkey.

<img src="images/passkey-creation-add-existing.png" width="400" alt="KeePassPasskey dialog on Existing entry, listing matching entries with the search box, the filter button and the replace warning">

An entry matches when it already has a passkey for this website, or when its **URL** field points to the same website (the same domain or a subdomain). A replaced passkey stays in the entry's **History** tab, so you can restore it.

This is controlled by the **Offer to save to an existing entry** setting (on by default). Turn it off to always create new entries.

## Signing in with a passkey

KeePassPasskey searches all open databases, so it doesn't matter which one is active.

<a id="login-with-a-passkey-instead-of-a-password"></a>
### Signing in with a passkey instead of a password

Some websites let you sign in with just a passkey. They may ask for your user name first, or offer a button such as "Sign in with a passkey".

**Step 1: Select your passkey from autofill or enter your user name**

Click the user name field. The browser may suggest your saved passkeys there. Pick yours, or enter your user name and choose the passkey option.

<img src="images/passkey-signin-autofill.png" width="450" alt="Browser autofill dropdown showing saved passkeys for the site">

**Step 2: Select a passkey (only with several passkeys for this website)**

If you didn't pick a suggestion and have several passkeys for this website, Windows lists them. Select the one you want.

<img src="images/passkey-signin-select.png" width="450" alt="Windows passkey selection showing multiple saved passkeys for a site">

**Step 3: Confirm in the KeePassPasskey dialog**

A KeePassPasskey dialog opens, headed with the website, for example **"github.com wants you to sign in"**. It shows the entry Windows picked, with its icon, title, user name and database. Click **Sign in** to confirm, or **Cancel** to decline.

<img src="images/passkey-signin-approve.png" width="400" alt="KeePassPasskey dialog asking to sign in, showing the selected passkey and the Sign in button">

<a id="login-with-a-password-and-passkey-as-a-second-factor"></a>
### Signing in with a password and a passkey as second factor

Some websites ask for a passkey as a second factor after your password.

**Step 1: Enter your user name and password**

Sign in with your user name and password as usual.

**Step 2: Select the passkey option as second factor**

When prompted for a second factor, select the passkey option.

**Step 3: Select a passkey (only with several passkeys for this website)**

If you have several passkeys for this website, Windows lists them. Select the one you want.

<img src="images/passkey-signin-select.png" width="450" alt="Windows passkey selection showing multiple saved passkeys for a site">

**Step 4: Confirm in the KeePassPasskey dialog**

A KeePassPasskey dialog opens with the entry Windows picked. Click **Sign in** to confirm.

<img src="images/passkey-signin-approve.png" width="400" alt="KeePassPasskey dialog asking to sign in, showing the selected passkey and the Sign in button">

## When KeePass is locked

If a passkey request arrives while your database is locked, KeePass comes to the front with its usual unlock prompt. With a quick unlock plugin such as KeePassWinHello, that's its Windows Hello prompt. Once the database is open, the request continues, and the focus goes back to the window that asked, usually your browser.

KeePassPasskey still asks for Windows Hello afterward. If unlocking KeePass already verified you, for example with KeePassWinHello, you can turn on **Skip Windows Hello after unlocking KeePass**, see [Confirmation and verification](#confirmation-and-verification).

If KeePass already shows a dialog, for example an unlock prompt you opened yourself, KeePass comes to the front with that dialog instead of opening another one. KeePassPasskey waits until it closes and continues once the database is open.

If you cancel the unlock, the request fails with the usual "database is locked" notification. If the website or browser cancels the request while KeePass is still locked, KeePassPasskey stops right away, and unlocking afterward only unlocks KeePass. KeePass itself has to be running, since KeePassPasskey doesn't start it.

## Managing passkeys in KeePass

Passkeys are ordinary KeePass entries, by default in the **Passkeys** group.

### Organizing passkey entries

You can rename passkey entries and move them to any group. You can also rename the **Passkeys** group.

KeePassPasskey doesn't find passkeys in groups that have searching disabled in KeePass.

If several entries hold the same passkey, for example after copying it, KeePassPasskey signs in with the first one it finds.

### Showing the signing algorithm

To see which [signing algorithm](#signing-algorithms) each passkey uses, choose **View → Configure Columns** in KeePass and turn on **Passkey Algorithm**. The column shows names like `ES256` or `ML-DSA-65`, and for RS256 also the key size, like `RS256 (3072)`. Entries without a passkey stay empty. Double-click a cell in the column to open the passkey's details.

### Viewing passkey details

To see the details of a passkey, right-click its entry and choose **Passkey → Passkey Details...**, or double-click the entry's cell in the **Passkey Algorithm** column. The dialog shows the website, user name, signing algorithm, credential ID and user handle. Every value can be selected and copied, and a triple-click selects the whole value. **Copy all** copies every value shown, one per line, as text.

Below that, **Flags** shows what websites are told about the passkey: **Backup eligibility (BE)** and **Backup state (BS)**. They were set by the [Expert settings](#expert) when the passkey was created and only describe the passkey to websites. They don't make KeePassPasskey copy or back up the passkey anywhere. **Extensions** shows whether the passkey supports the [PRF extension](#prf-extension). The info icons explain each value.

### Moving or copying a passkey between entries

You can move or copy a passkey from one entry to another, for example to your existing login entry for a website, or out of the wrong entry or database. Right-click a passkey entry to open the **Passkey** submenu:

- **Cut Passkey**, then right-click the destination entry and choose **Paste Passkey Here**, moves the passkey. It is removed from the source entry only after the paste succeeds.
- **Copy Passkey**, then **Paste Passkey Here**, duplicates the passkey and leaves it on the source entry. The passkey stays on the clipboard, so you can paste it onto several entries in a row.

This works across open databases: cut or copy in one database, switch to another open database, then paste.

The destination is backed up to its **History** before the passkey is written, so a passkey it already had can be restored. When moving, the source is backed up too before its passkey is removed. Pasting onto an entry that already has a passkey asks you to confirm first. The destination's **URL** and **User name** are only filled in when empty, so your login details there stay as they are.

### Deleting a passkey

To delete a passkey, delete its KeePass entry.

To remove only the passkey, for example from an entry that also holds your password, right-click the entry and choose **Passkey → Remove Passkey**. After you confirm, KeePassPasskey removes the passkey fields and keeps the rest of the entry. The removed passkey stays in the entry's **History**, so you can restore it.

A deleted entry goes to the KeePass Recycle Bin, which has searching disabled by default, so KeePassPasskey no longer finds the passkey. To restore it, move the entry out of the Recycle Bin.

### Passkey entry format

An entry counts as a passkey when it has the `KPEX_PASSKEY_CREDENTIAL_ID` and `KPEX_PASSKEY_RELYING_PARTY` fields, whatever group it is in. `KPEX_PASSKEY_PRIVATE_KEY_PEM` holds the private key, so keep it secret. All fields are listed under [Credential storage](../README.md#credential-storage) in the README.

[KeePassXC](https://keepassxc.org/) stores its passkeys in the same format, so they work here too.

## Settings

Open the KeePassPasskey app from the Start menu and go to **Settings**.

If the page shows **Settings enforced by KeePass**, the settings come from KeePass's enforced configuration (`KeePass.config.enforced.xml`), usually set by your administrator, and can't be changed in the app. See [Preconfiguring settings](corporate-deployment.md#preconfiguring-settings).

### Appearance

**Theme**: **Use system setting** (follows Windows), **Light** or **Dark**.

**Language**: the language of the app, its passkey prompts and its notifications. **Use Windows language** (the default) follows the Windows display language when KeePassPasskey has a translation for it, and English otherwise. The change applies right away. A passkey prompt that is already open keeps its language. The KeePass plugin's menus and dialogs follow the language set in KeePass instead (**View → Change Language** in KeePass).

**System tray icon**: when on, closing the window keeps the app running in the tray. The passkey provider works whether the app is open or not.

### Confirmation and verification

How KeePassPasskey checks that it's you before it creates a passkey or signs you in. **Creating passkeys** and **Sign-in** each have their own two switches:

| Switch | Behavior |
|---|---|
| Windows Hello | Requires Windows Hello (PIN, fingerprint, or face) |
| Confirmation prompt | Shows a KeePassPasskey dialog you must confirm |

Both are on by default. With both off, the operation completes without asking you at all, and a warning icon appears next to the switches.

**Skip Windows Hello after unlocking KeePass** (off by default): when you just unlocked KeePass for this request, the Windows Hello step is skipped, since the unlock already verified you. This only applies while the confirmation prompt is on. When Windows Hello is the only step, it stays, because then it's the one that shows which website asked. See [When KeePass is locked](#when-keepass-is-locked).

**Confirmation timeout**: how long the confirmation prompt stays open before the request is canceled, 60 seconds by default. It only applies while the confirmation prompt is on.

**Error notifications**: when on, KeePassPasskey shows a detailed notification when a passkey operation fails. Windows shows its own generic error either way.

### Passkey entries

How new passkey entries are created in your database.

**Save new passkeys in**: where a new passkey entry goes. **Passkeys group** (default) puts it in the **Passkeys** group, which is created when missing. **Selected group** puts it in the group selected in KeePass, for example to keep passkeys next to related entries. If no group is selected, the **Passkeys** group is used.

**Entry title**: the title given to each new passkey entry. The default is `{RP_NAME} (Passkey)`. You can use `{RP_NAME}` for the website's display name, plus any KeePass placeholder such as `{USERNAME}`, `{URL}`, or `{S:KPEX_PASSKEY_RELYING_PARTY}`. Only unprotected fields are filled in, so the password, the private key and other protected fields never appear in a title.

**Resolve title placeholders when saving**: when on (default), the placeholders are filled in when the passkey is created, and the result is stored as the title. When off, the placeholders are stored as they are, and KeePass fills them in each time it shows the entry, so a later change to a referenced field shows up in the title. `{RP_NAME}` is always filled in, because no entry field holds it.

**Tag new passkey entries**: when on (default), a `Passkey` tag is added to each entry created for a new passkey.

**Duplicate passkey check**: a website can ask not to create a second passkey for an account that already has one. This setting decides whether KeePassPasskey follows that request, and which databases it checks:

| Option | Behavior |
|---|---|
| Don't check | Always allow a duplicate, even when the website asks not to. |
| Check target database (default) | Block only when the existing passkey is in the database the new one would be saved to. |
| Check all databases | Block when the existing passkey is in any open database. |

Choose a looser option if you keep passkeys for the same account in several databases on purpose and a website won't let you create another one.

### Advanced

Settings you rarely need. Leave them at their defaults unless you're troubleshooting.

| Setting | Description |
|---|---|
| Log level | How much the log files record. Set it to Debug when you report a bug, or to Off to turn logging off. |
| Status refresh interval | How often the app checks the provider status. |
| Check for plugin updates | When on (default), KeePass offers the plugin update at startup when the installed app includes a newer plugin. Nothing is replaced without your confirmation. Turn it off to never be asked, see [Updates](#updates). |
| Offer to save to an existing entry | When on (default), the creation dialog offers **Existing entry**, to save the passkey to a matching entry instead of a new one, see [Saving a passkey to an existing entry](#saving-a-passkey-to-an-existing-entry). Needs the confirmation prompt for new passkeys to be on. |
| Use legacy notification prompts | Off by default. Shows the confirmation prompt as a Windows notification instead of a dialog, as earlier versions did. Do not disturb hides notifications without warning, and their database and entry lists show at most 5 items, so turn this on only if the dialogs cause problems. |

### Expert

Settings for unusual setups. Leave them at their defaults unless you need something else.

#### Windows credential cache

| Setting | Description |
|---|---|
| Windows credential cache | Shares the website and user name of each passkey with Windows (never the key), so Windows can offer them in its sign-in prompt. Turning it off removes them from Windows right away. They then no longer appear as suggestions or in the selection list, so sign-in fails on most websites. |

Leave it on. It only exists for the rare case where KeePassPasskey should be installed but stay invisible to Windows.

#### Backup flags

The backup flags (`BE`/`BS`) written to new passkeys. They only tell websites how the passkey is backed up. They don't make KeePassPasskey copy or back up the passkey anywhere. Both are on by default. **Changing them can make some websites reject the passkey.**

| Setting | Description |
|---|---|
| Backup eligibility (BE) | When on (default), websites are told that new passkeys may be backed up and synced to your other devices. When off, they're told the passkey stays on one device. |
| Backup state (BS) | When on (default), websites are told that new passkeys are already backed up. Only available while **Backup eligibility** is on, and turning that off turns this off too. |

These settings only apply to new passkeys. Each passkey keeps its own `KPEX_PASSKEY_FLAG_BE`/`KPEX_PASSKEY_FLAG_BS` values and sends them at every sign-in. To change them for an existing passkey, edit those fields in the entry's **Advanced** tab in KeePass (`1` = on, `0` = off).

#### PRF secret

| Setting | Description |
|---|---|
| PRF secret for new passkeys | When on (default), every new passkey gets a secret for the [PRF extension](#prf-extension). When off, new passkeys get none, and websites are told PRF isn't available. Passkeys that already have a secret keep it and keep supporting PRF. |

Windows doesn't tell KeePassPasskey whether a website asked for PRF when a passkey is created, so with this on, every new passkey gets a secret. Websites that don't use PRF ignore it.

#### Signing algorithms

When you create a passkey, the website lists the signing algorithms it accepts, and the new passkey uses one of them. These settings decide which one when there's a choice. KeePassPasskey supports these, in the default list order:

| Algorithm | Key |
|---|---|
| ES256 | EC P-256 |
| EdDSA | Ed25519 |
| RS256 | RSA-3072 (RSA-2048 in 1.8.0 and earlier) |
| ML-DSA-65 | ML-DSA-65 |
| ML-DSA-87 | ML-DSA-87 |
| ML-DSA-44 | ML-DSA-44 |

- **Order**: **Use list order** (default) picks the topmost algorithm in the list that's on and that the website accepts. Reorder the list with the arrows. **Use website's order** picks the first algorithm that's on, in the website's own preference order, which is what the passkey standard (CTAP2) specifies.
- **On/off switches**: an algorithm that is off is never used for new passkeys, so if a website accepts only algorithms you turned off, creating a passkey there fails. At least one algorithm always stays on. The switches apply with either order.

By default all of them are on, in the order of the table. With the default list order, a new passkey uses ML-DSA only when the website accepts none of the others. Algorithms added by an update go to the end of your list. They're on unless you turned an algorithm off, and always off with [enforced settings](corporate-deployment.md#preconfiguring-settings) that set the list. Your own order and switches stay as they were.

> [!NOTE]
> Not every app that opens your database supports ML-DSA passkeys yet. If you use one that doesn't, turn the three ML-DSA algorithms off.

For example, to prefer EdDSA but still work everywhere, move EdDSA to the top. To use EdDSA only, turn all the others off. These settings only affect new passkeys. Existing passkeys keep their algorithm and keep working.

#### Spoof AAGUID

The **AAGUID** is a fixed identifier that tells a website which authenticator created a passkey. By default KeePassPasskey reports its own AAGUID. This setting lets you override it, for example to report a neutral all-zero value or to match another authenticator model.

To change it, type a GUID into the field and click **Apply**, which updates KeePassPasskey's registration in Windows. To go back to the default, clear the field and click **Apply**. The value is saved on this PC only, not in your database, so it doesn't follow the database to other PCs.

| Field | Description |
|---|---|
| Spoof AAGUID | The GUID to report. Must be a valid GUID (for example `00000000-0000-0000-0000-000000000000`), or empty to use the default. |

The AAGUID is only sent when a passkey is created, never at sign-in, so changing it doesn't affect existing passkeys. **A few websites that enforce attestation may reject a passkey whose AAGUID they don't recognize**, so change this only if you know why you need to.

## Diagnostics

The **Diagnostics** page shows the app and plugin versions, whether your Windows supports the [PRF extension](#prf-extension), the provider registration state, and a live view of both log files. You only need it when something isn't working.

### Provider registration

**Register** and **Unregister** add or remove KeePassPasskey as a passkey provider in Windows. Use them only if the app is missing from **Settings → Accounts → Passkeys → Advanced options**, or if you're asked to in an issue. **Advanced passkey options** opens that Windows page, which also holds the switch that turns KeePassPasskey on or off.

### Windows credential cache

Windows keeps its own list of your passkeys, without the keys, to offer them in its sign-in prompt. It's refreshed whenever you open, save or close a database, or add or change a passkey, so you only need these buttons when something looks wrong.

The copy exists only while KeePassPasskey is switched on in **Settings → Accounts → Passkeys → Advanced options**. Switching the provider off there empties it, and switching it back on fills it again. This happens right away while the app runs, with its window open or in the system tray. With the app closed, it happens the next time you open or save a database in KeePass, or click **Sync now**.

| Button | Description |
|---|---|
| Sync now | Refreshes the Windows copy from the databases currently open in KeePass. |
| Write to log | Writes the Windows copy and your KeePass passkeys to the log, side by side, for troubleshooting and bug reports. User names aren't written in full. |
| Clear | Removes all passkeys from the Windows copy. They come back on the next sync, so use this together with **Sync now** to rebuild it from scratch. |

If your passkeys aren't offered at sign-in, see [The website says there are no passkeys on this device](troubleshooting-faq.md#the-website-says-there-are-no-passkeys-on-this-device).

## Limitations

**No attestation.** Some websites ask for proof, signed by the manufacturer, of which device created the passkey (attestation), so they can accept only approved hardware. KeePassPasskey is software and has no such key, so it creates every passkey without attestation. Most websites don't ask for it. The few that require it, usually workplace or government logins, refuse the passkey. See [A website asks for enterprise attestation](troubleshooting-faq.md#a-website-asks-for-enterprise-attestation).

<a id="prf-extension"></a>
**PRF extension.** Some websites and apps also derive an encryption key from a passkey (the PRF extension), for example to unlock an encrypted vault without a password. KeePassPasskey supports it, with three conditions:

- Windows passes the result back only with the **October 2026 Windows update (KB5127648)** or later. On an older build signing in works, but without PRF, and KeePassPasskey shows a notification once. The **PRF extension** row on the [Diagnostics](#diagnostics) page shows whether your Windows supports it.
- Only passkeys created by this version or later, while **PRF secret for new passkeys** is on, have a PRF secret. For a passkey created earlier, create a new passkey on that website if you want to use PRF there.
- The secret is the `KPEX_PASSKEY_PRF` field of the entry, in the same format KeePassDX uses, so a passkey gives the same result in both. Data a website encrypted with it can only be decrypted again with that exact secret: don't delete or edit the field, and keep backups of your database.

## FAQ & Troubleshooting

If something isn't working, the [FAQ & Troubleshooting](troubleshooting-faq.md) page covers the most common questions and fixes, such as [why a TPM is required](troubleshooting-faq.md#why-is-a-tpm-required) and [KeePassPasskey not appearing in the provider list](troubleshooting-faq.md#keepasspasskey-doesnt-appear-in-the-provider-list).
