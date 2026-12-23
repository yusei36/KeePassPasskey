# KeePassPasskey

[![GitHub](https://img.shields.io/badge/GitHub-yusei36%2FKeePassPasskey-black?logo=github&style=for-the-badge)](https://github.com/yusei36/KeePassPasskey) [![GitHub Release](https://img.shields.io/github/v/release/yusei36/KeePassPasskey?include_prereleases&style=for-the-badge)](https://github.com/yusei36/KeePassPasskey/releases/latest) [![GitHub Release Date](https://img.shields.io/github/release-date-pre/yusei36/KeePassPasskey?style=for-the-badge)](https://github.com/yusei36/KeePassPasskey/releases/latest) [<img src="https://get.microsoft.com/images/en-us%20dark.svg" width="120" alt="Get it from Microsoft Store">](https://apps.microsoft.com/detail/9nwnfhjpspgz?mode=direct)

**[Installation](#installation)** | **[User Guide](docs/user-guide.md)** | **[FAQ & Troubleshooting](docs/troubleshooting-faq.md)** | **[Corporate Deployment](docs/corporate-deployment.md)**

A KeePass plugin that makes KeePass a native passkey provider in Windows 11. Websites and apps save their passkeys to your KeePass database and sign you in with them, with no browser extension.

<img src="docs/images/passkey-creation-step2.png" width="450" alt="Windows passkey provider list with KeePassPasskey selected">

## Requirements

- [KeePass](https://keepass.info/) 2.54 or later
- Windows 11 24H2 or later, with TPM[*](docs/troubleshooting-faq.md#why-is-a-tpm-required) enabled and Windows Hello[*](docs/troubleshooting-faq.md#why-is-windows-hello-required) set up

**Passkey limitations:**

- [PRF extension](docs/user-guide.md#prf-extension) needs the October 2026 Windows update (KB5127648) or later
- No [enterprise attestation](docs/user-guide.md#limitations)

## How it works

When a website asks for a passkey, Windows offers KeePassPasskey as a provider. You confirm the request, and KeePass saves the passkey as an ordinary entry in your database. If KeePass is locked, it asks you to unlock it first. Signing in works the same way. The private keys never leave KeePass, and all cryptography runs on your PC.

<details>
<summary><b>Diagram: where a passkey request goes</b></summary>

```mermaid
%%{init: {'flowchart': {'useMaxWidth': false}}}%%
flowchart TB
    Site["`**Website or app**
you ask it for a passkey`"]
    Win["`**Windows**
offers your passkey providers`"]

    subgraph KPP ["KeePassPasskey"]
        Prompt["`**Passkey prompts**
create and sign-in, you confirm`"]
        UI["`**App window**
status, settings, plugin install`"]
        Plug["`**KeePass plugin**
creates the key and signs with it`"]
    end

    DB[("`**Your KeePass database**
the passkey is a normal entry`")]

    Site -->|Windows WebAuthn API| Win
    Win -->|COM| Prompt
    Prompt -->|named pipe| Plug
    UI -->|named pipe| Plug
    Plug -->|KPEX_PASSKEY_* fields| DB
    Plug ==>|Windows credential cache| Win
```

</details>

The installed app shows the prompt you confirm during a request. Opened from the Start menu, it shows the status and settings and installs the plugin. It doesn't run permanently.

Windows only offers passkeys it knows about. When you open or save a database, the [metadata](docs/troubleshooting-faq.md#how-is-the-private-key-protected) of each passkey (never the key) goes to the Windows credential cache.

The entries use KeePassXC's `KPEX_PASSKEY_*` fields, so KeePassXC can use them if it supports their [signing algorithm](docs/user-guide.md#signing-algorithms), and KeePassPasskey can use KeePassXC's passkeys.

The project has two parts:

- **KeePassPasskeyProvider.exe**, the app, packaged as MSIX. Windows starts it as a COM server for each request, and it exits when idle. It also shows the app window and keeps the Windows credential cache up to date.
- **KeePassPasskey.dll**, the KeePass plugin. It creates the keys, signs with them and stores them in the open database.

## Languages

KeePassPasskey is available in English, German, Brazilian Portuguese, Dutch, French, Italian, Japanese, Polish, Russian, Simplified Chinese and Spanish. The app and its passkey prompts follow your Windows display language. To use another one, pick it under **Settings → Appearance → Language**. The KeePass plugin follows the language set in KeePass (**View → Change Language**). Anything not translated falls back to English.

French, Japanese, Russian and Spanish are machine translations that no native speaker has checked yet. The language list marks them with a translation icon. If you speak one of them, a review is welcome.

### Translating

Improvements to the translations and new languages are welcome. Each language is one file in [`src/KeePassPasskeyShared/Localization`](src/KeePassPasskeyShared/Localization), for example `Strings.nl.resx`. Open an issue with a suggestion, or a pull request that edits the file.

## Installation

Every option comes down to three steps: install the app, add the plugin to KeePass, and enable the provider in Windows. The [User Guide](docs/user-guide.md) then shows how to create and use your first passkey. For managed PCs, see the [Corporate Deployment guide](docs/corporate-deployment.md).

### Option A - Microsoft Store (recommended)

[<img src="https://get.microsoft.com/images/en-us%20dark.svg" width="200" alt="Get it from Microsoft Store">](https://apps.microsoft.com/detail/9nwnfhjpspgz?mode=direct)

1. Install [KeePassPasskey](https://apps.microsoft.com/detail/9nwnfhjpspgz) from the Microsoft Store and launch it.
2. Follow the built-in **Getting started** guide: click **Install plugin**, check the detected KeePass folder, and click **Install**. Restart KeePass if it is running. To copy the plugin file yourself instead, the dialog can show it in File Explorer.
3. Continue the guide: click **Advanced passkey options** and enable **KeePassPasskey** in Windows Settings.
4. Both status indicators in the **KeePassPasskey** app should show green.

<img src="docs/images/keepasspasskey-app-status.png" width="450" alt="KeePassPasskey app showing both status indicators green">

> [!NOTE]
> The Store updates the app automatically, but not the plugin. After an app update, KeePass offers the new plugin at its next start, see [Updates](docs/user-guide.md#updates).

From the command line, `winget install 9NWNFHJPSPGZ --source msstore` (or `winget install --name "KeePassPasskey" --source msstore`) installs the same package.

### Option B - GitHub install with script

1. Download `KeePassPasskey-<version>.zip` from the [releases page](https://github.com/yusei36/KeePassPasskey/releases) and extract it.
2. Run `InstallMsix.bat` as Administrator. It trusts the included certificate, installs the MSIX and starts the **KeePassPasskey** app.
3. In the app, click **Install plugin**, check the detected KeePass folder, and click **Install**. Restart KeePass if it is running. To copy the plugin file yourself instead, the dialog can show it in File Explorer.
4. Click **Advanced passkey options** in the app and enable **KeePassPasskey**.
5. Both status indicators in the **KeePassPasskey** app should show green.

### Option C - GitHub manual installation

1. Download `KeePassPasskey-<version>.zip` from the [releases page](https://github.com/yusei36/KeePassPasskey/releases) and extract it.
2. Trust the certificate: right-click `KeePassPasskey.cer` → **Install Certificate** → **Local Machine** → place it in the **Trusted People** store.
3. Install the MSIX: double-click `KeePassPasskeyProvider.Package_<version>_x64.msix` and click **Install**.
4. Start **KeePassPasskey** from the Start menu, click **Install plugin**, check the detected KeePass folder, and click **Install**. Restart KeePass if it is running. To copy the plugin file yourself instead, the dialog can show it in File Explorer.
5. Click **Advanced passkey options** in the app and enable **KeePassPasskey**.
6. Both status indicators in the **KeePassPasskey** app should show green.
7. Optionally remove the certificate, which is only needed for the installation: open **certlm.msc** → **Trusted People** → **Certificates**, find **KeePassPasskey**, and delete it.

## Credential storage

Passkeys are ordinary KeePass entries in [KeePassXC's passkey field format](https://github.com/keepassxreboot/keepassxc):

| Field | Content |
|---|---|
| `KPEX_PASSKEY_CREDENTIAL_ID` | Base64url credential ID |
| `KPEX_PASSKEY_PRIVATE_KEY_PEM` | PKCS#8 private key (PEM) |
| `KPEX_PASSKEY_RELYING_PARTY` | Relying party ID (e.g. `github.com`) |
| `KPEX_PASSKEY_USERNAME` | User name given when the passkey was created |
| `KPEX_PASSKEY_USER_HANDLE` | Base64url user handle |
| `KPEX_PASSKEY_FLAG_BE` | Backup eligibility flag (`1`/`0`, default `1`) |
| `KPEX_PASSKEY_FLAG_BS` | Backup state flag (`1`/`0`, default `1`) |
| `KPEX_PASSKEY_PRF` | Base64url [PRF](docs/user-guide.md#prf-extension) secret (optional) |

The supported algorithms are **ES256**, **EdDSA**, **RS256**, **ES384**, **ES512** and **ML-DSA-44/65/87**. Which ones new passkeys use is configurable, see the [user guide](docs/user-guide.md#signing-algorithms). The PKCS#8 OID identifies the algorithm. ML-DSA private keys are stored as RFC 9881 seed-only PKCS#8.

`FLAG_BE` and `FLAG_BS` are bits 3 and 4 of the WebAuthn authenticatorData flags byte. `BE=1` tells websites the passkey may be synced across devices, and `BS=1` that it is. Both default to `1`, as in KeePassXC. The defaults for new passkeys are configurable, and each entry can override them, see the [user guide](docs/user-guide.md#expert).

## Security

- All signing happens inside KeePass, so private keys never cross the pipe. KeePass protects them in memory. See [How is the private key protected?](docs/troubleshooting-faq.md#how-is-the-private-key-protected)
- The plugin accepts requests only from the installed MSIX app, checked by its package family name.
- The app only talks to a pipe owned by the current Windows user, and the plugin warns at KeePass startup when its pipe name is already taken.
- The pipe's ACL admits only the current user at medium integrity, so other users and lower-integrity processes can't connect.

To report a security issue, see [SECURITY.md](SECURITY.md).

## AAGUID

The AAGUID tells websites which authenticator created a passkey. KeePassPasskey's is:

`9addb28c-b46f-4402-808f-019651441ff3`

It is listed in the [FIDO Metadata Service](https://fidoalliance.org/metadata/), so websites that read it can show "KeePassPasskey" as the authenticator of your passkeys. The metadata statement is in [docs/mds/metadata-statement.json](docs/mds/metadata-statement.json).

## Building

### Prerequisites

| Requirement | Notes |
|---|---|
| Visual Studio 2026 | With the .NET desktop development workload |
| Windows SDK 10.0.26100.7175 or later | For the MSIX build and code signing |
| .NET 10 SDK (see `global.json`) | For KeePassPasskeyProvider |
| .NET Framework 4.8 SDK | For KeePassPasskeyPlugin |
| KeePass.exe 2.54 | The minimum supported version, used only to compile against. Place it at `build\KeePass.exe` |
| KeePass.exe, current version | Started for debugging. Place it at `build\KeePass\KeePass.exe` |

```powershell
# KeePass 2.54, to compile against
Copy-Item "path\to\KeePass-2.54\KeePass.exe" build\

# Your current KeePass, for debugging
Copy-Item "C:\Program Files\KeePass Password Safe 2\KeePass.exe" build\KeePass\
```

Then run the build script as Administrator. It builds, signs and installs the MSIX:

```powershell
.\scripts\Install-Provider.ps1 -Configuration Release
```

Copy the DLLs from `build\Release\` to a `KeePassPasskeyPlugin` folder inside your KeePass `Plugins` folder (for example `C:\Program Files\KeePass Password Safe 2\Plugins\KeePassPasskeyPlugin\`) and start or restart KeePass. Then click **Advanced passkey options** in the app and enable **KeePassPasskey**.

### Project structure

```
src/
  KeePassPasskeyShared/         IPC protocol definitions and shared helpers
  KeePassPasskeyProvider/       COM server (.NET 10, x64)
  KeePassPasskeyPlugin/         KeePass plugin (.NET Framework 4.8)
  KeePassPasskeyPlugin.Tests/   Unit tests (xunit.v3)
  KeePassPasskeyProvider.Package/  MSIX packaging (wapproj)
scripts/
  Install-Provider.ps1          Build, sign, and install the provider for local testing (requires elevation)
  Publish-Package.ps1           Build Release, sign, and produce distributable zip
  InstallMsix.bat               End-user MSIX installer (shipped inside the release zip)
```

## License

Copyright © 2026 Uwe Kögel

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

See [LICENSE](LICENSE) for the full license text.
