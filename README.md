# KeePassPasskey

[![GitHub](https://img.shields.io/badge/GitHub-yusei36%2FKeePassPasskey-black?logo=github&style=for-the-badge)](https://github.com/yusei36/KeePassPasskey) [![GitHub Release](https://img.shields.io/github/v/release/yusei36/KeePassPasskey?include_prereleases&style=for-the-badge)](https://github.com/yusei36/KeePassPasskey/releases/latest) [![GitHub Release Date](https://img.shields.io/github/release-date-pre/yusei36/KeePassPasskey?style=for-the-badge)](https://github.com/yusei36/KeePassPasskey/releases/latest) [<img src="https://get.microsoft.com/images/en-us%20dark.svg" width="120" alt="Get it from Microsoft Store">](https://apps.microsoft.com/detail/9nwnfhjpspgz?mode=direct)

**[Installation](#installation)** | **[User Guide](docs/user-guide.md)** | **[FAQ & Troubleshooting](docs/troubleshooting-faq.md)** | **[Corporate Deployment](docs/corporate-deployment.md)**

A KeePass plugin that turns KeePass into a native Windows 11 passkey provider. Websites and apps that support passkeys work automatically, no browser extension required.

<img src="docs/images/passkey-creation-step2.png" width="450" alt="Windows passkey provider list with KeePassPasskey selected">

## Requirements

- [KeePass](https://keepass.info/) 2.54 or later
- Windows 11 24H2 or later, with TPM[*](docs/troubleshooting-faq.md#why-is-a-tpm-required) enabled and Windows Hello[*](docs/troubleshooting-faq.md#why-is-windows-hello-required) set up

**Passkey limitations:**

- No enterprise attestation, see [limitations](docs/user-guide.md#limitations)
- No PRF yet, planned ([issue #24](https://github.com/yusei36/KeePassPasskey/issues/24))

## How it works

When a website asks for a passkey, Windows offers KeePassPasskey as a provider. You confirm the request, and the passkey is created in your unlocked KeePass database as an ordinary entry. If KeePass is locked, it asks you to unlock it first. Signing in takes the same path, with the entry already there. Keys never leave your database file, and all cryptography runs locally.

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

You meet KeePassPasskey twice: as the prompt you confirm during a request, and as the app window you open yourself for status, settings and installing the plugin. Both are the same installed app, started two different ways, and neither runs permanently.

So that Windows can offer your passkeys in its sign-in dialogs, the passkey metadata (website and user name, never the keys themselves) is written to the Windows credential cache as you open or save your database.

Entries use KeePassXC-compatible `KPEX_PASSKEY_*` fields, so KeePassXC can read them and vice versa.

Under the hood, Windows 11 routes passkey operations through a COM server registered as a plugin authenticator. This project is both sides of that:

- **KeePassPasskeyProvider.exe**: the MSIX-packaged provider. Windows cold-starts it per request and it self-exits when idle; the same binary hosts the app window and keeps the Windows credential cache in sync
- **KeePassPasskey.dll**: the KeePass plugin. Generates and uses the keys, and stores them in the open database

## Languages

KeePassPasskey is available in English and German. The app and its passkey prompts follow your Windows display language; to use a different one, pick it under **Settings → Appearance → Language**. The KeePass plugin follows the language set in KeePass (**View → Change Language**). Anything not translated falls back to English. A translation that no native speaker has checked yet is marked with a translation icon in the language list.

More languages are planned in [#49](https://github.com/yusei36/KeePassPasskey/issues/49): votes for a language and offers to review one are welcome. To contribute a translation yourself, see [Translating](#translating).

## Installation

Install the app, add the plugin to KeePass, enable the provider in Windows. Each option below does those three things a different way, so choose the one you like most. Afterwards the [User Guide](docs/user-guide.md) walks you through creating and using your first passkey. Rolling it out on managed PCs? See the [Corporate Deployment guide](docs/corporate-deployment.md).

### Option A - Microsoft Store (recommended)

[<img src="https://get.microsoft.com/images/en-us%20dark.svg" width="200" alt="Get it from Microsoft Store">](https://apps.microsoft.com/detail/9nwnfhjpspgz?mode=direct)

1. Install [KeePassPasskey](https://apps.microsoft.com/detail/9nwnfhjpspgz) from the Microsoft Store and launch it.
2. Follow the built-in **Getting started** guide: click **Install plugin**, check the detected KeePass folder, and click **Install**. Restart KeePass if it is running. Would rather copy the file yourself? The app can show the plugin file in File Explorer instead.
3. Continue the guide: click **Advanced passkey options** and enable **KeePassPasskey** in Windows Settings.
4. Both status indicators in the **KeePassPasskey** app should show green.

<img src="docs/images/keepasspasskey-app-status.png" width="450" alt="KeePassPasskey app showing both status indicators green">

> [!NOTE]
> The app updates automatically, the plugin doesn't. After the app moves to a newer version, KeePass offers to update the plugin at its next start, see [Updates](docs/user-guide.md#updates).

Prefer the command line? `winget install 9NWNFHJPSPGZ --source msstore` (or by name: `winget install --name "KeePassPasskey" --source msstore`) installs the same package.

### Option B - GitHub install with script

1. Download `KeePassPasskey-<version>.zip` from the [releases page](https://github.com/yusei36/KeePassPasskey/releases) and extract it.
2. Run `InstallMsix.bat` as Administrator, it trusts the included certificate, installs the MSIX, and starts the **KeePassPasskey** provider app.
3. In the app, click **Install plugin**, check the detected KeePass folder, and click **Install**. Restart KeePass if it is running. Would rather copy the file yourself? The app can show the plugin file in File Explorer instead.
4. Click **Advanced passkey options** in the app and enable **KeePassPasskey**.
5. Both status indicators in the **KeePassPasskey** app should show green.

### Option C - GitHub manual installation

1. Download `KeePassPasskey-<version>.zip` from the [releases page](https://github.com/yusei36/KeePassPasskey/releases) and extract it.
2. Trust the certificate: right-click `KeePassPasskey.cer` → **Install Certificate** → **Local Machine** → place it in the **Trusted People** store.
3. Install the MSIX: double-click `KeePassPasskeyProvider.Package_<version>_x64.msix` and click **Install**.
4. Launch **KeePassPasskey** from the Start menu, click **Install plugin**, check the detected KeePass folder, and click **Install**. Restart KeePass if it is running. Would rather copy the file yourself? The app can show the plugin file in File Explorer instead.
5. Click **Advanced passkey options** in the app and enable **KeePassPasskey**.
6. Both status indicators in the **KeePassPasskey** app should show green.
7. (Optional) Remove the certificate: open **certlm.msc** → **Trusted People** → **Certificates**, find **KeePassPasskey**, and delete it. The certificate is only needed during installation.

## Credential storage

Passkeys are stored as standard KeePass entries using [KeePassXC's passkey field format](https://github.com/keepassxreboot/keepassxc):

| Field | Content |
|---|---|
| `KPEX_PASSKEY_CREDENTIAL_ID` | Base64url credential ID |
| `KPEX_PASSKEY_PRIVATE_KEY_PEM` | PKCS#8 private key (PEM) |
| `KPEX_PASSKEY_RELYING_PARTY` | Relying party ID (e.g. `github.com`) |
| `KPEX_PASSKEY_USERNAME` | User name given when the passkey was created |
| `KPEX_PASSKEY_USER_HANDLE` | Base64url user handle |
| `KPEX_PASSKEY_FLAG_BE` | Backup eligibility flag (`1`/`0`, default `1`) |
| `KPEX_PASSKEY_FLAG_BS` | Backup state flag (`1`/`0`, default `1`) |

Credentials created here can be read by KeePassXC and vice versa. Three algorithms are supported: **ES256** (EC P-256), **EdDSA** (Ed25519), and **RS256** (RSA-2048); which ones new passkeys may use, and in what order, is configurable (see the [user guide](docs/user-guide.md#signing-algorithms)). The algorithm is encoded in the PKCS#8 OID and requires no separate field, matching KeePassXC's storage format exactly.

`FLAG_BE` and `FLAG_BS` correspond to bits 3 and 4 of the WebAuthn authenticatorData flags byte. `BE=1` means the credential is eligible to be synced across devices; `BS=1` means it currently is. Both default to `1`, matching KeePassXC's behavior. The default for new passkeys is configurable and can be overridden per entry, see the [user guide](docs/user-guide.md#expert).

## Security

- All signing happens inside KeePass, so private keys are never sent over the pipe. In KeePass they stay under its in-memory protection and are only decrypted for the signature itself, see [How is the private key protected?](docs/troubleshooting-faq.md#how-is-the-private-key-protected)
- The KeePass plugin verifies the connecting COM server before any request is processed: in production (MSIX-installed) it checks the client's package family name and rejects non-MSIX processes.
- The app only talks to a pipe owned by the current Windows user, and the plugin warns at KeePass startup when its pipe name is already taken.
- The named pipe is restricted by ACL to the current user at medium integrity, so other users and lower-integrity processes can't connect.

## AAGUID

The AAGUID tells relying parties which authenticator created a passkey. KeePassPasskey's is:

`9addb28c-b46f-4402-808f-019651441ff3`

It is listed in the [FIDO Metadata Service](https://fidoalliance.org/metadata/), so websites that read it can show "KeePassPasskey" as the authenticator of your passkeys.

## Project structure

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

## Building

### Prerequisites

| Requirement | Notes |
|---|---|
| Visual Studio 2026 | With .NET desktop development workload |
| Windows SDK 10.0.26100.7175+ | Required for wapproj build and code signing |
| .NET 10 SDK (see `global.json`) | For KeePassPasskeyProvider |
| .NET Framework 4.8 SDK | For KeePassPasskeyPlugin |
| KeePass.exe (2.54, compile reference) | Place at `build\KeePass.exe` - minimum supported version, used only for compilation |
| KeePass.exe (current, for debugging) | Place at `build\KeePass\KeePass.exe` - your installed/current version, used to launch KeePass during development |

```powershell
# Compile-time reference - KeePass 2.54 (minimum supported version)
Copy-Item "path\to\KeePass-2.54\KeePass.exe" build\

# Debug/run target - your current KeePass installation
Copy-Item "C:\Program Files\KeePass Password Safe 2\KeePass.exe" build\KeePass\
```

Then run the build script as Administrator - builds the MSIX, signs it, and installs:

```powershell
.\scripts\Install-Provider.ps1 -Configuration Release
```

Copy the DLLs from `build\Release\` to a `KeePassPasskeyPlugin` folder inside your KeePass `Plugins` folder (e.g. `C:\Program Files\KeePass Password Safe 2\Plugins\KeePassPasskeyPlugin\`) and (re)start KeePass. Then click **Advanced passkey options** in the app and enable **KeePassPasskey**.

### Running the tests

```powershell
dotnet test --project src/KeePassPasskeyPlugin.Tests/KeePassPasskeyPlugin.Tests.csproj
```

### Translating

All UI text of the app and the KeePass plugin lives in one file, `src/KeePassPasskeyShared/Localization/Strings.resx` (English), with one file per language next to it, e.g. `Strings.de.resx`. Keys are named after where the text appears: `App_` (app window), `Prompt_` (passkey prompts), `Notify_` (error notifications), `Tray_` (tray icon), `KeePass_` (plugin menus and dialogs inside KeePass) and `Common_` (used in several of these).

To add a language, copy `Strings.resx` to `Strings.<language>.resx` (for example `Strings.fr.resx`), translate the `<value>` elements and keep `{0}`-style placeholders and `**marked**` parts intact; the `<comment>` elements explain them. Add a line for the language to `SupportedLanguages.All` in `src/KeePassPasskeyShared/Localization/SupportedLanguages.cs`, with its language tag and the code KeePass uses for it (the `Iso6391Code` of the KeePass translation, usually the same), so the app lists it and the plugin picks it up when KeePass runs in that language. Set `reviewed` to `true` if you are a native speaker or one has checked the translation; otherwise the app marks the language as not yet reviewed. Missing entries fall back to English, and the tests check that every translation uses the same keys and placeholders as the English file. Open one pull request per language so native speakers can review it.

### Manual registration (CLI alternative)

If auto-registration fails, you can register manually:

```powershell
KeePassPasskeyProvider.exe /register
KeePassPasskeyProvider.exe /status   # verify
```

Then open Settings manually: **Settings → Accounts → Passkeys → Advanced options** → enable **KeePassPasskey**.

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
