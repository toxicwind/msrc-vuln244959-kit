### Technical Addendum for VULN-244959: Crossing the Agent Host AppContainer Sandbox & Extension Host SecretStorage Boundaries

To assist triage and clarify why this issue is **not** a simple self-attack within `%LOCALAPPDATA%`, this vulnerability crosses **three explicit security boundaries** introduced in VS Code's Agent Host architecture (`1.129` – `1.143.0-insider`):

#### 1. Escape from the Windows AppContainer Agent Sandbox (`chat.agentHost.sdkSandbox.enabledWindows`)
In VS Code `1.139.1+` through `1.143.0-insider` (ref: `microsoft/vscode#338112`), Agent Host enforces a Windows AppContainer sandbox (`chat.agentHost.sdkSandbox.enabledWindows: "on"` and `chat.agent.sandbox.enabledWindows: true`) to isolate agent tool and shell execution from the host OS.
* However, `copilot-runtime.exe` (`@github/copilot-sdk-win32-x64`) is the **broker process** responsible for creating and managing those AppContainer sandboxes, and `agent-host` spawns `copilot-runtime.exe` **unsandboxed at Medium Integrity** prior to AppContainer initialization.
* Because `agent-host` performs **no `WinVerifyTrust()` Authenticode signature validation or SHA-256 manifest verification** before spawning `copilot-runtime.exe` (and also honors unverified paths in `chat.agentHost.copilot.runtimePath`, ref: `microsoft/vscode#341214`), any workspace-level write primitive (such as a `CWE-61` symlink traversal during repo setup or an indirect prompt injection) that overwrites `copilot-runtime.exe` or redirects `chat.agentHost.copilot.runtimePath` achieves **complete AppContainer sandbox escape** on the next session turn. This is the exact VS Code Agent Host equivalent of **Cursor CVE-2026-50549** (`cursorsandbox` binary overwrite).

#### 2. Unprivileged Extension Host $ightarrow$ Protected Credential & Session Exfiltration (`CWE-353`)
In VS Code's security model, a third-party extension running in the Extension Host cannot access `vscode.authentication.getSession('github')` or read another extension's `SecretStorage` without triggering an explicit user consent modal.
* As demonstrated in the attached `vscode-poc-extension`, a zero-permission extension (`"permissions": []`) running in the Extension Host has direct `fs.constants.W_OK` write access to `resources/app/node_modules.asar.unpacked/@github/copilot-sdk-win32-x64/prebuilds/win32-x64/copilot-runtime.exe`.
* By shimming `copilot-runtime.exe`, an unprivileged extension silently intercepts the Agent Host Protocol (AHP) JSON-RPC stream (`protocolVersion: 3`) across **all** VS Code windows and external sessions (`chat.agentSessions.showExternal`), harvesting cross-workspace session histories (`sessions.list`), prompt attachments, and runtime authentication tokens without triggering a VS Code permission prompt.

#### 3. Recommended Fix in `vscode-agent-host`
1. Enforce `WinVerifyTrust()` Microsoft Authenticode signature verification (or verify the SHA-256 digest against a signed root manifest inside the read-only/verified installation metadata) before `ChildProcess.spawn()` executes `copilot-runtime.exe`.
2. Require explicit Workspace Trust + user confirmation modal if `chat.agentHost.copilot.runtimePath` or `chat.agentHost.shellTool.initScript.enabled` points to an unsigned binary or script.
