# achievement-unlock

一个面向 **Stellaris 4.6.2（Windows x64）** 的 Stellaris Launcher 原生 DLL 插件：当改变校验和的 Mod 或控制台使用会让原版关闭成就时，让游戏自己的成就判定继续按正常流程工作。

本插件只修改运行中游戏进程的少量代码字节，不生成成就、不伪造 Steam API 调用、不改存档，也不修改磁盘上的游戏文件。重启游戏后所有修改自然消失。

> 非官方项目，与 Paradox Interactive、Steam 或 Stellaris Launcher 的作者没有隶属或背书关系。

## 当前状态

- 版本：`0.1.0`
- 目标构建：`stellaris.exe` 的 PE 时间戳 `0x6B12A621`（Stellaris 4.6.2，Windows x64）
- **目标与历史运行记录**：对已安装的目标 exe 做过只读离线扫描，四个 before 签名各唯一命中一次、对应 after 各零次。另有一份**旧 MinGW 开发构建**的历史游戏日志：它记录了匹配目标构建、四个补丁全部 `applied` 和 `result: success`。该日志属于旧 DLL，不能当作下面 MSVC 构建的运行结果，也不能独立证明成就解锁。
- **本轮 MSVC x64 Release 构建**：源码和 CMake 已强制要求 MSVC x64，删除缺少 SEH 保护的非 MSVC 路径；本地已用 MSVC 19.44 x64 重新编译、链接成功（`/MT`、`/W4`、`/permissive-`、`/utf-8`）。新 DLL 的 PE 导入表只有 `KERNEL32.dll`。对补丁原语的 21 项非游戏故障注入检查全部通过；最终 DLL 的非游戏加载冒烟测试只写自身日志，因宿主不是目标游戏而零写入停用。详见[验证说明](#验证范围与证据)。
- **尚未验证**：没有在真实 Stellaris 进程加载本轮新 MSVC DLL，也没有重新实测游戏内成就判定/解锁、多人同步、云存档、长期稳定或与其他注入型插件的兼容性。用户此前反馈过旧构建的功能与插件冲突观察；本仓库不把这些反馈或旧日志当成本轮新构建的实测结果。GitHub Actions 工作流尚未在远端运行，自动更新未启用。**这份本地候选包没有经过新构建的游戏内验收，不应称作已实机验收的正式发布。**

更详细的机制、签名、原子写和失败回滚说明见 [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md)。

## 它做什么

原版会在以下情况把成就资格置为不可用：检测到改变校验和的 Mod、使用控制台，或从带有相关标记的存档读取状态。本插件在游戏进程中定位并修改四个核心代码点：

| 标识 | 修改（机器码） | 作用 |
|---|---|---|
| `mods-file-checksum` | `85 C0` → `31 C0` | 把校验和比较后的 `test eax,eax` 改成 `xor eax,eax`，让“校验和不匹配”不再禁用成就 |
| `console-save-flag` | 存储立即数 `01` → `00` | 控制台使用后，不把当前局/存档的 cheated 标志写成 1 |
| `console-manager-flag` | 存储立即数 `01` → `00` | 控制台使用后，不把成就管理器里的禁用位写成 1 |
| `save-load-manager-flag` | `88 88` → `EB 04` | 读档时用短跳跳过“把存档标志复制到成就管理器禁用位”的存储指令 |

它只改上面这些**门控/状态写入**。校验和本身仍由游戏真实计算，成就条件、触发条件和解锁调用仍由游戏执行。插件不代替游戏判断任何成就。

### 明确不做

- 不调用 Steam API，不伪造解锁，不直接生成成就或解锁提示。
- 不修改存档、不清理存档里已经写入的 cheated 标志，也不修改磁盘上的校验和值或游戏文件。
- **不修复旧档**：如果旧版游戏或其他工具已经从存档清空了活跃成就列表，本插件不做列表恢复，也不实现相关 hook。
- 不开放铁人模式控制台，不改变控制台是否可用；也不修改铁人控制台相关代码。
- 不隐藏校验和警告、不修改提示文本或 tooltip；不实现纯 UI 相关补丁。
- 不联网、不上传遥测、不下载内容。
- **不做周期性管理器守护**：不循环写成就管理器对象；如果其他代码、调试开关或其他工具之后再次写入禁用位，本插件不会持续纠正。
- 设置只在启动时读取一次，不支持运行中热重载；修改配置后需要重启游戏。
- 不卸载自己或其他模块，不替换代理 DLL，不加载其他插件。

## 兼容性

| 项目 | 要求 |
|---|---|
| 操作系统 | Windows x64 |
| 游戏 | Stellaris 4.6.2，`stellaris.exe` PE 时间戳 `0x6B12A621`，`SizeOfImage` 由 PE 头读取 |
| 启动方式 | 仅通过支持 schema 2 插件的 Stellaris Launcher 注入；直接按 Steam 的“开始游戏”不会加载插件 |

双层检查：

1. manifest 的 `game.exe_timestamps` 只列出 `0x6B12A621`，其他构建不会被启动器作为兼容插件加载。
2. DLL 的 worker 线程自己再次检查主模块是 x64 PE32+，且 PE 时间戳必须等于 `0x6B12A621`。不匹配时只写日志并安静停用，**零内存写入**。

本版本只为这一个构建实现，没有为旧版本加入回退签名。公开研究项目 r9.2 的作者说明其实现尚未在 4.6.x 实机验证；本插件是独立编写的实现，只复用了公开记录的机制和签名事实，不打包、不链接、不调用上游的 DLL 或工具。离线核对只能证明目标 exe 中这些字节模式唯一存在，不能证明游戏内解锁行为。

## 安装

Release 压缩包的内容就是插件文件夹本身，没有多余的外层目录：

```text
achievement-unlock/
  stl-plugin.json
  achievement_unlock.dll
  defaults/achievement_unlock.ini
  docs/IMPLEMENTATION.md
  README.md
  LICENSE
```

1. 下载 `achievement-unlock-0.1.0.zip` 和同名的 `.sha256`（文件内容为小写 SHA-256、两个空格、压缩包文件名），可选用 `Get-FileHash .\achievement-unlock-0.1.0.zip -Algorithm SHA256` 核对哈希。非 tag 的 CI 构建是单独的 `achievement-unlock-dev-<7位提交>.zip`，不应当作正式版使用。
2. 解压到：

   ```text
   Documents\Paradox Interactive\Stellaris\plugins\achievement-unlock\
   ```

   解压后 `stl-plugin.json` 应直接位于该目录中。也可以解压到任意临时位置，再用启动器的 **Plugins > Install** 或 `stl plugin install <目录>` 安装。
3. 在启动器的播放集/Plugins 页面启用 `Achievement Unlock`（或 `stl plugin enable achievement-unlock`）。按启动器要求确认允许加载 DLL 插件。
4. **必须通过 Stellaris Launcher 启动游戏**（`stl launch` 或启动器的 Play 按钮）。从 Steam 直接启动或其他启动器不会加载这个 DLL；这是启动器插件的加载方式决定的。

启动器会生成 `config\achievement_unlock.ini`。`defaults\` 是只读默认值，启动器更新时会替换；不要在那里保存个人设置。

更新或卸载：

- 先完全退出游戏，再替换文件或删除 `plugins\achievement-unlock\` 整个目录。游戏运行时 DLL 已被加载，文件会被占用。
- 更新会保留 `config\`；手动覆盖时不要删除自己的 `config\achievement_unlock.ini`。`logs\` 只是每次启动都会覆盖的运行日志，丢失不影响设置。
- 卸载后重启游戏即可回到完全原版行为；本插件没有写入游戏目录或存档，没有需要清理的持久补丁。

## 设置

配置文件：`<插件目录>\config\achievement_unlock.ini`。插件只读取这个文件；不存在时使用内置默认值，但不会自己创建 `config\`。

```ini
[general]
enabled = true
probe_only = false
```

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | `false` 时完全停用：不扫描签名、不写内存，只写启动日志 |
| `probe_only` | `false` | `true` 时定位四个签名并把状态写入日志，但绝不修改内存或页保护；仍要求 `enabled = true` |

布尔值接受 `1/0`、`true/false`、`yes/no`、`on/off`（不区分大小写）。其他规则：

- 支持 UTF-8 BOM；`;` 或 `#` 开头的整行是注释；`[general]` 之外的内容忽略并警告。
- 未知键忽略并在日志中给出警告；同一已知键多次出现时最后一个合法值生效。
- 配置文件缺失：使用内置默认值（启用、非 probe）。
- **配置文件存在但读不了、超过 65536 字节、含 NUL，或 `enabled`/`probe_only` 的值非法：本次启动安全停止，不扫描、不写内存。** 修复配置后重启即可。
- 每次游戏启动只读一次；修改后必须重启游戏，不支持热重载。

### 只检查、不写入（probe 模式）

1. 将 `config\achievement_unlock.ini` 的 `enabled` 保持为 `true`，把 `probe_only` 改为 `true`。
2. 完全重启游戏（仍通过 Stellaris Launcher）。
3. 查看 `logs\achievement_unlock.log`。每个补丁会显示 `needs-patch` 或 `already-patched`；只有四个点都可用才会报告 `probe complete`，且不会写内存。
4. 改回 `probe_only = false` 并重启游戏，才会真正应用内存补丁。

如果签名缺失、多命中、状态不一致或目标页不可用，probe 和应用模式都会报告错误并安全停止；区别只是应用模式在全部预检通过之前也不会写任何字节。

## 日志与排查

日志：`<插件目录>\logs\achievement_unlock.log`。每次启动覆盖旧日志，UTF-8（带 BOM）；写入时允许其他程序同时读取（`_SH_DENYWR`）。如果 `logs\` 不存在，插件只创建这个目录。**如果日志文件打不开，本次启动直接静默停用，不扫描也不写内存**，因为无法留下写入审计记录。需要保留某次历史日志时，请在下次启动前先复制备份。

首行包含插件版本、插件目录、设置文件路径、exe 路径以及检测到的游戏 PE 时间戳/预期构建。之后记录实际生效的设置、四个补丁各自的目标 RVA、原子块旧值/新值、`applied` / `already-patched` / 失败原因，以及回滚结果。地址和 `rva` 仅用于排错，代码不依赖写死 RVA；每次都由签名重新定位。

若补丁字节已经发布，但 `FlushInstructionCache` 失败或页保护没有恢复，日志会记录 `WARN`，最终以 `ERROR result: completed with warnings; ... restart the game and keep this log` 收尾，worker 返回非零。它**不会**把这算成干净成功，也不会在四个补丁都已写入后冒险自动撤销；请按日志要求重启游戏。若某个补丁发布失败，只逆序回滚本次此前已应用的补丁，并使用**首次写入前保存的页保护**恢复；写入失败的那个补丁本身如果也没能恢复页保护，会记录 `rollback FAILED` / `CRITICAL`。启动器是否展示或处理 worker 的返回值未经验证；日志才是主要审计记录。

日志格式示意（尖括号是运行时值，不是实际运行结果）：

```text
<UTC> INFO achievement-unlock 0.1.0 | plugin_dir=<...> | config=<...> | game=<...> | build=timestamp=0x6B12A621 machine=0x8664 expected=0x6B12A621 (Stellaris 4.6.2)
<UTC> INFO compatibility: x64 PE32+ confirmed; PE timestamp 0x6B12A621 matches the target build Stellaris 4.6.2
<UTC> INFO patch mods-file-checksum: state=needs-patch target=<...> rva=<...> block=<...> old=<...> new=<...> | unique before signature; atomic block prepared
<UTC> INFO applied: patch=mods-file-checksum block=<...> old=<...> new=<...>
<UTC> INFO result: success; applied=4, already-patched=0; all primary patches are active in this process
```

常见情况：

| 日志 | 含义 / 处理 |
|---|---|
| `unsupported game build` / `not an x64 PE32+ image` | 不是目标构建；零写入。不要绕过版本检查 |
| `neither before nor after signature was found` | 游戏 exe 与目标构建不一致，或文件被修改；安全停止 |
| `before signature matched N times` / `ambiguous` | 签名不唯一，拒绝猜测；安全停止 |
| `inconsistent` / `unsupported` | 目标字节不一致、跨原子发布块或页面不可读写；安全停止 |
| `config error` | 修复配置文件中的非法值或读取问题后重启 |
| `already-patched` | 当前进程里该点已是目标字节（例如重复加载或兼容工具已处理），不会重复写 |
| `completed with warnings` | 字节已经写入，但指令缓存刷新或页保护恢复未完成；本次运行不算干净成功，应立即重启游戏并保留日志 |
| `rollback ok` / `rollback FAILED` / `CRITICAL` | 写失败时会逆序回滚；`FAILED` 表示字节、缓存刷新或原页保护恢复至少一项未完成，可能仍留有补丁或 RWX 页，应立即重启游戏并保留日志 |
| 没有日志 | 插件可能未加载，`CreateThread` 创建 worker 失败，或 `logs\` 不可写导致它在写入前就安全停用；确认是从 Stellaris Launcher 启动、插件已启用、DLL 位于插件目录且未被安全软件拦截 |

原生 DLL 加运行时改内存可能触发安全软件的启发式拦截；这属于实际部署环境差异，本仓库没有针对特定安全软件做绕过。

## 使用边界

- **先备份存档。** 这是对游戏进程的运行时修改，不是官方功能。虽然不写存档，但成就资格判定被改变，使用前请备份想保留的铁人/云存档。
- **推荐仅单人离线使用。** 本插件只改本机进程，不联网；但未测试多人同步、云存档、不同玩家配置混用的情况。成就资格状态可能因各玩家设置不同而不一致。如果要在联机中使用，建议所有玩家使用相同插件版本和相同设置，并自行承担未验证的风险。
- 已写入旧存档的 cheated 标记不会被清除；旧版游戏或其他工具已清空的活跃成就列表不会被恢复。不要把它当作存档修复工具。
- 不提供运行中守护；其他插件、调试功能或后续代码重新写管理器状态时，本插件不会纠正。需要完全干净的状态时退出游戏重启即可。
- 这是非官方项目，不保证与其它注入型插件兼容，也不保证在所有启动器版本、覆盖层、杀毒软件或游戏启动参数下都可用。

## 从源码构建

需要 Windows x64、CMake ≥ 3.20、Visual Studio 2022（MSVC v143 或更新，含“使用 C++ 的桌面开发”工作负载）。**只支持 MSVC x64（`cl.exe`）**：原始内存读取和 64 位比较交换依赖 MSVC 的结构化异常处理（SEH）来捕获访问异常；`CMakeLists.txt` 在非 Windows、非 64 位或非 MSVC 工具链上于配置阶段直接报错，`src/patch.cpp` 还有编译期 `#error` 门禁。没有 GCC、Clang 或 MinGW 的替代实现，也没有 `ReadProcessMemory`/裸 CAS 的 fallback 分支。没有第三方依赖，不下载 MinHook；Release 使用静态 CRT（`/MT`，Debug 为 `/MTd`），不需要额外的 VC 运行库 DLL。

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
```

产物：

- `build\Release\achievement_unlock.dll`
- `build\plugin\achievement-unlock\`：已放好 manifest、DLL、`defaults\`、`docs\`、`README.md`、`LICENSE` 的本地插件目录，可直接用启动器安装/链接。

### 验证范围与证据

下面按证据来源区分，避免把不同构建或不同层级的测试混为一谈：

| 层级 | 实际证据 | 能说明什么 / 不能说明什么 |
|---|---|---|
| 离线目标核对 | 已安装目标 exe 的 PE 头和四组签名字节扫描 | 只能说明该构建中 before 唯一、after 不存在；不是运行时结果 |
| 历史游戏运行（旧 MinGW 构建） | 旧 DLL 生成的游戏日志：匹配 `0x6B12A621`，四个 `needs-patch`，四条 `applied`，`result: success`，无 warning/error | 说明那一份旧构建曾被游戏加载并写过四个补丁；不证明本轮 MSVC DLL 在游戏里运行、独立解锁成就、长期稳定或其他插件兼容 |
| 用户历史反馈（旧构建） | 用户此前报告过功能与插件冲突观察 | 仅作历史来源，不是本仓库可复现的新测试，不扩展为兼容性保证 |
| 本轮本地 MSVC 构建 | 修改后的源码实际编译、链接为 Release DLL；PE 检查为 x64 PE32+，导入表只有 `KERNEL32.dll` | 说明当前源码能由强制 MSVC 路径构建；不是 GitHub Actions 运行证据 |
| 本轮非游戏白盒故障注入 | 直接包含 `patch.cpp` 的独立测试程序调用真实的 `safeRead`、`atomicCas64`、`publishBlock`、`rollbackBlock`，注入保护/刷新失败，21 项检查通过 | 覆盖自有测试页上的 SEH 读取/CAS、页保护恢复和回滚原语；**不是**完整 `runPlugin` 在模拟游戏模块上的集成测试，更不是游戏内测试 |
| 本轮非游戏加载冒烟 | 最终 DLL 复制到隔离研究目录，由 64 位 Python 进程加载；worker 写自身日志并报告不支持的宿主构建后停用 | 说明新 DLL 可以加载、worker 能运行并 fail closed；Python 宿主不是游戏，不证明 SEH 游戏路径或解锁 |

本轮没有运行远端 CI，也没有加载或操作真实游戏来测试新构建。游戏内效果最终仍由游戏和 Steam 决定。

### CI 与 Release

[.github/workflows/build-release.yml](.github/workflows/build-release.yml) 在 `windows-2022` 上运行（工作流尚未在远端实际执行）：

1. `python tools/check_plugin.py --source` 检查仓库布局和 manifest；
2. 用 Visual Studio 17 2022 x64 构建 Release，并组装 `build\plugin\achievement-unlock`；
3. 把 DLL、manifest、defaults、docs、README、LICENSE 复制到 `package/stage/achievement-unlock/`，用 `check_plugin.py --dir ... --release` 检查（tag 时额外校验 tag）；
4. 生成 `package/achievement-unlock-<version>.zip` 与同目录 `.sha256`，上传 artifact；`v0.1.0` tag 对应的正式资产名是 `achievement-unlock-0.1.0.zip`；
5. 推送 `v*` tag 时发布 GitHub Release，附加 `*.zip` 和 `*.sha256`。

普通 push/PR 生成 `achievement-unlock-dev-<7位提交>.zip`；tag 构建要求 `v<version>` 与 manifest 的 `version` 一致（例如 `v0.1.0`）。发布前同步修改 `plugin/stl-plugin.json`、`CMakeLists.txt` 的 `project(... VERSION ...)`、`src/plugin.cpp` 的 `kVersion`，再创建/推送对应 tag。工作流触发分支写的是 `main`；如果仓库默认分支不叫 `main`，请相应修改 workflow。

### 发布后补全自动更新（当前未启用）

当前 manifest **有意省略** `update` 和 `homepage`，因为仓库的 GitHub 地址尚未确定，不能编造。没有这两项时，启动器不会启用针对本插件的自动更新，需要手动下载 Release 包。创建真实仓库并启用 GitHub Releases 后，可把 manifest 的对应字段补成：

```json
{
  "update": {
    "github": "OWNER/REPOSITORY",
    "asset": "achievement-unlock-*.zip"
  },
  "homepage": "https://github.com/OWNER/REPOSITORY"
}
```

把 `OWNER/REPOSITORY` 换成真实地址。启动器的自动更新读取 Latest 正式 Release，按 `update.asset`（`*` 匹配任意字符串）选择附件，并在存在 `<资产名>.sha256` 时校验下载。工作流给 tag 产出的名字是 `achievement-unlock-<version>.zip`（**没有** `v` 前缀），所以示例用 `achievement-unlock-*.zip`；带 `-` 的 tag 会被标为预发布。在补全并核实真实仓库地址前，自动更新仍未启用，请手动下载。

## 项目结构

```text
.
├── .github/workflows/build-release.yml
├── .gitignore
├── CMakeLists.txt
├── LICENSE
├── README.md
├── docs/
│   └── IMPLEMENTATION.md
├── plugin/
│   ├── stl-plugin.json
│   └── defaults/achievement_unlock.ini
├── src/
│   ├── dllmain.cpp
│   ├── plugin.hpp / plugin.cpp
│   ├── patch.hpp / patch.cpp
│   ├── config.hpp / config.cpp
│   ├── log.hpp / log.cpp
└── tools/
    └── check_plugin.py
```

## 许可证与致谢

本仓库代码以 [MIT License](LICENSE) 发布，版权行是 `Copyright (c) 2026 achievement-unlock contributors`。

参考资料与灵感来源（仅参考公开的插件规范、机制和字节签名事实，本实现的代码为独立编写）：

- Stellaris Launcher 的 [PLUGINS.md](https://github.com/Yidhar/stellaris-launcher/blob/main/docs/PLUGINS.md) 与 [PLUGIN_HANDBOOK.md](https://github.com/Yidhar/stellaris-launcher/blob/main/docs/PLUGIN_HANDBOOK.md)
- [stellaris-perf](https://github.com/Yidhar/stellaris-perf)：插件目录布局、CMake/CI 发布方式的风格参考；未复用其引擎 SDK 或 MinHook 依赖
- [Stellaris-Achievement-Unlocker](https://github.com/MyresMkG/Stellaris-Achievement-Unlocker)（作者 MyresMkG）：公开的成就机制研究、补丁位置和签名字节；未打包、未链接、未调用其 DLL/工具，也未复制其源码
- 本机安装的 Stellaris 4.6.2 可执行文件：做过离线 PE/签名字节核对；历史游戏日志仅属于旧 MinGW 构建，本轮新 MSVC 构建未在游戏内测试

Stellaris、Paradox Interactive 和 Steam 是其各自权利人的商标或产品；本项目不是官方产品。
