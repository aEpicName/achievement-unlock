# 实现说明

本文记录 `achievement-unlock` 0.1.0 的设计、实际写入的字节、定位方式、失败策略和未实现范围。代码入口在 `src/`；目标构建是 PE 时间戳 `0x6B12A621` 的 Windows x64 `stellaris.exe`（Stellaris 4.6.2）。

## 1. 设计目标

让游戏自己的成就判定在以下情况下仍被视为可用：

- 启用了改变校验和的 Mod；
- 使用了控制台；
- 读取带有 cheated 标志的存档时，不把该标志复制到成就管理器的禁用位。

插件不接管解锁逻辑：不调用 Steam API、不伪造解锁、不改存档，也不修改游戏磁盘文件。它只修改运行中进程的成就门控和状态写入。

## 2. 四个核心补丁

源码中的签名与替换字节位于 `src/patch.cpp` 的 `definitions()`。`delta` 是相对签名首地址的补丁起始偏移，`length` 是要改的字节数。

| # | id | before（hex） | delta / length | 替换 | after（用于识别已处理状态） |
|---|---|---|---|---|---|
| 1 | `mods-file-checksum` | `8B F0 85 C0 41 0F 94 C6` | `2 / 2` | `85 C0` → `31 C0` | `8B F0 31 C0 41 0F 94 C6` |
| 2 | `console-save-flag` | `C6 80 FC 00 00 00 01 E8` | `6 / 1` | `01` → `00` | `C6 80 FC 00 00 00 00 E8` |
| 3 | `console-manager-flag` | `C6 80 83 00 00 00 01` | `6 / 1` | `01` → `00` | `C6 80 83 00 00 00 00` |
| 4 | `save-load-manager-flag` | `0F B6 8E FC 00 00 00 88 88 83 00 00 00` | `7 / 2` | `88 88` → `EB 04` | `0F B6 8E FC 00 00 00 EB 04` |

补充说明：

- #1：`test eax,eax` 改成 `xor eax,eax`，使后续 `setz r14b` 走“匹配”结果；真实校验和计算未改。
- #2：控制台使用路径里写当前局/存档 cheated 字节的 `01` 改为 `00`。
- #3：控制台使用路径里写成就管理器禁用字节的 `01` 改为 `00`。after 只覆盖这条指令本身，不依赖下一条指令的形状。
- #4：读档路径把存档中的标志复制到管理器；用 `EB 04` 跳过随后的 `mov [rax+83h], cl` 存储。该补丁的 after 签名只有 9 字节，因为它只覆盖到被替换的两字节为止；原指令剩余的被跳过字节留在原地，不参与匹配。

只实现这四个 primary 点。没有加入旧版本 fallback 签名、铁人控制台补丁、校验和警告/UI/tooltip 补丁、旧档成就列表恢复 hook，也没有实现周期性写 `CAchievementsManager` 的守护循环。

## 3. 目标构建的离线核对记录

以下数据来自研究阶段对已安装 exe 的只读离线扫描，不是游戏内运行结果。目标文件：

- 路径：`E:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe`
- 大小：`47,419,512` 字节
- PE machine：`0x8664`（x64）
- PE timestamp：`0x6B12A621`（manifest 与 DLL 的常量一致）

| id | 签名首地址 RVA | 签名所在文件偏移 | 目标 RVA（+delta） | 目标 RVA mod 8 / 长度 |
|---|---:|---:|---:|---|
| `mods-file-checksum` | `0x1DD2A0` | `0x1DC6A0` | `0x1DD2A2` | `2` / 2（块内偏移 2–3） |
| `console-save-flag` | `0xA30B67` | `0xA2FF67` | `0xA30B6D` | `5` / 1 |
| `console-manager-flag` | `0xA30B73` | `0xA2FF73` | `0xA30B79` | `1` / 1 |
| `save-load-manager-flag` | `0x2E75F5` | `0x2E69F5` | `0x2E75FC` | `4` / 2（块内偏移 4–5） |

离线扫描时四个 before 签名各命中 1 次、对应 after 各命中 0 次。表中地址只用于人工排错和复核，**DLL 不写死任何 RVA**：运行时必须重新按字节签名扫描，地址会随 ASLR 和加载器布局变化。四个目标都落在单个对齐 8 字节块内，CAS 发布不会跨块。

## 4. 启动与校验流程

`DllMain`（`src/dllmain.cpp`）只做：

1. `DLL_PROCESS_ATTACH` 时调用 `DisableThreadLibraryCalls(module)`；
2. `CreateThread` 创建 worker 线程，立即 `CloseHandle`；worker 返回 `runPlugin()` 的状态作为线程退出码，日志是主要审计记录；
3. 返回 `TRUE`。不等待线程、不加载库、不调用引擎、不做文件或网络操作。

worker（`src/plugin.cpp`）按以下顺序运行：

1. 用 `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, 自己模块内函数地址, &self)` 找到自身模块，再用 `GetModuleFileNameW` 取 DLL 全路径，取父目录作为插件目录。不依赖当前工作目录，不写死 `Documents` 路径，不增加模块引用计数。
2. 计算 `logs\achievement_unlock.log` 与 `config\achievement_unlock.ini`。只尝试创建 `logs\`；不创建 `config\`。日志用 `_wfsopen(..., L"wb", _SH_DENYWR)` 覆盖打开，并写入 UTF-8 BOM。
3. 主模块为 `GetModuleHandleW(nullptr)`。`inspectModule` 通过 SEH 保护的内存读取检查 DOS 头、`e_lfanew`、PE 签名、`IMAGE_NT_HEADERS64` 的 machine、OptionalHeader magic、TimeDateStamp 和 SizeOfImage。
4. 写日志首行（版本、插件目录、设置文件、游戏路径、检测到的构建/预期构建）和模块信息。
5. 校验构建：必须可读 PE、x64、PE32+、时间戳等于 `0x6B12A621`、SizeOfImage 非零、不超过 512 MiB 且范围不溢出。否则记录原因并返回，**不做任何写入**。
6. 读取配置（见第 7 节）。`enabled=false` 时在扫描前返回；配置错误时返回且不扫描。
7. `planPatches` 扫描并预检全部四个点（见第 5 节），只读内存。
8. 日志逐项记录状态。任何一项不可用则整体安全停止，此时还没有写任何字节。
9. `probe_only=true`：记录汇总并返回，不写内存；若全部已 patched，也只记录结果。
10. 对每个 `needs-patch` 点调用 `publishBlock`（见第 6 节）。全部发布且缓存刷新、页保护恢复均成功，才记录 `result: success` 并返回 0。若字节已发布但刷新或页保护恢复有警告，记录 `completed with warnings` 并返回 1，不自动撤销四个已发布的补丁，要求重启。若中途某个点发布失败，逆序回滚本次已经应用的点；只有回滚的字节、缓存刷新和原页保护恢复都完成，才报告干净回滚。两种失败路径均返回 1。

所有日志消息通过单 worker 线程顺序写入；`flush` 后其他进程可立即读取。DLL 不卸载自身或其他模块，不安装全局钩子，不修改其它插件的 hook。

## 5. 签名定位与状态判定

`findPattern` 从主模块基址到 `base + SizeOfImage` 枚举 `VirtualQuery` 区域：

- 只扫描 `MEM_COMMIT` 且保护允许读取的区域；跳过 `PAGE_GUARD`/`PAGE_NOACCESS`；
- 每个区域按 256 KiB 分块读取，块尾保留 `patternLen - 1` 字节重叠，保证跨块边界的匹配不会被漏掉；
- 只支持 MSVC x64 构建；`__try/__except` 包裹 `memcpy` 做安全读取，也包裹原子比较交换。没有非 MSVC 的 `ReadProcessMemory` 或裸 CAS 分支；
- 精确比较固定字节串（没有 wildcard）。遇到已提交却读失败的区域，扫描结果标记为 incomplete，而不是悄悄忽略。

每个补丁先扫描 before：

| before 命中数 | 后续动作 | 状态 |
|---:|---|---|
| `> 1` | 不再看 after；拒绝猜测 | `ambiguous` |
| `1` | 取该地址为 match；验证页属性、原子块对齐、旧字节 | 通过则为 `needs-patch`，否则 `unsupported` / `inconsistent` |
| `0` | 扫描 after | 见下 |

当 before 为 0 时：

| after 命中数 | 状态 | 含义 |
|---:|---|---|
| `1` | `already-patched` | 当前进程里该点已经是目标字节，不重复写 |
| `0` | `not-found` | 两个签名都不存在，说明不是预期代码或 exe 被改动 |
| `> 1` | `ambiguous` | 无法确定目标，拒绝猜测 |

`scan incomplete` 归为 `unsupported`。`inconsistent` 指签名命中但目标字节/块状态与预期不一致。`ScanReport::allUsable` 只在每个点都是 `needs-patch` 或 `already-patched` 时通过；所有扫描和预检都在第一次写入之前完成。

对 `needs-patch` 的额外只读预检：

- 目标范围必须仍在主模块 `SizeOfImage` 内；
- 目标字节必须位于一个单一对齐 8 字节块内（若跨块则 `unsupported`，不拆成两次写）；
- 该块所在的 `VirtualQuery` 区域必须是 `MEM_COMMIT`、`MEM_IMAGE`、`AllocationBase` 等于主模块基址、可读且覆盖整个 8 字节块；
- 读取该 8 字节旧值，确认目标偏移处的字节等于 before 中的 from，然后在副本中只改目标字节，得到 newBlock；其余相邻字节保持原值。

## 6. 原子发布、页保护与回滚

为满足“2 字节补丁不能拆成两次可见写”的要求，`publishBlock(block, expected, desired)` 和内部 `writeBlock` 的步骤是：

1. `VirtualProtect(block, 8, PAGE_EXECUTE_READWRITE, &oldProtect)`，只改包含该对齐块的页；失败则直接返回，不尝试 CAS；
2. 成功后立即把 `oldProtect` 存入 `WriteOutcome::originalProtect`，供应用循环记录本次运行第一次写该块前的保护；
3. 用 `InterlockedCompareExchange64` 对整块做一次原子 CAS：只有当前 64 位值严格等于 `expected` 时才替换为 `desired`，并返回旧值。这同时保证目标字节和相邻字节没有在预检后被并发改动；
4. CAS 成功则标记 `applied=true`，再调用 `FlushInstructionCache(GetCurrentProcess(), block, 8)`，失败记 `flushed=false` 和错误码；
5. 无论 CAS 成功、失败还是异常，都尝试 `VirtualProtect(..., oldProtect, ...)` 恢复原页保护，并记录是否成功和错误码。

一个对齐的 8 字节块不会跨 4 KiB 页，因此页保护范围是确定的。64 位 CAS 在 x64 上是对齐原子操作，目标两个字节作为同一个 8 字节发布的一部分，不会出现只写了一个字节的中间态。

核心状态机：

- CAS 返回的旧值等于 expected：`applied=true`。若 Flush 失败或恢复保护失败，日志给出 `Win32 error` 并标记警告，但字节已经生效。应用循环把该点连同 `originalProtect` 记录到 `applied` 列表。
- CAS 返回的旧值不等于 expected：`applied=false`，说明预检后块被其他代码改动；不会强行覆盖。
- CAS 本身异常（`atomicCas64` 的 SEH 捕获并返回 false）或首次 `VirtualProtect` 失败：`applied=false`，记录错误码。

全部点都发布成功时：

- 无警告：日志 `result: success; applied=... already-patched=...`，worker 返回 0。
- 任一点 Flush 失败或 forward 页保护恢复失败：已写入的字节不回退（全部发布后没有安全的自动撤销策略），每条警告包含对应错误码；最终日志为 `ERROR result: completed with warnings; ... restart the game and keep this log`，worker 返回 1。页保护恢复失败还会记录首次请求 RWX 前的保护值和 `the page may remain RWX`。

应用循环中一旦某个点失败：

1. 按已应用列表的逆序调用 `rollbackBlock(block, newBlock, oldBlock, originalProtect)` 做回滚 CAS；它委托同一 `writeBlock`，但最后显式恢复该点第一次 forward 前保存的保护，而不是重新读取可能已经被失败 forward 留成 RWX 的当前保护；
2. 只有回滚 CAS 的 `applied && flushed && protectionRestored` 全部为真才记录 `rollback ok`；否则记录 `rollback FAILED`，并按实际失败项报告 `Win32 error`。字节已恢复但 Flush/保护恢复失败时明确写 `bytes restored by compare-exchange, but ...`；保护恢复失败还会附 `original_protect` 和 `the page may still be RWX`；
3. 失败 forward 本身若也没能恢复页保护，即使先前已应用的点全部回滚成功，也不是干净停止：`rollbackOk` 初始为 `outcome.protectionRestored`，因此同样进入 `CRITICAL: rollback or page-protection cleanup is incomplete`，提示立即重启游戏并保留日志。只有回滚和页保护清理都成功时才报告 `safe stop: every patch applied in this run was rolled back`；
4. 该路径返回 1，不自动重试、不继续发布后续补丁。

回滚本身也失败属于极端情况（例如页面/块又被其它代码改写）；日志会如实保留，不会谎称干净。

## 7. 配置解析

`src/config.cpp` 只读取插件目录下 `config\achievement_unlock.ini`，不读取 `defaults\` 作为运行时配置，也不写任何配置文件。

- `CreateFileW` 以共享读打开；`ERROR_FILE_NOT_FOUND`/`ERROR_PATH_NOT_FOUND` 视为缺失，使用内置 `Settings{enabled=true, probe_only=false}`。
- 其他打开/读取错误、超过 65536 字节、包含 NUL 字节：返回 `ConfigStatus::Error`，启动在扫描前安全停止。
- UTF-8 BOM 会被去除；注释行以 `;` 或 `#` 开头；节 `[general]` 不区分 ASCII 大小写；节外键忽略并产生警告。
- 未知键、格式错误但不影响已知键的行产生警告并忽略；最后一个合法已知值生效。
- `enabled` / `probe_only` 的非法值（包括行内注释导致值不纯）返回错误并安全停止，而不是静默启用。`probe_only=true` 且 `enabled=false` 时 `enabled` 优先，插件完全停用。

只在 worker 启动时读取一次，没有 mtime 轮询或热重载。

## 8. 日志与错误处理

- 路径：`<插件目录>\logs\achievement_unlock.log`；
- 每次启动截断写入；UTF-8 BOM；每条消息 `YYYY-MM-DDTHH:MM:SS.mmmZ LEVEL ...`（UTC）。这会覆盖插件目录里上一次的运行日志，需要保留历史证据时先复制备份，不要在保留证据时随意重启；
- 使用 `_wfsopen` + `_SH_DENYWR`，允许其他进程在游戏运行时读取；
- 首行含版本、插件目录、设置路径、游戏路径、PE 时间戳和预期构建；
- 每个补丁记录 `state`、`target`、`rva`；`needs-patch` 还记录 `block`、`old`、`new`；失败时带具体 Win32 错误；
- 日志打不开时本次启动直接静默停用，不扫描也不写内存，不弹出消息框；这是为了让插件以可审计、安静失败的方式运行。

不调用引擎函数，不修改堆对象或游戏存档；没有后台循环。补丁只在本进程内存，退出游戏即失效。

## 9. 未实现与已知边界

1. **无管理器守护**：公开研究中有一种高风险做法是每 200 ms 读取并强制写 `CAchievementsManager` 的若干字段（包括调试成就位）。本项目不实现，不保证运行中其它代码再次置位时自动纠正。
2. **不恢复旧档成就列表**：不 hook `CAchievementsManager::Update`，不清空/重建/恢复列表，也不处理已经写入存档的 cheated 标志。
3. **无旧版本回退签名**：只接受目标构建的四个 primary 签名。多命中、零命中或目标页不符时安全停用。
4. **无 UI 改动**：不隐藏校验和警告，不改 tooltip，不改变控制台可用范围。
5. **无运行中重载**：修改配置后需要重启。
6. **实机检验范围**：当前 MSVC x64 Release 构建已在真实 Stellaris 4.6.2 进程中加载，日志匹配 `0x6B12A621`，四个补丁全部 `applied`，`result: success; applied=4, already-patched=0; all primary patches are active in this process`。这确认了目标进程中的加载、签名定位与补丁启用；实际成就判定和解锁仍由游戏与 Steam 决定，受游戏版本、启动方式、Ironman、多人模式、Steam 状态、其它插件和存档状态共同影响。
7. **时间戳不是完整性签名**：PE 时间戳只用于构建兼容性门控；若有人构造同时间戳但不同代码的 exe，仍可能通过构建检查，但四个签名扫描会以失败关闭的方式拒绝写入。
8. **当前构建的验证记录**：当前 MSVC x64 Release 构建已在目标游戏进程中完成实机检验，日志确认四个补丁全部启用、`result: success`。此外还有本地编译/链接、PE 静态检查、21 项补丁原语白盒故障注入和非游戏加载拒绝测试；实机结果与各层证据见 README 的验证范围与证据。

## 10. 研究来源与独立实现

参考资料：

- Stellaris Launcher 插件规范（schema 2、manifest、DllMain/worker、日志与配置约定）：
  <https://github.com/Yidhar/stellaris-launcher/blob/main/docs/PLUGINS.md>，
  <https://github.com/Yidhar/stellaris-launcher/blob/main/docs/PLUGIN_HANDBOOK.md>
- `stellaris-perf`：目录布局、MIT 许可证模板、CMake/CI 发布流程的风格参考；
  <https://github.com/Yidhar/stellaris-perf>
- `Stellaris-Achievement-Unlocker`（MyresMkG，r9.2）：公开记录的成就相关字节签名、补丁偏移和机制研究；
  <https://github.com/MyresMkG/Stellaris-Achievement-Unlocker>

本项目的源码为独立编写：没有复制上游源码，没有打包/链接/执行上游二进制，没有引入 MinHook；许可证只覆盖本仓库的原创实现。本项目只参考公开记录的机制与签名事实，当前 MSVC 构建的实机检验结果与验证范围见 README 的验证范围与证据。
