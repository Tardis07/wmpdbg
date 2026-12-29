# wmp-toolkit

`wmp-toolkit` 是面向微信小程序的逆向分析与安全研究工具箱，包含三个独立的工具：

| 工具                           | 主要能力                                                                                                          |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| [wmpcrawl](wmpcrawl/README.md) | 根据关键词爬取小程序 AppID、根据 AppID 爬取小程序元信息、根据 AppID 爬取源码包（`.wxapkg`）下载地址               |
| [wmpdec](wmpdec/README.md)     | 将 `.wxapkg` 包反编译为小程序项目源码；支持新式 Glass-easel / Skyline 模板反编译为 WXML、优化了反编译速度和稳定性 |
| [wmpdbg](wmpdbg/README.md)     | 开启微信小程序逻辑层调试并桥接至标准 Chrome DevTools，支持 Windows、macOS、Linux 与 Android 多端                  |

## wmpcrawl (WeChat Mini Program Crawler)

`wmpcrawl` 通过 Frida Hook 将微信 Android 客户端的**小程序搜索、小程序元信息查询、小程序源码包（`.wxapkg`）下载地址查询**相关 CGI 反向代理为本地 HTTP API。

### 根据关键词爬取小程序 AppID

能力等价于微信客户端中「发现 > 搜一搜 > 账号 > 小程序」的搜索功能。

![](images/wmpcrawl-search.png)

### 根据 AppID 爬取小程序元信息

爬取小程序认证主体、白名单配置、分包信息、小程序类目等元信息。

![](images/wmpcrawl-appinfo.png)

### 根据 AppID 爬取源码包（`.wxapkg`）下载地址

爬取小程序全量源码包（主包 + 分包 + 插件）下载地址；也支持按需爬取不同包类型、爬取小程序历史版本（详见 [wmpcrawl](wmpcrawl/README.md#get-pkg)）。

![](images/wmpcrawl-pkg-1.png)
![](images/wmpcrawl-pkg-2.png)

## wmpdec (WeChat Mini Program Decompiler)

`wmpdec` 是一个小程序反编译工具，用于从 `.wxapkg` 包中还原出小程序项目代码。

![](images/wmpdec-speed.svg)
![](images/wmpdec-quality.svg)

- **反编译效率与内存开销优化**：基于 Acorn 词法流式扫描与语法树分析提取业务 JS，避免在反编译大型小程序包（如 50MB 以上）时静态方案将全量 `app-service.js` 加载到内存导致内存开销过大，同时避免动态方案因为缺失微信运行时环境与基础库接口、或顶层脚本触发运行时异常导致异常退出。
- **支持 Glass-easel / Skyline 模板反编译为 WXML**：支持新式 Glass-easel / Skyline 的 `batchAddCompiledTemplate` 模板静态反编译。
- **优化了经典 WCC WXML 模板反编译、WXS 脚本提取、动态注入配置还原能力**。

## wmpdbg (WeChat Mini Program Debugger)

`wmpdbg` 是一个用于开启**微信小程序逻辑层调试**并将其连接到 Chrome DevTools 的命令行工具，支持 Windows、macOS、Linux 和 Android 平台的微信客户端。

![](images/wmpdbg-demo.png)

- **多平台统一**：Windows、macOS、Linux 和 Android 使用各自的调试 `Provider`，共用 `wmpdbg` CLI、本地 CDP 服务和 DevTools 入口，无需针对不同平台维护和使用多套工具。
- **自动提取桌面端偏移**：`configure` 模块可从桌面端微信二进制文件中自动提取 Frida 注入所需的 Hook 地址等偏移配置，不再依赖社区持续维护偏移表。
- **支持 Android 端小程序逻辑层调试**。

---

本项目仅用于安全研究、授权测试与技术学习交流。
