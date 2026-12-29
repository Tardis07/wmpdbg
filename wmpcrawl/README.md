# wmpcrawl (WeChat Mini Program Crawler)

`wmpcrawl` 通过 Frida Hook 将微信 Android 客户端的**小程序搜索、小程序元信息查询、小程序源码包（`.wxapkg`）下载地址查询**相关 CGI 反向代理为本地 HTTP API。

## 安装与使用

1. 需要一台已 root 的 Android 测试机，通过 USB 连接到 PC。

2. 在测试机上安装微信 Android 客户端（[历史版本下载地址](https://github.com/DJB-Developer/wechat-android-history-versions/releases)），保持微信登录状态。

3. 确认 ADB 已识别设备，并查看设备 ABI：

   ```bash
   adb devices
   adb shell getprop ro.product.cpu.abi
   ```

4. 从 [Frida 16.7.19 Release](https://github.com/frida/frida/releases/tag/16.7.19) 下载与设备 ABI 对应的 `frida-server`。

   | 设备 ABI      | 下载文件                                 |
   | ------------- | ---------------------------------------- |
   | `arm64-v8a`   | `frida-server-16.7.19-android-arm64.xz`  |
   | `armeabi-v7a` | `frida-server-16.7.19-android-arm.xz`    |
   | `x86_64`      | `frida-server-16.7.19-android-x86_64.xz` |
   | `x86`         | `frida-server-16.7.19-android-x86.xz`    |

5. 解压下载的 `.xz` 文件（以 `arm64-v8a` 为例），推送到设备并以 root 权限启动：

   ```bash
   adb push frida-server-16.7.19-android-arm64 /data/local/tmp/frida-server-16.7.19
   adb shell "su -c 'chmod 755 /data/local/tmp/frida-server-16.7.19'"
   adb shell "su -c '/data/local/tmp/frida-server-16.7.19 >/dev/null 2>&1 &'"
   ```

6. 在 PC 端安装依赖：

   ```bash
   python -m venv .venv

   source .venv/bin/activate  # macOS / Linux
   # .venv\Scripts\activate   # Windows

   python -m pip install -r requirements.txt
   ```

7. 启动服务：

   ```bash
    ./.venv/bin/python server.py
   ```

   此时本地会在 `http://localhost:5100` 启动一个 HTTP 服务。

### 支持版本

[`symbols.json`](symbols.json) 内置了以下微信版本的混淆符号映射表：

- `8.0.65`、`8.0.66`、`8.0.67`、`8.0.68`、`8.0.69`、`8.0.70`、`8.0.71`、`8.0.72`、`8.0.74`、`8.0.76`、`8.0.77`、`8.0.78`、`8.0.79`、`8.0.80`、`8.0.81`

## HTTP API

### `GET /search`

按关键词搜索小程序。

```text
GET /search?q=<keyword>&page=0[&type=raw]
```

| 参数   | 是否必填 | 默认值 | 说明                                                       |
| ------ | -------- | ------ | ---------------------------------------------------------- |
| `q`    | 是       | -      | 搜索关键词（需进行 URL 编码）                              |
| `page` | 否       | `0`    | 页码，对应偏移量 `offset = page * 20`                      |
| `type` | 否       | -      | 传入 `raw` 时返回微信原始响应 JSON；省略时返回解析后的列表 |

示例：

```text
http://localhost:5100/search?q=咖啡
http://localhost:5100/search?q=医院&page=2
http://localhost:5100/search?q=服务&type=raw
```

- 微信服务端固定返回 20 条数据，客户端只能传入分页，无法设置每页数据条数。
- 该接口能力等价于微信客户端中「发现 > 搜一搜 > 账号 > 小程序」的搜索功能。

![](../images/wmpcrawl-search.png)

### `GET /appinfo`

查询单个小程序的元信息。包含小程序认证主体、白名单配置、分包信息、小程序类目等。

```text
GET /appinfo?appid=<id>
```

| 参数    | 是否必填 | 默认值 | 说明             |
| ------- | -------- | ------ | ---------------- |
| `appid` | 是       | -      | 单个小程序 AppID |

示例：

```text
http://localhost:5100/appinfo?appid=wx...
```

![](../images/wmpcrawl-appinfo.png)

### `GET /batchappinfo`

批量查询小程序的元信息。每项 `attrs` 的结构与 `/appinfo` 相同。

```text
GET /batchappinfo?appid=<id1>[,<id2>,...]
```

| 参数    | 是否必填 | 默认值 | 说明                       |
| ------- | -------- | ------ | -------------------------- |
| `appid` | 是       | -      | 单个或逗号分隔的多个 AppID |

示例：

```text
http://localhost:5100/batchappinfo?appid=wx1...,wx2...
```

### `GET /pkg`

获取小程序源代码包的 CDN 下载地址，支持批量查询。

```text
GET /pkg?appid=<id1>[,<id2>,...][&package_type=0][&module=<name>][&encrypt=0][&version=0]
```

| 参数           | 是否必填 | 默认值 | 说明                                        |
| -------------- | -------- | ------ | ------------------------------------------- |
| `appid`        | 是       | -      | 单个或逗号分隔的多个 AppID                  |
| `package_type` | 否       | `0`    | 包类型，整数，见下表                        |
| `module`       | 否       | -      | 模块/分包名，仅在 `package_type` 要求时传入 |
| `encrypt`      | 否       | `0`    | 加密版本：`0` 为明文 v0，`1` 为混合加密 v1  |
| `version`      | 否       | `0`    | 指定版本号，`0` 表示拉取最新版              |

常用 `package_type` 取值：

| `package_type` | `module` | 格式       | 说明                                                  |
| -------------- | -------- | ---------- | ----------------------------------------------------- |
| `0`            | 省略     | `wxapkg`   | 全量整包（主包 + 分包 + 捆绑插件）                    |
| `2`            | 省略     | `wxapkg`   | Widget 包                                             |
| `4`            | 必填     | `wxapkg`   | 单模块/分包（含捆绑插件）                             |
| `6`            | 省略     | `wxapkg`   | 独立插件包                                            |
| `8`            | 省略     | `protobuf` | JS SourceMap                                          |
| `12`           | 省略     | `wxapkg`   | 去单插件整包                                          |
| `13`           | 必填     | `wxapkg`   | 去单插件单模块                                        |
| `15`           | 省略     | `json`     | `sitemap.json`                                        |
| `22`           | 省略     | `wxapkg`   | 去多插件整包                                          |
| `23`           | 必填     | `wxapkg`   | 去多插件单模块                                        |
| `28`           | 省略     | `protobuf` | 插件调用元数据                                        |
| `999`          | 省略     | `wxapkg`   | 未编译源码包（`.wxml`/`.wxss`/`.js`/`.json`，较少见） |

示例：

```text
http://localhost:5100/pkg?appid=wx...
http://localhost:5100/pkg?appid=wx1...,wx2...
http://localhost:5100/pkg?appid=wx...&package_type=4&module=__APP__
http://localhost:5100/pkg?appid=wx...&package_type=4&module=/subpkg/
http://localhost:5100/pkg?appid=wx...&package_type=6
http://localhost:5100/pkg?appid=wx...&package_type=0&encrypt=1
http://localhost:5100/pkg?appid=wx...&version=100
```

![](../images/wmpcrawl-pkg-1.png)

![](../images/wmpcrawl-pkg-2.png)
